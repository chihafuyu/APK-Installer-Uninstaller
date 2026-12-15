# Start an invisible audit transcript for security logging (rotated once it grows past 10 MB)
$script:auditTranscriptPath = Join-Path $env:TEMP "APKInstaller-Audit.log"
try {
    if ((Test-Path $script:auditTranscriptPath) -and ((Get-Item $script:auditTranscriptPath).Length -gt 10MB)) {
        Move-Item -Path $script:auditTranscriptPath -Destination "$script:auditTranscriptPath.bak" -Force -ErrorAction SilentlyContinue
    }
    Start-Transcript -Path $script:auditTranscriptPath -Append -ErrorAction SilentlyContinue
} catch { Write-Debug $_ }

# Stop the audit transcript exactly once; safe to call on every exit path
function Stop-AuditTranscript {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param()

    if ($PSCmdlet.ShouldProcess("PowerShell transcript", "Stop")) {
        try { Stop-Transcript -ErrorAction SilentlyContinue } catch { Write-Debug $_ }
    }
}

Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing

# Required for fast native ZIP extraction and archive validation
Add-Type -AssemblyName System.IO.Compression.FileSystem

# Extract a ZIP archive defensively: entry-count / uncompressed-size caps (zip-bomb guard)
# plus a path-traversal (zip-slip) check on every entry before anything touches disk.
function Expand-SafeArchive {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateNotNullOrEmpty()]
        [string]$ArchivePath,

        [Parameter(Mandatory = $true)]
        [ValidateNotNullOrEmpty()]
        [string]$DestinationPath,

        [int]$MaxEntries = 10000,

        [long]$MaxUncompressedSizeMB = 3500
    )

    $zip = $null
    try {
        $zip = [System.IO.Compression.ZipFile]::OpenRead($ArchivePath)
        if ($zip.Entries.Count -gt $MaxEntries) {
            throw "Archive contains too many entries ($($zip.Entries.Count)); limit is $MaxEntries."
        }

        [long]$totalSize = 0
        foreach ($entry in $zip.Entries) { $totalSize += $entry.Length }
        if ($totalSize -gt ($MaxUncompressedSizeMB * 1MB)) {
            throw "Archive uncompressed size ($([math]::Round($totalSize / 1MB, 2)) MB) exceeds limit of $MaxUncompressedSizeMB MB."
        }

        $destinationFull = [System.IO.Path]::GetFullPath($DestinationPath)
        $destinationPrefix = $destinationFull.TrimEnd('\', '/') + '\'
        New-Item -ItemType Directory -Path $destinationFull -Force | Out-Null

        foreach ($entry in $zip.Entries) {
            $entryPath = [System.IO.Path]::GetFullPath((Join-Path $destinationFull $entry.FullName))
            if ($entryPath -ne $destinationFull -and -not $entryPath.StartsWith($destinationPrefix, [System.StringComparison]::OrdinalIgnoreCase)) {
                throw "Archive entry '$($entry.FullName)' would be extracted outside the destination folder (path traversal blocked)."
            }

            if ([string]::IsNullOrEmpty($entry.Name)) {
                New-Item -ItemType Directory -Path $entryPath -Force | Out-Null
            } else {
                $parentDir = [System.IO.Path]::GetDirectoryName($entryPath)
                if (-not (Test-Path $parentDir)) { New-Item -ItemType Directory -Path $parentDir -Force | Out-Null }
                [System.IO.Compression.ZipFileExtensions]::ExtractToFile($entry, $entryPath, $false)
            }
        }

        return $totalSize
    } finally {
        if ($null -ne $zip) { $zip.Dispose() }
    }
}

# Download, security-validate, and install Android Platform Tools into the
# per-user platform-tools folder (added to the User PATH, no administrator
# rights needed). Shared by the first-run bootstrap below and by the ADB
# update check, so updates install in-app instead of sending users to a browser.
# Throws on failure; returns $true only after the binaries and PATH are in place.
function Install-PlatformToolsPackage {
    [CmdletBinding(SupportsShouldProcess = $true)]
    [OutputType([bool])]
    param(
        [string]$DownloadUrl = "https://dl.google.com/android/repository/platform-tools-latest-windows.zip",

        [string]$PlatformToolsDir = (Join-Path (Join-Path $env:LOCALAPPDATA "Android") "platform-tools")
    )

    if (-not $PSCmdlet.ShouldProcess($DownloadUrl, "Download and install Android Platform Tools")) { return $false }

    $progressForm = New-Object System.Windows.Forms.Form
    $progressForm.Text = "Installation Process"
    $progressForm.Size = New-Object System.Drawing.Size(350, 120)
    $progressForm.StartPosition = "CenterScreen"
    $progressForm.FormBorderStyle = [System.Windows.Forms.FormBorderStyle]::FixedDialog
    $progressForm.ControlBox = $false

    $progressLabel = New-Object System.Windows.Forms.Label
    $progressLabel.Text = "Downloading Android Platform Tools...`nPlease wait, this may take a minute."
    $progressLabel.Location = New-Object System.Drawing.Point(20, 25)
    $progressLabel.AutoSize = $true
    $progressForm.Controls.Add($progressLabel)

    $progressForm.Show()
    [System.Windows.Forms.Application]::DoEvents()

    $quarantineDir = $null
    $zipPath = $null
    try {
        # Enforce TLS 1.2 and safely bump it up to TLS 1.3 if the host OS supports it
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
        if ([enum]::GetNames([Net.SecurityProtocolType]) -contains "Tls13") {
            [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls13
        }

        $zipPath = Join-Path $env:TEMP ("platform-tools_" + [Guid]::NewGuid().ToString('N').Substring(0, 8) + ".zip")
        Invoke-WebRequest -Uri $DownloadUrl -OutFile $zipPath -UseBasicParsing -TimeoutSec 120 -ErrorAction Stop

        # Extract to a temporary quarantine directory first. Expand-SafeArchive
        # enforces the entry-count (5000) and size (200 MB) caps and blocks
        # path-traversal entries before anything is written to disk.
        $quarantineDir = Join-Path $env:TEMP "adb_quarantine_$([Guid]::NewGuid().ToString('N').Substring(0,8))"
        if (Test-Path $quarantineDir) { Remove-Item $quarantineDir -Recurse -Force -ErrorAction SilentlyContinue }
        New-Item -ItemType Directory -Path $quarantineDir -Force | Out-Null

        $null = Expand-SafeArchive -ArchivePath $zipPath -DestinationPath $quarantineDir -MaxEntries 5000 -MaxUncompressedSizeMB 200

        # Authenticode Digital Signature Validation
        $extractedAdb = Join-Path $quarantineDir "platform-tools\adb.exe"
        if (Test-Path $extractedAdb) {
            $sig = Get-AuthenticodeSignature $extractedAdb
            if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch "Google") {
                throw "Security Exception: Downloaded adb.exe failed digital signature validation. It may be corrupted or compromised."
            }
        } else {
            throw "Archive structure invalid. adb.exe not found."
        }

        # Stop a running ADB server first so its adb.exe image is not locked
        # while the binaries are overwritten (matters for in-app updates).
        try {
            $existingAdb = Get-Command "adb.exe" -ErrorAction SilentlyContinue
            if ($null -ne $existingAdb) {
                Start-Process -FilePath $existingAdb.Source -ArgumentList "kill-server" -WindowStyle Hidden -Wait -ErrorAction SilentlyContinue
                Start-Sleep -Milliseconds 500
            }
        } catch { Write-Debug $_ }

        # Validated. Safe to move files into the permanent directory.
        if (-not (Test-Path $PlatformToolsDir)) { New-Item -ItemType Directory -Path $PlatformToolsDir -Force | Out-Null }
        Copy-Item -Path (Join-Path $quarantineDir "platform-tools\*") -Destination $PlatformToolsDir -Recurse -Force

        # Safely inject the new directory into the user's environment PATH variable
        if (Test-Path (Join-Path $PlatformToolsDir "adb.exe")) {
            $originalUserPath = [Environment]::GetEnvironmentVariable("PATH", "User")
            $originalEnvPath = $env:PATH

            try {
                if ([string]::IsNullOrWhiteSpace($originalUserPath)) {
                    $newPath = $PlatformToolsDir
                } elseif ($originalUserPath -notmatch [regex]::Escape($PlatformToolsDir)) {
                    $newPath = $originalUserPath.TrimEnd(';') + ";$PlatformToolsDir"
                } else {
                    $newPath = $originalUserPath
                }
                if ($newPath -ne $originalUserPath) {
                    [Environment]::SetEnvironmentVariable("PATH", $newPath, "User")
                }

                # Always fix the current process PATH too: it can be stale even
                # when the persisted User PATH already contains the folder.
                if ([string]::IsNullOrEmpty($env:PATH)) {
                    $env:PATH = $PlatformToolsDir
                } elseif ($env:PATH -notmatch [regex]::Escape($PlatformToolsDir)) {
                    $env:PATH = $env:PATH.TrimEnd(';') + ";$PlatformToolsDir"
                }
            } catch {
                # Execute a graceful rollback if the PATH injection fails
                [Environment]::SetEnvironmentVariable("PATH", $originalUserPath, "User")
                $env:PATH = $originalEnvPath
                throw "Failed to safely update PATH variable. Rolled back."
            }
        } else {
            throw "Failed to copy adb.exe to the destination folder."
        }

        return $true
    } finally {
        if (-not [string]::IsNullOrWhiteSpace($quarantineDir) -and (Test-Path $quarantineDir)) {
            Remove-Item $quarantineDir -Recurse -Force -ErrorAction SilentlyContinue
        }
        if (-not [string]::IsNullOrWhiteSpace($zipPath) -and (Test-Path $zipPath)) {
            Remove-Item $zipPath -Force -ErrorAction SilentlyContinue
        }
        try {
            $progressForm.Close()
            $progressForm.Dispose()
        } catch { Write-Debug $_ }
    }
}

# Verify ADB presence. Prompt the user for an automated download if it's missing.
$adbExists = Get-Command "adb.exe" -ErrorAction SilentlyContinue
if (-not $adbExists) {
    $msgResult = [System.Windows.Forms.MessageBox]::Show("The 'adb.exe' binary was not found in the system PATH.`n`nWould you like this tool to automatically download Android Platform Tools from Google and configure it for you?", "ADB Not Found", [System.Windows.Forms.MessageBoxButtons]::YesNo, [System.Windows.Forms.MessageBoxIcon]::Question)

    if ($msgResult -eq [System.Windows.Forms.DialogResult]::Yes) {
        try {
            $installed = Install-PlatformToolsPackage
            if (-not $installed) { throw "Android Platform Tools installation did not complete." }
            [void][System.Windows.Forms.MessageBox]::Show("Android Platform Tools successfully installed and securely validated! The application will now start.", "Installation Success", [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Information)
        } catch {
            [void][System.Windows.Forms.MessageBox]::Show("Failed to download or install ADB: $($_.Exception.Message)`n`nPlease try again or install it manually.", "Security / Download Error", [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Error)
            Stop-AuditTranscript
            exit
        }
    } else {
        Stop-AuditTranscript
        exit
    }
}

# Import Windows APIs for custom dark mode title bar rendering
try {
    if (-not ("ChihafuyuDwmApi" -as [type])) {
        $dwmCode = @'
        using System;
        using System.Runtime.InteropServices;
        public class ChihafuyuDwmApi {
            [DllImport("dwmapi.dll")]
            public static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int attrValue, int attrSize);

            [DllImport("user32.dll")]
            public static extern IntPtr SendMessage(IntPtr hWnd, uint Msg, IntPtr wParam, IntPtr lParam);
        }
'@
        Add-Type -TypeDefinition $dwmCode -ErrorAction Stop
    }
} catch {
    Write-Debug "Failed to initialize DWM API. Custom dark title bar rendering will be disabled."
}

# Force the window title bar to match the dark theme
function Invoke-TitleBarTheme($targetForm, [bool]$IsDark) {
    try {
        if ($null -ne $targetForm -and $targetForm.Handle -ne [System.IntPtr]::Zero) {
            [int]$val = if ($IsDark) { 1 } else { 0 }
            $handle = $targetForm.Handle

            [ChihafuyuDwmApi]::DwmSetWindowAttribute($handle, 20, [ref]$val, 4) | Out-Null
            [ChihafuyuDwmApi]::DwmSetWindowAttribute($handle, 19, [ref]$val, 4) | Out-Null

            [ChihafuyuDwmApi]::SendMessage($handle, 0x0086, [IntPtr]0, [IntPtr]::Zero) | Out-Null
            [ChihafuyuDwmApi]::SendMessage($handle, 0x0086, [IntPtr]1, [IntPtr]::Zero) | Out-Null
        }
    } catch {
        Write-Debug "Title bar theme application failed."
    }
}

# Enable double buffering to prevent UI flickering during heavy layout updates
function Enable-DoubleBuffer($control) {
    try {
        $prop = $control.GetType().GetProperty("DoubleBuffered", [System.Reflection.BindingFlags]::Instance -bor [System.Reflection.BindingFlags]::NonPublic)
        if ($null -ne $prop) { $prop.SetValue($control, $true) }
    } catch {
        Write-Debug "Double buffering activation failed."
    }
}

# =======================================================================================
# Smooth Custom Progress Bar
# =======================================================================================
function Out-CustomProgressBar {
    param($Parent, $Location, $Size)
    $pb = New-Object System.Windows.Forms.PictureBox
    $pb.Location = $Location
    $pb.Size = $Size
    $pb.Anchor = [System.Windows.Forms.AnchorStyles]::Bottom -bor [System.Windows.Forms.AnchorStyles]::Left -bor [System.Windows.Forms.AnchorStyles]::Right

    $pb | Add-Member -MemberType NoteProperty -Name "ProgValue" -Value 0
    $pb | Add-Member -MemberType NoteProperty -Name "ProgText" -Value "Ready"

    $pb.Add_Paint({
        param($eventSender, $e)
        $g = $e.Graphics
        $rect = $eventSender.ClientRectangle

        # High-quality 2D rendering for smooth text and sharp edges
        $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
        $g.TextRenderingHint = [System.Drawing.Text.TextRenderingHint]::ClearTypeGridFit

        # Resolve background color condition before creating the brush to prevent syntax parser crash
        $bgColor = if ($chkDarkMode.Checked) { [System.Drawing.Color]::FromArgb(45, 45, 48) } else { [System.Drawing.SystemColors]::ControlLight }
        $bgBrush = New-Object System.Drawing.SolidBrush($bgColor)
        $g.FillRectangle($bgBrush, $rect)
        $bgBrush.Dispose()

        $val = $eventSender.ProgValue
        if ($val -lt 0) { $val = 0 }
        if ($val -gt 100) { $val = 100 }

        $fillWidth = [int]($rect.Width * ($val / 100.0))
        if ($fillWidth -gt 0) {
            # Bright solid green fill color
            $fillBrush = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::FromArgb(20, 200, 40))
            $fillRect = New-Object System.Drawing.Rectangle(0, 0, $fillWidth, $rect.Height)
            $g.FillRectangle($fillBrush, $fillRect)
            $fillBrush.Dispose()
        }

        # Overlay the progress percentage text perfectly centered
        $txt = $eventSender.ProgText
        if (-not [string]::IsNullOrEmpty($txt)) {
            $font = New-Object System.Drawing.Font("Segoe UI", 9, [System.Drawing.FontStyle]::Bold)

            $textColor = if ($chkDarkMode.Checked) { [System.Drawing.Color]::White } else { [System.Drawing.Color]::Black }
            $textBrush = New-Object System.Drawing.SolidBrush($textColor)

            # Subtle drop shadow for perfect legibility over the moving green background
            $shadowBrush = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::FromArgb(60, 120, 120, 120))

            $textSize = $g.MeasureString($txt, $font)
            $x = ($rect.Width - $textSize.Width) / 2
            $y = ($rect.Height - $textSize.Height) / 2

            if ($chkDarkMode.Checked) {
                $g.DrawString($txt, $font, $shadowBrush, $x + 1, $y + 1)
            }
            $g.DrawString($txt, $font, $textBrush, $x, $y)

            $textBrush.Dispose()
            $shadowBrush.Dispose()
            $font.Dispose()
        }

        # Canvas border
        $penColor = if ($chkDarkMode.Checked) { [System.Drawing.Color]::FromArgb(80, 80, 80) } else { [System.Drawing.SystemColors]::ControlDark }
        $borderPen = New-Object System.Drawing.Pen($penColor, 1)
        $g.DrawRectangle($borderPen, 0, 0, $rect.Width - 1, $rect.Height - 1)
        $borderPen.Dispose()
    })

    $Parent.Controls.Add($pb)
    return $pb
}

# Helper method to dynamically update the progress bar and force an immediate redraw
function Invoke-ProgressUpdate {
    param($Control, [int]$Value, [string]$Text)
    if ($null -ne $Control) {
        $Control.ProgValue = $Value
        $Control.ProgText = $Text
        $Control.Invalidate()
        [System.Windows.Forms.Application]::DoEvents()
    }
}
# =======================================================================================

# Regex patterns for parsing mDNS and Wi-Fi debugging IPs
$script:PATTERN_WIFI_DEVICE = "\._adb-tls-connect\._tcp"
$script:PATTERN_IP_PORT = "\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}:\d+\b"

# Log buffer limits: wide rolling windows that trim the oldest lines instead of
# wiping everything. Hard caps stay in place so memory growth remains bounded,
# but the retained history is several times larger than the previous fixed clears.
$script:MainLogMaxChars = 1000000
$script:MainLogTrimToChars = 800000
$script:LogcatMaxBufferChars = 4000000
$script:LogcatTrimBufferChars = 3000000

# Script scope variables for the Logcat viewer window
$script:activeLogcatForm = $null
$script:logcatProcess = $null
$script:logFile = ""
$script:logStream = $null
$script:logReader = $null
$script:logTimer = $null
$script:searchDebounceTimer = $null
$script:logcatTargetDevice = $null
$script:logcatPackageFilter = ""
$script:logcatFilterProcessIds = @()
$script:logcatTickCount = 0
$script:pidRefreshProcess = $null
$script:pidRefreshFile = ""

# Ensure proper memory clearance and kill orphaned ADB sub-processes.
# NOTE: the search debounce timer is intentionally NOT touched here; it belongs to
# the viewer lifetime and is disposed only when the viewer form closes. Disposing
# it here (as this function is also called on Start/Stop) silently killed search.
function Invoke-LogcatCleanup {
    if ($null -ne $script:logTimer) {
        $script:logTimer.Stop()
        $script:logTimer.Dispose()
        $script:logTimer = $null
    }
    if ($null -ne $script:logReader) {
        try { $script:logReader.Dispose() } catch { Write-Debug $_ }
        $script:logReader = $null
    }
    if ($null -ne $script:logStream) {
        try { $script:logStream.Dispose() } catch { Write-Debug $_ }
        $script:logStream = $null
    }
    if ($null -ne $script:logcatProcess) {
        if (-not $script:logcatProcess.HasExited) {
            Start-Process "taskkill.exe" -ArgumentList "/F /T /PID $($script:logcatProcess.Id)" -WindowStyle Hidden -Wait -ErrorAction SilentlyContinue
        }
        try { $script:logcatProcess.Dispose() } catch { Write-Debug $_ }
        $script:logcatProcess = $null
    }

    if (-not [string]::IsNullOrWhiteSpace($script:logFile)) {
        if (Test-Path $script:logFile -ErrorAction SilentlyContinue) {
            Remove-Item $script:logFile -Force -ErrorAction SilentlyContinue
        }
        $script:logFile = ""
    }

    if ($null -ne $script:pidRefreshProcess) {
        if (-not $script:pidRefreshProcess.HasExited) {
            Start-Process "taskkill.exe" -ArgumentList "/F /T /PID $($script:pidRefreshProcess.Id)" -WindowStyle Hidden -Wait -ErrorAction SilentlyContinue
        }
        try { $script:pidRefreshProcess.Dispose() } catch { Write-Debug $_ }
        $script:pidRefreshProcess = $null
    }
    if (-not [string]::IsNullOrWhiteSpace($script:pidRefreshFile)) {
        Remove-Item $script:pidRefreshFile -Force -ErrorAction SilentlyContinue
        $script:pidRefreshFile = ""
    }
    $script:logcatPackageFilter = ""
    $script:logcatFilterProcessIds = @()
    $script:logcatTickCount = 0
}

# Main Application Window Layout
$form = New-Object System.Windows.Forms.Form
$form.Text = "APK Installer & Uninstaller"
$form.Size = New-Object System.Drawing.Size(520,640)
$form.MinimumSize = New-Object System.Drawing.Size(520,640)
$form.FormBorderStyle = [System.Windows.Forms.FormBorderStyle]::Sizable
$form.MaximizeBox = $true
$form.StartPosition = "CenterScreen"
Enable-DoubleBuffer $form

$form.Add_HandleCreated({
    Invoke-TitleBarTheme $form $false
})

$menuStrip = New-Object System.Windows.Forms.MenuStrip

$menuFile = New-Object System.Windows.Forms.ToolStripMenuItem("File")
$menuExit = New-Object System.Windows.Forms.ToolStripMenuItem("Exit")
$menuExit.Add_Click({ $form.Close() })
[void]$menuFile.DropDownItems.Add($menuExit)

$menuSettings = New-Object System.Windows.Forms.ToolStripMenuItem("Settings")
$menuSource = New-Object System.Windows.Forms.ToolStripMenuItem("Source Connection")

# Automatic: try USB Cable first, then Local Wi-Fi (with one mDNS rediscovery pass).
$menuAuto = New-Object System.Windows.Forms.ToolStripMenuItem("Automatic (USB, then Wi-Fi)")
$menuAuto.Checked = $true

$menuUsb = New-Object System.Windows.Forms.ToolStripMenuItem("USB Cable")
$menuUsb.Checked = $false

$menuWifi = New-Object System.Windows.Forms.ToolStripMenuItem("Wireless (Local Wi-Fi)")
$menuWifi.Checked = $false

$menuCheckAdb = New-Object System.Windows.Forms.ToolStripMenuItem("Check for ADB Updates")

# =======================================================================================
# ADB execution core
# Runs adb.exe directly (no cmd.exe batch file). The previous .bat + ASCII temp-file
# approach allowed shell-command injection through user input (Wi-Fi IP, pairing code,
# custom installer source, package names), corrupted non-ASCII paths, and discarded
# the process exit code. Argument quoting at every call site is preserved unchanged.
# =======================================================================================
function Invoke-AdbCommandEx {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true, Position = 0)]
        [ValidateNotNullOrEmpty()]
        [string]$ArgumentString,

        [int]$TimeoutSeconds = 0
    )

    $adbPath = (Get-Command -Name "adb.exe" -ErrorAction Stop).Source

    $startInfo = New-Object System.Diagnostics.ProcessStartInfo
    $startInfo.FileName = $adbPath
    $startInfo.Arguments = $ArgumentString
    $startInfo.UseShellExecute = $false
    $startInfo.CreateNoWindow = $true
    $startInfo.RedirectStandardOutput = $true
    $startInfo.RedirectStandardError = $true
    $startInfo.StandardOutputEncoding = [System.Text.Encoding]::UTF8
    $startInfo.StandardErrorEncoding = [System.Text.Encoding]::UTF8

    $process = New-Object System.Diagnostics.Process
    $process.StartInfo = $startInfo

    $stdout = ""
    $stderr = ""
    $exitCode = -1
    $timedOut = $false

    try {
        [void]$process.Start()
        $stdoutTask = $process.StandardOutput.ReadToEndAsync()
        $stderrTask = $process.StandardError.ReadToEndAsync()

        $startedAt = [DateTime]::UtcNow
        while (-not $process.HasExited) {
            if ($TimeoutSeconds -gt 0 -and (([DateTime]::UtcNow - $startedAt).TotalSeconds -ge $TimeoutSeconds)) {
                $timedOut = $true
                try { $process.Kill() } catch { Write-Debug $_ }
                break
            }
            # Force the GUI to remain highly responsive during heavy background operations
            [System.Windows.Forms.Application]::DoEvents()
            Start-Sleep -Milliseconds 50
        }
        try { $process.WaitForExit() } catch { Write-Debug $_ }

        $exitCode = $process.ExitCode
        if ($null -ne $stdoutTask) { $stdout = $stdoutTask.Result }
        if ($null -ne $stderrTask) { $stderr = $stderrTask.Result }
        if ($timedOut) {
            $timeoutNote = "ADB command timed out after $TimeoutSeconds second(s): $ArgumentString"
            $stderr = if ([string]::IsNullOrWhiteSpace($stderr)) { $timeoutNote } else { $stderr.Trim() + "`r`n" + $timeoutNote }
        }
    } finally {
        $process.Dispose()
    }

    $mergedOutput = @($stdout, $stderr).Where({ -not [string]::IsNullOrWhiteSpace($_) }) -join "`r`n"
    return [PSCustomObject]@{
        Output         = $mergedOutput.Trim()
        StandardOutput = $stdout
        StandardError  = $stderr
        ExitCode       = $exitCode
        TimedOut       = $timedOut
    }
}

# Compatibility wrapper: existing call sites expect the merged output string only.
function Invoke-AdbCommand {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true, Position = 0)]
        [ValidateNotNullOrEmpty()]
        [string]$ArgumentString,

        [int]$TimeoutSeconds = 0
    )

    try {
        return (Invoke-AdbCommandEx -ArgumentString $ArgumentString -TimeoutSeconds $TimeoutSeconds).Output
    } catch {
        Write-Debug "ADB Process execution failed: $_"
        return ""
    }
}

# Stop the ADB server unless a Logcat capture is actively using it.
function Stop-AdbServer {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param()

    if ($null -ne $script:logcatProcess -and -not $script:logcatProcess.HasExited) { return }
    if (-not $PSCmdlet.ShouldProcess("adb.exe", "kill-server")) { return }
    try {
        Start-Process -FilePath "adb.exe" -ArgumentList "kill-server" -WindowStyle Hidden -Wait -ErrorAction Stop | Out-Null
        try { $script:logcatProcess.Dispose() } catch { Write-Debug $_ }
        $script:logcatProcess = $null
    } catch { Write-Debug $_ }
}

# Sleep without freezing the UI (used by the mDNS discovery waits).
function Invoke-UiDelay {
    [CmdletBinding()]
    param([int]$Milliseconds = 5000)

    $stopwatch = [System.Diagnostics.Stopwatch]::StartNew()
    while ($stopwatch.ElapsedMilliseconds -lt $Milliseconds) {
        [System.Windows.Forms.Application]::DoEvents()
        Start-Sleep -Milliseconds 50
    }
}

# Trim the oldest lines from a log control once it exceeds $MaxChars, keeping the
# most recent $TrimToChars characters (cut at a line boundary). Returns $true when
# anything was removed. Works for both TextBox and RichTextBox (TextBoxBase).
function Remove-ExcessBufferText {
    [CmdletBinding(SupportsShouldProcess = $true)]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory = $true)]
        [System.Windows.Forms.TextBoxBase]$Control,

        [int]$MaxChars = 1000000,

        [int]$TrimToChars = 800000
    )

    if ($Control.TextLength -le $MaxChars) { return $false }
    if (-not $PSCmdlet.ShouldProcess("log buffer", "Trim oldest lines")) { return $false }

    $trimChars = $Control.TextLength - $TrimToChars
    if ($trimChars -le 0) { $trimChars = $Control.TextLength - $MaxChars }
    if ($trimChars -le 0) { return $false }

    $bufferText = $Control.Text
    $lineBoundary = $bufferText.IndexOf("`n", $trimChars)
    if ($lineBoundary -ge 0) { $trimChars = $lineBoundary + 1 }

    $Control.Select(0, $trimChars)
    $Control.SelectedText = ""
    return $true
}

# Android package names only: letters, digits, dot, underscore, hyphen (no shell syntax).
function Test-PackageName {
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [AllowNull()]
        [AllowEmptyString()]
        [string]$Name
    )

    if ([string]::IsNullOrWhiteSpace($Name)) { return $false }
    return ($Name.Trim() -match '^[a-zA-Z0-9\._\-]+$')
}

# adb / pm install success is reported in-band ("Success" line); exit code alone is
# unreliable for `adb shell pm install`, so both signals are combined here.
function Test-InstallSuccess {
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [AllowNull()]
        [AllowEmptyString()]
        [string]$Output,

        [int]$ExitCode = -1
    )

    if ([string]::IsNullOrWhiteSpace($Output)) { return $false }
    if ($Output -match '(?im)Failure\s*\[|INSTALL_FAILED|INSTALL_PARSE_FAILED|^\s*Error\s*[:\[]|error:\s*closed|failed to install') { return $false }
    if ($Output -match '(?m)^Success\b') { return $true }
    return ($ExitCode -eq 0)
}

# =======================================================================================
# Bundle (.apks / .xapk / .apkm) inspection helpers
# Base APK naming varies by producer and must NOT be assumed to be literally
# "base.apk": bundletool uses base.apk, APKMirror uses base.apk, but LSPatch-style
# bundles (e.g. base-487-lspatched.apk + config.*-487-lspatched.apk) use a suffixed
# base name. Matching only "base.apk" rejects those bundles outright.
# =======================================================================================
$script:BundleBaseApkPattern = '(?i)^base(?:[._-].*)?\.apk$'
$script:BundleSplitApkPattern = '(?i)^(config\.|split_config[._-]|split[._-])'
$script:BundleAbiPattern = '(?i)(?:^|[._-])(arm64_v8a|armeabi_v7a|armeabi|x86_64|x86|mips64|mips)(?=[._-]|$)'
$script:BundleDensityPattern = '(?i)(?:^|[._-])(xxxhdpi|xxhdpi|xhdpi|tvdpi|hdpi|mdpi|ldpi|anydpi)(?=[._-]|$)'

# Pick the base APK of a bundle: exact "base.apk" wins, then the shallowest
# "base<separator>..." name (e.g. base-487-lspatched.apk), then alphabetical.
function Resolve-BundleBaseApk {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [AllowEmptyCollection()]
        [System.IO.FileInfo[]]$ApkFiles
    )

    $candidates = @($ApkFiles | Where-Object { $null -ne $_ -and $_.Name -match $script:BundleBaseApkPattern })
    if ($candidates.Count -eq 0) { return $null }

    $sorted = @($candidates | Sort-Object -Property @(
        @{ Expression = { if ($_.Name -eq 'base.apk') { 0 } else { 1 } } },
        @{ Expression = { [System.IO.Path]::GetDirectoryName($_.FullName).Length } },
        'Name'
    ))
    return $sorted[0]
}

# Recursively collect every .apk under a bundle folder, base APK first, then by name.
function Find-BundleApkFile {
    [CmdletBinding()]
    [OutputType([System.IO.FileInfo[]])]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateNotNullOrEmpty()]
        [string]$Path
    )

    if (-not (Test-Path $Path)) { return [System.IO.FileInfo[]]@() }

    $files = @(Get-ChildItem -Path $Path -Filter '*.apk' -File -Recurse -ErrorAction SilentlyContinue)
    if ($files.Count -eq 0) { return [System.IO.FileInfo[]]@() }

    $baseApk = Resolve-BundleBaseApk -ApkFiles $files
    $ordered = @()
    if ($null -ne $baseApk) { $ordered += $baseApk }
    $ordered += @($files | Where-Object { $null -eq $baseApk -or $_.FullName -ne $baseApk.FullName } | Sort-Object -Property Name)
    return $ordered
}

# Detect split-APK sets queued individually (e.g. all files of an extracted bundle
# browsed/checked one by one): same folder, exactly one base-like APK, and every
# other file named like a split (config.* / split_config.*). Conservative by design.
function Get-SplitApkGroup {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [AllowEmptyCollection()]
        [string[]]$Paths
    )

    $byDirectory = @{}
    foreach ($path in $Paths) {
        if ([string]::IsNullOrWhiteSpace($path) -or [System.IO.Path]::GetExtension($path) -ne '.apk') { continue }
        if (-not (Test-Path $path -PathType Leaf)) { continue }
        $directory = [System.IO.Path]::GetDirectoryName([System.IO.Path]::GetFullPath($path))
        $existing = @()
        if ($byDirectory.ContainsKey($directory)) { $existing = @($byDirectory[$directory]) }
        if ($existing -notcontains $path) { $byDirectory[$directory] = @($existing + $path) }
    }

    $groups = @()
    foreach ($directory in $byDirectory.Keys) {
        $files = @($byDirectory[$directory])
        if ($files.Count -lt 2) { continue }

        $baseFiles = @($files | Where-Object { [System.IO.Path]::GetFileName($_) -match $script:BundleBaseApkPattern })
        if ($baseFiles.Count -ne 1) { continue }

        $basePath = $baseFiles[0]
        $splitFiles = @($files | Where-Object { $_ -ne $basePath })
        if (@($splitFiles | Where-Object { [System.IO.Path]::GetFileName($_) -notmatch $script:BundleSplitApkPattern }).Count -gt 0) { continue }

        $orderedPaths = @($basePath) + @($splitFiles | Sort-Object)
        $groups += [PSCustomObject]@{ Directory = $directory; BasePath = $basePath; Paths = [string[]]$orderedPaths }
    }
    return $groups
}

# Keep only the splits matching this device (primary ABI + closest density bucket).
# Base APKs, feature splits, and language splits are always kept: the package manager
# resolves those itself. Used only as a retry when install-multiple rejects the full set.
function Select-CompatibleSplitApk {
    [CmdletBinding()]
    [OutputType([System.IO.FileInfo[]])]
    param(
        [Parameter(Mandatory = $true)]
        [AllowEmptyCollection()]
        [System.IO.FileInfo[]]$ApkFiles,

        [Parameter(Mandatory = $true)]
        [AllowEmptyCollection()]
        [string[]]$AbiList,

        [int]$DensityDpi = 0
    )

    if ($ApkFiles.Count -le 1) { return [System.IO.FileInfo[]]$ApkFiles }

    $abiTokens = @($AbiList | ForEach-Object { $_.Trim().Replace('-', '_') } | Where-Object { $_ -ne '' })

    $getNameToken = {
        param([string]$FileName, [string]$Pattern)
        $match = [regex]::Match($FileName, $Pattern)
        if ($match.Success) { return $match.Groups[1].Value.ToLowerInvariant() }
        return $null
    }

    # Preferred ABI: first device ABI (in device preference order) present in the bundle.
    $keptAbiToken = $null
    if ($abiTokens.Count -gt 0) {
        $presentAbiTokens = @($ApkFiles | ForEach-Object { & $getNameToken $_.Name $script:BundleAbiPattern } | Where-Object { $null -ne $_ })
        foreach ($token in $abiTokens) {
            if ($presentAbiTokens -contains $token) { $keptAbiToken = $token; break }
        }
    }

    # Closest density bucket to the device density (ties go to the higher bucket).
    $densityBuckets = [ordered]@{ ldpi = 120; mdpi = 160; tvdpi = 213; hdpi = 240; xhdpi = 320; xxhdpi = 480; xxxhdpi = 640 }
    $keptDensityToken = $null
    if ($DensityDpi -gt 0) {
        $bestDiff = [int]::MaxValue
        $bestBucket = -1
        foreach ($bucketName in $densityBuckets.Keys) {
            $diff = [math]::Abs($densityBuckets[$bucketName] - $DensityDpi)
            if ($diff -lt $bestDiff -or ($diff -eq $bestDiff -and $densityBuckets[$bucketName] -gt $bestBucket)) {
                $bestDiff = $diff
                $bestBucket = $densityBuckets[$bucketName]
                $keptDensityToken = $bucketName
            }
        }
    }

    $selected = @()
    foreach ($file in $ApkFiles) {
        if ($file.Name -match $script:BundleBaseApkPattern) { $selected += $file; continue }

        $abiToken = & $getNameToken $file.Name $script:BundleAbiPattern
        if ($null -ne $abiToken) {
            if ($abiTokens.Count -eq 0) { $selected += $file }
            elseif ($null -ne $keptAbiToken -and $abiToken -eq $keptAbiToken) { $selected += $file }
            continue
        }

        $densityToken = & $getNameToken $file.Name $script:BundleDensityPattern
        if ($null -ne $densityToken -and $densityToken -ne 'anydpi' -and $null -ne $keptDensityToken -and $densityToken -ne $keptDensityToken) { continue }

        $selected += $file
    }
    return $selected
}

# Device ABI preference list, e.g. arm64-v8a,armeabi-v7a,armeabi (empty when unknown).
function Get-TargetDeviceAbi {
    [CmdletBinding()]
    [OutputType([string[]])]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateNotNullOrEmpty()]
        [string]$TargetDevice
    )

    try {
        $result = Invoke-AdbCommandEx -ArgumentString "-s `"$TargetDevice`" shell getprop ro.product.cpu.abilist" -TimeoutSeconds 15
        $line = (@($result.Output -split "`r?`n") | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | Select-Object -First 1)
        if ([string]::IsNullOrWhiteSpace($line)) { return [string[]]@() }
        $knownAbis = @('arm64-v8a', 'armeabi-v7a', 'armeabi', 'x86_64', 'x86', 'mips64', 'mips', 'riscv64')
        return [string[]]@($line.Trim() -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $knownAbis -contains $_ })
    } catch {
        Write-Debug $_
        return [string[]]@()
    }
}

# Device screen density in dpi (0 when unknown). An "Override density" (wm) wins.
function Get-TargetDeviceDensity {
    [CmdletBinding()]
    [OutputType([int])]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateNotNullOrEmpty()]
        [string]$TargetDevice
    )

    try {
        $result = Invoke-AdbCommandEx -ArgumentString "-s `"$TargetDevice`" shell wm density" -TimeoutSeconds 15
        $overrideDensity = $null
        $physicalDensity = $null
        foreach ($line in ($result.Output -split "`r?`n")) {
            if ($line -match 'Override density:\s*(\d+)') { $overrideDensity = [int]$Matches[1] }
            elseif ($line -match 'Physical density:\s*(\d+)') { $physicalDensity = [int]$Matches[1] }
        }
        if ($null -ne $overrideDensity) { return $overrideDensity }
        if ($null -ne $physicalDensity) { return $physicalDensity }

        $propResult = Invoke-AdbCommandEx -ArgumentString "-s `"$TargetDevice`" shell getprop ro.sf.lcd_density" -TimeoutSeconds 15
        $propLine = (@($propResult.Output -split "`r?`n") | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | Select-Object -First 1)
        $densityValue = 0
        if ($null -ne $propLine -and [int]::TryParse($propLine.Trim(), [ref]$densityValue)) { return $densityValue }
        return 0
    } catch {
        Write-Debug $_
        return 0
    }
}

# Build the adb argument string for install-multiple (options before the APK paths).
function Get-InstallMultipleArgument {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateNotNullOrEmpty()]
        [string]$TargetDevice,

        [Parameter(Mandatory = $true)]
        [AllowEmptyCollection()]
        [System.IO.FileInfo[]]$ApkFiles,

        [bool]$Reinstall = $false,

        [Parameter(Mandatory = $true)]
        [ValidateNotNullOrEmpty()]
        [string]$InstallerSource
    )

    $argumentString = "-s `"$TargetDevice`" install-multiple"
    if ($Reinstall) { $argumentString += " -r" }
    $argumentString += " -i `"$InstallerSource`""
    foreach ($file in $ApkFiles) { $argumentString += " `"$($file.FullName)`"" }
    return $argumentString
}

# Parse `ps -A` output into the PIDs belonging to a package (main process plus
# `:suffix` subprocesses). NAME is the last column, PID the second column.
function Get-ProcessIdFromPsOutput {
    [CmdletBinding()]
    [OutputType([string[]])]
    param(
        [AllowNull()]
        [AllowEmptyString()]
        [string]$PsOutput,

        [Parameter(Mandatory = $true)]
        [ValidateNotNullOrEmpty()]
        [string]$PackageName
    )

    $processIds = @()
    if ([string]::IsNullOrWhiteSpace($PsOutput)) { return [string[]]@() }

    foreach ($line in ($PsOutput -split "`r?`n")) {
        $trimmedLine = $line.Trim()
        if ([string]::IsNullOrWhiteSpace($trimmedLine)) { continue }
        $parts = @($trimmedLine -split '\s+' | Where-Object { $_ -ne '' })
        if ($parts.Count -lt 2) { continue }

        $candidateId = $parts[1]
        $processName = $parts[$parts.Count - 1]
        if ($candidateId -notmatch '^\d+$') { continue }
        if ($processName -eq $PackageName -or $processName.StartsWith("$PackageName`:")) {
            if ($processIds -notcontains $candidateId) { $processIds += $candidateId }
        }
    }
    return [string[]]$processIds
}

# Extract the PID column from a default-format logcat line
# ("MM-DD HH:MM:SS.mmm <pid> <tid> ..."), or $null when the line has none.
function Get-LogcatLineProcessId {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowNull()]
        [AllowEmptyString()]
        [string]$Line
    )

    if ([string]::IsNullOrWhiteSpace($Line)) { return $null }
    $pidMatch = [regex]::Match($Line, '^\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\.\d{3}\s+(\d+)\b')
    if (-not $pidMatch.Success) { return $null }
    return $pidMatch.Groups[1].Value
}

# Resolve a package's current PIDs on the device (`ps -A`, falling back to `pidof`).
function Get-PackageProcessId {
    [CmdletBinding()]
    [OutputType([string[]])]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateNotNullOrEmpty()]
        [string]$TargetDevice,

        [Parameter(Mandatory = $true)]
        [ValidateNotNullOrEmpty()]
        [string]$PackageName
    )

    try {
        $psResult = Invoke-AdbCommandEx -ArgumentString "-s `"$TargetDevice`" shell ps -A" -TimeoutSeconds 15
        $processIds = @(Get-ProcessIdFromPsOutput -PsOutput $psResult.Output -PackageName $PackageName)
        if ($processIds.Count -gt 0) { return [string[]]$processIds }

        $pidofResult = Invoke-AdbCommandEx -ArgumentString "-s `"$TargetDevice`" shell pidof `"$PackageName`"" -TimeoutSeconds 15
        $pidofIds = @($pidofResult.Output -split '\s+' | Where-Object { $_ -match '^\d+$' })
        return [string[]]$pidofIds
    } catch {
        Write-Debug $_
        return [string[]]@()
    }
}

# =======================================================================================
# ADB update check (Settings menu + throttled automatic check at startup)
# The lookup itself is a self-contained scriptblock so it can run unchanged in a
# background runspace: the UI never freezes waiting for Google's repository XML
# (~390 KB). Stable (channel-0) and overall (incl. canary) versions are reported
# separately as "stable|overall|stableArchive|overallArchive" so pre-release
# builds are labelled as such and can be downloaded by their exact archive name.
# =======================================================================================
$script:AdbUpdateCheckInFlight = $null
$script:AdbUpdateCheckTimer = $null
$script:AdbUpdateStatePath = $null

$script:AdbLatestVersionScriptBlock = {
    try {
        try {
            [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
            if ([enum]::GetNames([Net.SecurityProtocolType]) -contains "Tls13") {
                [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls13
            }
        } catch { Write-Debug $_ }

        $response = Invoke-WebRequest -Uri "https://dl.google.com/android/repository/repository2-1.xml" -UseBasicParsing -TimeoutSec 30 -ErrorAction Stop
        [xml]$repository = $response.Content

        $stableVersion = $null
        $overallVersion = $null
        $stableArchiveFile = ""
        $overallArchiveFile = ""
        $platformPackages = $repository.SelectNodes("//*[local-name()='remotePackage' and @path='platform-tools']")
        foreach ($package in $platformPackages) {
            $channelNode = $package.SelectSingleNode("./*[local-name()='channelRef']")
            $channelRef = if ($null -ne $channelNode) { $channelNode.GetAttribute("ref") } else { "" }
            # channel-0 is the stable channel; anything else is beta/dev/canary
            # (e.g. platform-tools r37.0.4 canary while stable is still r37.0.3).
            $isStablePackage = ([string]::IsNullOrWhiteSpace($channelRef) -or $channelRef -eq "channel-0")

            $candidate = $null
            $candidateFile = ""
            foreach ($urlNode in $package.SelectNodes(".//*[local-name()='url']")) {
                $archiveName = $urlNode.InnerText.Trim()
                $urlMatch = [regex]::Match($archiveName, '^platform-tools_r([0-9]+(?:\.[0-9]+)+)-win\.zip$')
                if ($urlMatch.Success) {
                    $urlCandidate = $null
                    if ([version]::TryParse($urlMatch.Groups[1].Value, [ref]$urlCandidate)) {
                        $candidate = $urlCandidate
                        $candidateFile = $archiveName
                    }
                    break
                }
            }
            if ($null -eq $candidate) {
                $revisionNode = $package.SelectSingleNode("./*[local-name()='revision']")
                if ($null -ne $revisionNode) {
                    $revisionCandidate = $null
                    if ([version]::TryParse($revisionNode.InnerText.Trim(), [ref]$revisionCandidate)) { $candidate = $revisionCandidate }
                }
            }

            if ($null -ne $candidate) {
                if ($null -eq $overallVersion -or $candidate -gt $overallVersion) {
                    $overallVersion = $candidate
                    $overallArchiveFile = $candidateFile
                }
                if ($isStablePackage -and ($null -eq $stableVersion -or $candidate -gt $stableVersion)) {
                    $stableVersion = $candidate
                    $stableArchiveFile = $candidateFile
                }
            }
        }

        if ($null -eq $stableVersion -and $null -eq $overallVersion) { return $null }
        $stableText = if ($null -ne $stableVersion) { $stableVersion.ToString() } else { "" }
        $overallText = if ($null -ne $overallVersion) { $overallVersion.ToString() } else { "" }
        return "$stableText|$overallText|$stableArchiveFile|$overallArchiveFile"
    } catch {
        return $null
    }
}

# Installed platform-tools version parsed from `adb version` ("Version 37.0.3-...").
function Get-LocalAdbVersion {
    [CmdletBinding()]
    [OutputType([System.Version])]
    param()

    try {
        $versionResult = Invoke-AdbCommandEx -ArgumentString "version" -TimeoutSeconds 15
        # `adb version` prints two lines: the client version first
        # ("Android Debug Bridge version 1.0.41"), then the platform-tools
        # revision ("Version 37.0.3-16887417") that matches the repository
        # version. Prefer the standalone "Version ..." line.
        if ($versionResult.Output -match '(?m)^Version\s+([0-9]+(?:\.[0-9]+)+)') {
            return [version]$Matches[1]
        }
        if ($versionResult.Output -match 'version\s+([0-9]+(?:\.[0-9]+)+)') {
            return [version]$Matches[1]
        }
    } catch {
        Write-Debug $_
    }
    return $null
}

# Automatic checks are throttled: due when the state file is missing/corrupt or
# the last completed check is at least $IntervalDays old.
function Test-AdbUpdateCheckDue {
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [AllowNull()]
        [AllowEmptyString()]
        [string]$StatePath,

        [int]$IntervalDays = 7
    )

    if ([string]::IsNullOrWhiteSpace($StatePath)) { return $true }
    if (-not (Test-Path $StatePath)) { return $true }

    try {
        $firstLine = (Get-Content -Path $StatePath -TotalCount 1 -ErrorAction Stop | Select-Object -First 1)
        $lastCheck = [DateTimeOffset]::Parse($firstLine.Trim(), [System.Globalization.CultureInfo]::InvariantCulture)
        return (([DateTimeOffset]::UtcNow - $lastCheck).TotalDays -ge $IntervalDays)
    } catch {
        Write-Debug $_
        return $true
    }
}

function Save-AdbUpdateCheckState {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [AllowNull()]
        [AllowEmptyString()]
        [string]$StatePath,

        [AllowNull()]
        [AllowEmptyString()]
        [string]$LatestVersion
    )

    if ([string]::IsNullOrWhiteSpace($StatePath)) { return }
    if (-not $PSCmdlet.ShouldProcess($StatePath, "Save ADB update check state")) { return }

    try {
        $stateDirectory = [System.IO.Path]::GetDirectoryName([System.IO.Path]::GetFullPath($StatePath))
        if (-not (Test-Path $stateDirectory)) { New-Item -ItemType Directory -Path $stateDirectory -Force | Out-Null }
        $stateLines = @([DateTime]::UtcNow.ToString("o"), [string]$LatestVersion)
        Set-Content -Path $StatePath -Value $stateLines -Encoding Ascii -ErrorAction Stop
    } catch {
        Write-Debug $_
    }
}

# Classify an update-check result against the installed version. $LatestText is
# the background scriptblock output ("stable|overall|stableArchive|overallArchive",
# version sides may be empty); a bare version string is also accepted and treated
# as both stable and overall. Archive file names come from the repository feed so
# the exact versioned download URL can be built for in-app installation.
function Get-AdbUpdateDecision {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [System.Version]$LocalVersion,

        [AllowNull()]
        [AllowEmptyString()]
        [string]$LatestText
    )

    $stableVersion = $null
    $overallVersion = $null
    $stableArchiveFile = ""
    $overallArchiveFile = ""
    if (-not [string]::IsNullOrWhiteSpace($LatestText)) {
        $parts = $LatestText.Trim() -split '\|'
        if ($parts.Count -ge 1 -and -not [string]::IsNullOrWhiteSpace($parts[0])) {
            [void][version]::TryParse($parts[0].Trim(), [ref]$stableVersion)
        }
        if ($parts.Count -ge 2 -and -not [string]::IsNullOrWhiteSpace($parts[1])) {
            [void][version]::TryParse($parts[1].Trim(), [ref]$overallVersion)
        }
        if ($parts.Count -ge 3) { $stableArchiveFile = $parts[2].Trim() }
        if ($parts.Count -ge 4) { $overallArchiveFile = $parts[3].Trim() }
    }
    $stableWasReported = ($null -ne $stableVersion)
    if ($null -eq $overallVersion) { $overallVersion = $stableVersion }
    if ($null -eq $stableVersion) { $stableVersion = $overallVersion }
    if ([string]::IsNullOrWhiteSpace($stableArchiveFile) -and $null -ne $stableVersion) {
        $stableArchiveFile = "platform-tools_r$stableVersion-win.zip"
    }
    if ([string]::IsNullOrWhiteSpace($overallArchiveFile) -and $null -ne $overallVersion) {
        $overallArchiveFile = "platform-tools_r$overallVersion-win.zip"
    }

    $kind = 'CheckFailed'
    if ($null -ne $overallVersion) {
        if ($stableWasReported -and $stableVersion -gt $LocalVersion) {
            $kind = 'StableUpdate'
        } elseif ($overallVersion -gt $LocalVersion) {
            $kind = 'CanaryUpdate'
        } else {
            $kind = 'UpToDate'
        }
    }

    return [PSCustomObject]@{
        Kind               = $kind
        LocalVersion       = $LocalVersion
        StableVersion      = $stableVersion
        OverallVersion     = $overallVersion
        StableArchiveFile  = $stableArchiveFile
        OverallArchiveFile = $overallArchiveFile
    }
}

function Open-AdbDownloadPage {
    [CmdletBinding()]
    param()

    try { Start-Process "https://developer.android.com/tools/releases/platform-tools" | Out-Null } catch { Write-Debug $_ }
}

# Install a chosen Platform Tools archive in-app via Install-PlatformToolsPackage
# (the same validated downloader used by first-run bootstrap). The browser is
# only offered as a fallback if the automatic installation fails.
function Install-AdbUpdate {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateNotNullOrEmpty()]
        [string]$ArchiveFile,

        [Parameter(Mandatory = $true)]
        [System.Version]$TargetVersion,

        [string]$ChannelLabel = "stable"
    )

    Write-AppLog "Downloading Android Platform Tools $TargetVersion ($ChannelLabel) and installing..."
    try {
        $downloadUrl = "https://dl.google.com/android/repository/$ArchiveFile"
        $installed = Install-PlatformToolsPackage -DownloadUrl $downloadUrl
        if (-not $installed) { throw "Android Platform Tools installation did not complete." }

        $newVersion = Get-LocalAdbVersion
        Write-AppLog "Android Platform Tools updated successfully (version $newVersion)."
        [void][System.Windows.Forms.MessageBox]::Show("Android Platform Tools version $newVersion installed successfully.`n`nNo restart is required. Wireless devices may need to reconnect; Automatic connection mode will rediscover them.", "ADB Updated", [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Information)
    } catch {
        Write-AppLog "ADB update failed: $($_.Exception.Message)"
        $fallbackChoice = [System.Windows.Forms.MessageBox]::Show("Automatic installation of Android Platform Tools $TargetVersion failed:`n$($_.Exception.Message)`n`nOpen the official download page instead?", "ADB Update Failed", [System.Windows.Forms.MessageBoxButtons]::YesNo, [System.Windows.Forms.MessageBoxIcon]::Error)
        if ($fallbackChoice -eq [System.Windows.Forms.DialogResult]::Yes) { Open-AdbDownloadPage }
    }
}

# Start a background ADB update check. Returns $false when nothing was started
# (already running, local version unknown, or -WhatIf). Manual requests upgrade an
# in-flight automatic check so the user still gets feedback when it completes.
function Start-AdbUpdateCheck {
    [CmdletBinding(SupportsShouldProcess = $true)]
    [OutputType([bool])]
    param([bool]$IsManual = $false)

    if ($null -ne $script:AdbUpdateCheckInFlight) {
        if ($IsManual) { $script:AdbUpdateCheckInFlight.IsManual = $true }
        return $true
    }

    $localVersion = Get-LocalAdbVersion
    if ($null -eq $localVersion) {
        Write-AppLog "ADB update check failed: could not determine the installed ADB version."
        if ($IsManual) {
            [void][System.Windows.Forms.MessageBox]::Show("Could not determine the installed ADB version. Please make sure adb.exe is available and try again.", "ADB Update Check", [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Error)
        }
        return $false
    }

    if (-not $PSCmdlet.ShouldProcess("Android Platform Tools repository", "Check for updates")) { return $false }

    $runspacePowerShell = [PowerShell]::Create()
    try {
        [void]$runspacePowerShell.AddScript($script:AdbLatestVersionScriptBlock.ToString())
        $asyncResult = $runspacePowerShell.BeginInvoke()
    } catch {
        Write-Debug $_
        $runspacePowerShell.Dispose()
        Write-AppLog "ADB update check failed to start: $($_.Exception.Message)"
        if ($IsManual) {
            [void][System.Windows.Forms.MessageBox]::Show("Failed to start the update check: $($_.Exception.Message)", "ADB Update Check", [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Error)
        }
        return $false
    }

    $script:AdbUpdateCheckInFlight = [PSCustomObject]@{
        PowerShell  = $runspacePowerShell
        AsyncResult = $asyncResult
        LocalVersion = $localVersion
        IsManual     = $IsManual
    }
    return $true
}

# Poll helper for the UI timer: consumes the background result exactly once,
# records the check state, and shows the update prompt only for a newer version.
function Complete-AdbUpdateCheck {
    [CmdletBinding()]
    param()

    $inFlight = $script:AdbUpdateCheckInFlight
    if ($null -eq $inFlight) { return }
    if (-not $inFlight.AsyncResult.IsCompleted) { return }

    $localVersion = $inFlight.LocalVersion
    $isManual = $inFlight.IsManual
    $latestText = $null
    try {
        $outputs = @($inFlight.PowerShell.EndInvoke($inFlight.AsyncResult))
        if ($outputs.Count -gt 0) { $latestText = [string]$outputs[0] }
    } catch {
        Write-Debug $_
    } finally {
        try { $inFlight.PowerShell.Dispose() } catch { Write-Debug $_ }
        $script:AdbUpdateCheckInFlight = $null
    }

    Save-AdbUpdateCheckState -StatePath $script:AdbUpdateStatePath -LatestVersion $latestText

    $decision = Get-AdbUpdateDecision -LocalVersion $localVersion -LatestText $latestText

    # Every outcome writes a closing line to the log first, so the status never
    # stays stuck on "Checking for Android Platform Tools updates..." — the
    # popup (when shown) is only additional feedback.
    switch ($decision.Kind) {
        'StableUpdate' {
            Write-AppLog "New stable Android Platform Tools version available: $($decision.StableVersion) (installed: $localVersion)."
            $updateChoice = [System.Windows.Forms.MessageBox]::Show("A new stable Android Platform Tools version is available.`n`nLatest stable version: $($decision.StableVersion)`nYour version:            $localVersion`n`nDownload and install it now?", "ADB Update Available", [System.Windows.Forms.MessageBoxButtons]::YesNo, [System.Windows.Forms.MessageBoxIcon]::Information)
            if ($updateChoice -eq [System.Windows.Forms.DialogResult]::Yes) {
                Install-AdbUpdate -ArchiveFile $decision.StableArchiveFile -TargetVersion $decision.StableVersion -ChannelLabel "stable"
            }
        }
        'CanaryUpdate' {
            Write-AppLog "Android Platform Tools is up to date on the stable channel (version $localVersion; latest stable $($decision.StableVersion)). A newer canary version $($decision.OverallVersion) is available."
            $updateChoice = [System.Windows.Forms.MessageBox]::Show("A newer canary (pre-release) Android Platform Tools version is available.`n`nCanary version:       $($decision.OverallVersion)`nLatest stable version: $($decision.StableVersion)`nYour version:            $localVersion`n`nDownload and install the canary build now?", "ADB Canary Available", [System.Windows.Forms.MessageBoxButtons]::YesNo, [System.Windows.Forms.MessageBoxIcon]::Information)
            if ($updateChoice -eq [System.Windows.Forms.DialogResult]::Yes) {
                Install-AdbUpdate -ArchiveFile $decision.OverallArchiveFile -TargetVersion $decision.OverallVersion -ChannelLabel "canary"
            }
        }
        'CheckFailed' {
            Write-AppLog "ADB update check failed: could not reach Google's repository (retry via Settings > Check for ADB Updates)."
            if ($isManual) {
                [void][System.Windows.Forms.MessageBox]::Show("Could not check for updates right now. Please check your internet connection and try again.", "ADB Update Check", [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Warning)
            }
        }
        default {
            Write-AppLog "Android Platform Tools is already up to date (version $localVersion; latest stable $($decision.StableVersion))."
            if ($isManual) {
                [void][System.Windows.Forms.MessageBox]::Show("Android Platform Tools is already up to date.`n`nLatest stable version: $($decision.StableVersion)`nYour version:            $localVersion", "ADB Up to Date", [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Information)
            }
        }
    }
}

# Active source-connection mode: 'Automatic', 'Usb', or 'Wireless'.
# Automatic is the fallback whenever no explicit mode is checked.
function Get-ConnectionMode {
    [CmdletBinding()]
    [OutputType([string])]
    param()

    if ($null -ne $menuAuto -and $menuAuto.Checked) { return 'Automatic' }
    if ($null -ne $menuUsb -and $menuUsb.Checked) { return 'Usb' }
    if ($null -ne $menuWifi -and $menuWifi.Checked) { return 'Wireless' }
    return 'Automatic'
}

# Human-readable mode label for device-not-found messages.
function Get-ConnectionModeText {
    [CmdletBinding()]
    [OutputType([string])]
    param()

    switch (Get-ConnectionMode) {
        'Usb' { return 'USB Cable' }
        'Wireless' { return 'Wireless' }
        default { return 'USB/Wireless' }
    }
}

# Dynamically parse the target device based on the active connection mode setting.
# Automatic mode tries USB Cable first, then Local Wi-Fi; when neither is listed yet
# it runs one mDNS rediscovery pass (same wait as the manual Wi-Fi scan) and retries.
function Get-TargetDevice {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowNull()]
        [AllowEmptyString()]
        [string]$Mode
    )

    if ([string]::IsNullOrWhiteSpace($Mode)) { $Mode = Get-ConnectionMode }

    $selectDevice = {
        param([string]$DevicesOutput, [string]$SelectedMode)

        [string[]]$allLines = $DevicesOutput -split "`r?`n"
        [string[]]$validDevices = $allLines | Where-Object { $_ -match "`tdevice$" }
        $usbDevs = @($validDevices | Where-Object { $_ -notmatch $script:PATTERN_WIFI_DEVICE -and $_ -notmatch $script:PATTERN_IP_PORT })
        $wifiDevs = @($validDevices | Where-Object { $_ -match $script:PATTERN_WIFI_DEVICE -or $_ -match $script:PATTERN_IP_PORT })

        $selected = $null
        switch ($SelectedMode) {
            'Usb' { if ($usbDevs.Count -gt 0) { $selected = $usbDevs[0] } }
            'Wireless' { if ($wifiDevs.Count -gt 0) { $selected = $wifiDevs[0] } }
            default {
                if ($usbDevs.Count -gt 0) { $selected = $usbDevs[0] }
                elseif ($wifiDevs.Count -gt 0) { $selected = $wifiDevs[0] }
            }
        }

        if ([string]::IsNullOrWhiteSpace($selected)) { return '' }
        return ($selected -split "`t")[0].Trim()
    }

    $devicesOut = Invoke-AdbCommand "devices" -TimeoutSeconds 15
    $targetDevice = & $selectDevice $devicesOut $Mode

    if ($Mode -eq 'Automatic' -and [string]::IsNullOrEmpty($targetDevice)) {
        Invoke-AdbCommand "devices" -TimeoutSeconds 15 | Out-Null
        Invoke-UiDelay -Milliseconds 5000
        $devicesOut = Invoke-AdbCommand "devices" -TimeoutSeconds 15
        $targetDevice = & $selectDevice $devicesOut $Mode
    }

    return $targetDevice
}

$menuAuto.Add_Click({
    if (-not $menuAuto.Checked) {
        $menuAuto.Checked = $true
        $menuUsb.Checked = $false
        $menuWifi.Checked = $false
        Write-AppLog "--------------------------------"
        Write-AppLog "Switched to Automatic mode (USB Cable first, then Local Wi-Fi)."
    }
})

$menuUsb.Add_Click({
    if (-not $menuUsb.Checked) {
        $menuUsb.Checked = $true
        $menuAuto.Checked = $false
        $menuWifi.Checked = $false
        Write-AppLog "--------------------------------"
        Write-AppLog "Switched to USB Cable mode."
        Write-AppLog "Disconnecting active wireless sessions..."
        $discResult = Invoke-AdbCommand "disconnect"
        Write-AppLog $discResult
    }
})

$menuWifi.Add_Click({
    Write-AppLog "--------------------------------"
    Write-AppLog "Switching to Wireless Mode..."
    Write-AppLog "Scanning network via mDNS (please wait 5 seconds)..."

    $form.Cursor = [System.Windows.Forms.Cursors]::WaitCursor
    Invoke-AdbCommand "devices" -TimeoutSeconds 15 | Out-Null
    Invoke-UiDelay -Milliseconds 5000

    $targetDev = Get-TargetDevice -Mode 'Wireless'
    $autoDetected = -not [string]::IsNullOrEmpty($targetDev)

    $form.Cursor = [System.Windows.Forms.Cursors]::Default

    if ($autoDetected) {
        $menuAuto.Checked = $false
        $menuUsb.Checked = $false
        $menuWifi.Checked = $true
        Write-AppLog "Success: Auto-detected wireless device -> $targetDev"
        [void][System.Windows.Forms.MessageBox]::Show("Wireless device automatically detected!`n`nDevice ID: $targetDev`n`nNo manual IP input is needed.", "mDNS Discovery Successful", [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Information)
    } else {
        Write-AppLog "Notice: Auto-discovery failed or delayed."
        Write-AppLog "Launching Manual IP Fallback dialog..."

        $wifiForm = New-Object System.Windows.Forms.Form
        $wifiForm.Text = "Connect Wi-Fi Debugging"
        $wifiForm.Size = New-Object System.Drawing.Size(430, 200)
        $wifiForm.StartPosition = "CenterParent"
        $wifiForm.FormBorderStyle = [System.Windows.Forms.FormBorderStyle]::FixedDialog
        $wifiForm.MaximizeBox = $false
        $wifiForm.MinimizeBox = $false
        Enable-DoubleBuffer $wifiForm

        $wifiForm.Add_HandleCreated({
            Invoke-TitleBarTheme $wifiForm $chkDarkMode.Checked
        })

        if ($chkDarkMode.Checked) {
            $wifiForm.BackColor = [System.Drawing.Color]::FromArgb(32, 32, 32)
            $wifiForm.ForeColor = [System.Drawing.Color]::White
        }

        $lblWifi = New-Object System.Windows.Forms.Label
        $lblWifi.Text = "Auto-discovery failed. Enter IP:Port manually, or click Retry to scan again.`nIf your device has never been connected to this computer before, click 'Pair Device'."
        $lblWifi.Location = New-Object System.Drawing.Point(20, 15)
        $lblWifi.Size = New-Object System.Drawing.Size(380, 50)
        $wifiForm.Controls.Add($lblWifi)

        $txtWifi = New-Object System.Windows.Forms.TextBox
        $txtWifi.Location = New-Object System.Drawing.Point(20, 70)
        $txtWifi.Size = New-Object System.Drawing.Size(370, 20)
        if ($chkDarkMode.Checked) {
            $txtWifi.BackColor = [System.Drawing.Color]::FromArgb(45, 45, 48)
            $txtWifi.ForeColor = [System.Drawing.Color]::White
        }
        $wifiForm.Controls.Add($txtWifi)

        $btnRetry = New-Object System.Windows.Forms.Button
        $btnRetry.Text = "Retry"
        $btnRetry.Location = New-Object System.Drawing.Point(20, 105)
        $btnRetry.Size = New-Object System.Drawing.Size(100, 28)

        $btnPair = New-Object System.Windows.Forms.Button
        $btnPair.Text = "Pair Device"
        $btnPair.Location = New-Object System.Drawing.Point(130, 105)
        $btnPair.Size = New-Object System.Drawing.Size(120, 28)

        $btnOk = New-Object System.Windows.Forms.Button
        $btnOk.Text = "Connect"
        $btnOk.DialogResult = [System.Windows.Forms.DialogResult]::OK
        $btnOk.Location = New-Object System.Drawing.Point(260, 105)
        $btnOk.Size = New-Object System.Drawing.Size(130, 28)

        if ($chkDarkMode.Checked) {
            $flatBtns = @($btnRetry, $btnPair, $btnOk)
            foreach ($b in $flatBtns) {
                $b.FlatStyle = [System.Windows.Forms.FlatStyle]::Flat
                $b.BackColor = [System.Drawing.Color]::FromArgb(60, 60, 65)
                $b.FlatAppearance.BorderColor = [System.Drawing.Color]::FromArgb(80, 80, 80)
                $b.ForeColor = [System.Drawing.Color]::White
            }
        }

        $wifiForm.Controls.AddRange(@($btnRetry, $btnPair, $btnOk))
        $wifiForm.AcceptButton = $btnOk

        # Sub-menu for pairing Android 11+ devices via secure 6-digit codes
        $btnPair.Add_Click({
            $pairForm = New-Object System.Windows.Forms.Form
            $pairForm.Text = "Pair New Device"
            $pairForm.Size = New-Object System.Drawing.Size(360, 230)
            $pairForm.StartPosition = "CenterParent"
            $pairForm.FormBorderStyle = [System.Windows.Forms.FormBorderStyle]::FixedDialog
            $pairForm.MaximizeBox = $false
            $pairForm.MinimizeBox = $false
            Enable-DoubleBuffer $pairForm

            $pairForm.Add_HandleCreated({
                Invoke-TitleBarTheme $pairForm $chkDarkMode.Checked
            })

            if ($chkDarkMode.Checked) {
                $pairForm.BackColor = [System.Drawing.Color]::FromArgb(32, 32, 32)
                $pairForm.ForeColor = [System.Drawing.Color]::White
            }

            $lblPairDesc = New-Object System.Windows.Forms.Label
            $lblPairDesc.Text = "Enter the Pairing IP:Port and the 6-digit code`nshown on your Android device."
            $lblPairDesc.Location = New-Object System.Drawing.Point(20, 15)
            $lblPairDesc.Size = New-Object System.Drawing.Size(300, 35)
            $pairForm.Controls.Add($lblPairDesc)

            $lblPairIp = New-Object System.Windows.Forms.Label
            $lblPairIp.Text = "Pairing IP:Port"
            $lblPairIp.Location = New-Object System.Drawing.Point(20, 60)
            $lblPairIp.Size = New-Object System.Drawing.Size(100, 20)
            $pairForm.Controls.Add($lblPairIp)

            $txtPairIp = New-Object System.Windows.Forms.TextBox
            $txtPairIp.Location = New-Object System.Drawing.Point(120, 58)
            $txtPairIp.Size = New-Object System.Drawing.Size(200, 20)

            $lblPairCode = New-Object System.Windows.Forms.Label
            $lblPairCode.Text = "6-Digit Code"
            $lblPairCode.Location = New-Object System.Drawing.Point(20, 95)
            $lblPairCode.Size = New-Object System.Drawing.Size(100, 20)
            $pairForm.Controls.Add($lblPairCode)

            $txtPairCode = New-Object System.Windows.Forms.TextBox
            $txtPairCode.Location = New-Object System.Drawing.Point(120, 93)
            $txtPairCode.Size = New-Object System.Drawing.Size(200, 20)

            if ($chkDarkMode.Checked) {
                $txtPairIp.BackColor = [System.Drawing.Color]::FromArgb(45, 45, 48)
                $txtPairIp.ForeColor = [System.Drawing.Color]::White
                $txtPairCode.BackColor = [System.Drawing.Color]::FromArgb(45, 45, 48)
                $txtPairCode.ForeColor = [System.Drawing.Color]::White
            }

            $pairForm.Controls.AddRange(@($txtPairIp, $txtPairCode))

            $btnExecutePair = New-Object System.Windows.Forms.Button
            $btnExecutePair.Text = "Execute Pair"
            $btnExecutePair.Location = New-Object System.Drawing.Point(190, 140)
            $btnExecutePair.Size = New-Object System.Drawing.Size(130, 28)

            if ($chkDarkMode.Checked) {
                $btnExecutePair.FlatStyle = [System.Windows.Forms.FlatStyle]::Flat
                $btnExecutePair.BackColor = [System.Drawing.Color]::FromArgb(60, 60, 65)
                $btnExecutePair.FlatAppearance.BorderColor = [System.Drawing.Color]::FromArgb(80, 80, 80)
                $btnExecutePair.ForeColor = [System.Drawing.Color]::White
            }

            $btnExecutePair.Add_Click({
                $ip = $txtPairIp.Text.Trim()
                $code = $txtPairCode.Text.Trim()

                if ([string]::IsNullOrWhiteSpace($ip) -or [string]::IsNullOrWhiteSpace($code)) {
                    [void][System.Windows.Forms.MessageBox]::Show("Please enter both the IP:Port and the pairing code.", "Input Required", [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Warning)
                    return
                }

                $pairForm.Cursor = [System.Windows.Forms.Cursors]::WaitCursor
                $btnExecutePair.Enabled = $false

                Write-AppLog "Attempting to pair with $ip using code $code..."
                $pairResult = Invoke-AdbCommand "pair $ip $code"
                Write-AppLog "Pairing Result: $pairResult"

                $pairForm.Cursor = [System.Windows.Forms.Cursors]::Default
                $btnExecutePair.Enabled = $true

                if ($pairResult -match "Successfully paired") {
                    [void][System.Windows.Forms.MessageBox]::Show("Device paired successfully!`n`nYou can now close this window and enter the Connection IP:Port in the main dialog to connect.", "Pairing Successful", [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Information)
                    $pairForm.Close()
                } else {
                    [void][System.Windows.Forms.MessageBox]::Show("Pairing failed. Please verify the IP, Port, and Code are correct and the device is on the same network.`n`nADB Output:`n$pairResult", "Pairing Error", [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Error)
                }
            })

            $pairForm.Controls.Add($btnExecutePair)
            $pairForm.AcceptButton = $btnExecutePair

            [void]$pairForm.ShowDialog()
            $pairForm.Dispose()
        })

        $btnRetry.Add_Click({
            $wifiForm.Cursor = [System.Windows.Forms.Cursors]::WaitCursor
            $btnRetry.Enabled = $false
            $btnPair.Enabled = $false
            $btnOk.Enabled = $false
            $txtWifi.Enabled = $false

            Write-AppLog "Retrying mDNS auto-discovery (wait 5 seconds)..."
            Invoke-AdbCommand "devices" -TimeoutSeconds 15 | Out-Null
            Invoke-UiDelay -Milliseconds 5000

            $retryDev = Get-TargetDevice -Mode 'Wireless'
            $retryDetected = -not [string]::IsNullOrEmpty($retryDev)

            $wifiForm.Cursor = [System.Windows.Forms.Cursors]::Default

            if ($retryDetected) {
                $menuAuto.Checked = $false
                $menuUsb.Checked = $false
                $menuWifi.Checked = $true
                Write-AppLog "Success: Auto-detected wireless device on retry -> $retryDev"
                [void][System.Windows.Forms.MessageBox]::Show("Device successfully detected on retry!`n`nDevice ID: $retryDev", "Discovery Successful", [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Information)

                $wifiForm.DialogResult = [System.Windows.Forms.DialogResult]::Ignore
                $wifiForm.Close()
            } else {
                Write-AppLog "Retry failed. Device still not found."
                $btnRetry.Enabled = $true
                $btnPair.Enabled = $true
                $btnOk.Enabled = $true
                $txtWifi.Enabled = $true
                [void][System.Windows.Forms.MessageBox]::Show("Still cannot find the device automatically.`n`nPlease ensure your Android device and PC are on the same network and Wireless Debugging is currently active.", "Retry Failed", [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Warning)
            }
        })

        try {
            if ($wifiForm.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) {
                $ipAddress = $txtWifi.Text.Trim()
                if (-not [string]::IsNullOrWhiteSpace($ipAddress)) {
                    $form.Cursor = [System.Windows.Forms.Cursors]::WaitCursor
                    Write-AppLog "Connecting to $ipAddress..."
                    $connResult = Invoke-AdbCommand "connect $ipAddress"
                    Write-AppLog "Result: $connResult"
                    $form.Cursor = [System.Windows.Forms.Cursors]::Default

                    if ($connResult -match "connected" -or $connResult -match "already connected") {
                        $menuAuto.Checked = $false
                        $menuUsb.Checked = $false
                        $menuWifi.Checked = $true
                        Write-AppLog "Success: Switched to Wireless mode manually."
                    } else {
                        [void][System.Windows.Forms.MessageBox]::Show("Failed to connect to $ipAddress. Please check your network and ensure Wireless Debugging is active.`n`nIf this is a new device, click 'Pair Device' first.", "Connection Failed", [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Warning)
                    }
                }
            }
        }
        finally {
            $wifiForm.Dispose()
        }
    }
})

$menuCheckAdb.Add_Click({
    Write-AppLog "Checking for Android Platform Tools updates..."
    if (Start-AdbUpdateCheck -IsManual $true) {
        $form.Cursor = [System.Windows.Forms.Cursors]::WaitCursor
        if ($null -ne $script:AdbUpdateCheckTimer) { $script:AdbUpdateCheckTimer.Start() }
    }
})

[void]$menuSource.DropDownItems.Add($menuAuto)
[void]$menuSource.DropDownItems.Add($menuUsb)
[void]$menuSource.DropDownItems.Add($menuWifi)
[void]$menuSettings.DropDownItems.Add($menuSource)
[void]$menuSettings.DropDownItems.Add($menuCheckAdb)

$menuTools = New-Object System.Windows.Forms.ToolStripMenuItem("Tools")

# =======================================================================================
# Capture Logcat Interface Setup
# =======================================================================================
$menuLogcat = New-Object System.Windows.Forms.ToolStripMenuItem("Capture Logcat")
$menuLogcat.Add_Click({

    # Force singleton pattern for the Logcat window
    if ($null -ne $script:activeLogcatForm -and -not $script:activeLogcatForm.IsDisposed) {
        if ($script:activeLogcatForm.WindowState -eq [System.Windows.Forms.FormWindowState]::Minimized) {
            $script:activeLogcatForm.WindowState = [System.Windows.Forms.FormWindowState]::Normal
        }
        $script:activeLogcatForm.BringToFront()
        return
    }

    $form.Cursor = [System.Windows.Forms.Cursors]::WaitCursor
    $targetDev = Get-TargetDevice
    $form.Cursor = [System.Windows.Forms.Cursors]::Default

    if ([string]::IsNullOrEmpty($targetDev)) {
        $modeStr = Get-ConnectionModeText
        [void][System.Windows.Forms.MessageBox]::Show("No active $modeStr device detected! Please connect your device or switch modes in the Settings menu.", "Device Not Found", [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Warning)
        return
    }

    $script:logcatTargetDevice = $targetDev

    $script:activeLogcatForm = New-Object System.Windows.Forms.Form
    $script:activeLogcatForm.Text = "Logcat Viewer - Device: $script:logcatTargetDevice"
    $script:activeLogcatForm.Size = New-Object System.Drawing.Size(880, 500)
    $script:activeLogcatForm.StartPosition = "CenterScreen"
    $script:activeLogcatForm.MinimumSize = New-Object System.Drawing.Size(880, 400)
    Enable-DoubleBuffer $script:activeLogcatForm

    $script:activeLogcatForm.Add_HandleCreated({
        Invoke-TitleBarTheme $script:activeLogcatForm $chkDarkMode.Checked
    })

    $script:cmbLevel = New-Object System.Windows.Forms.ComboBox
    $script:cmbLevel.DropDownStyle = [System.Windows.Forms.ComboBoxStyle]::DropDownList
    $script:cmbLevel.Items.AddRange(@("Verbose (*:V)", "Debug (*:D)", "Info (*:I)", "Warning (*:W)", "Error (*:E)", "Fatal (*:F)"))
    $script:cmbLevel.SelectedIndex = 0
    $script:cmbLevel.Location = New-Object System.Drawing.Point(10, 15)
    $script:cmbLevel.Size = New-Object System.Drawing.Size(110, 25)

    $script:chkCrash = New-Object System.Windows.Forms.CheckBox
    $script:chkCrash.Text = "Detect App Crashes Only (AndroidRuntime)"
    $script:chkCrash.AutoSize = $true
    $script:chkCrash.Location = New-Object System.Drawing.Point(125, 18)

    $script:lblSearch = New-Object System.Windows.Forms.Label
    $script:lblSearch.Text = "Search:"
    $script:lblSearch.AutoSize = $true
    $script:lblSearch.Location = New-Object System.Drawing.Point(375, 20)

    $script:txtSearchLog = New-Object System.Windows.Forms.TextBox
    $script:txtSearchLog.AutoSize = $false
    $script:txtSearchLog.Location = New-Object System.Drawing.Point(425, 15)
    $script:txtSearchLog.Size = New-Object System.Drawing.Size(105, 25)

    $script:ttSearch = New-Object System.Windows.Forms.ToolTip
    $script:ttSearch.SetToolTip($script:txtSearchLog, "Type to search and highlight keywords in the log")

    $script:lblLogcatPackage = New-Object System.Windows.Forms.Label
    $script:lblLogcatPackage.Text = "Package:"
    $script:lblLogcatPackage.AutoSize = $true
    $script:lblLogcatPackage.Location = New-Object System.Drawing.Point(10, 58)

    $script:txtLogcatPackage = New-Object System.Windows.Forms.TextBox
    $script:txtLogcatPackage.AutoSize = $false
    $script:txtLogcatPackage.Location = New-Object System.Drawing.Point(75, 53)
    $script:txtLogcatPackage.Size = New-Object System.Drawing.Size(290, 25)
    $script:ttSearch.SetToolTip($script:txtLogcatPackage, "Optional: only show logs from this package, e.g. com.facebook.katana (leave empty for all apps). Its PIDs are tracked automatically while capturing.")

    $script:btnStartLogcat = New-Object System.Windows.Forms.Button
    $script:btnStartLogcat.Text = "Start Capture"
    $script:btnStartLogcat.Location = New-Object System.Drawing.Point(540, 15)
    $script:btnStartLogcat.Size = New-Object System.Drawing.Size(85, 25)

    $script:btnStopLogcat = New-Object System.Windows.Forms.Button
    $script:btnStopLogcat.Text = "Stop"
    $script:btnStopLogcat.Location = New-Object System.Drawing.Point(630, 15)
    $script:btnStopLogcat.Size = New-Object System.Drawing.Size(60, 25)
    $script:btnStopLogcat.Enabled = $false

    $script:btnClearLogcat = New-Object System.Windows.Forms.Button
    $script:btnClearLogcat.Text = "Clear"
    $script:btnClearLogcat.Location = New-Object System.Drawing.Point(695, 15)
    $script:btnClearLogcat.Size = New-Object System.Drawing.Size(55, 25)

    $script:btnExportLogcat = New-Object System.Windows.Forms.Button
    $script:btnExportLogcat.Text = "Export Logcat"
    $script:btnExportLogcat.Location = New-Object System.Drawing.Point(755, 15)
    $script:btnExportLogcat.Size = New-Object System.Drawing.Size(95, 25)

    $script:rtbLogs = New-Object System.Windows.Forms.RichTextBox
    $script:rtbLogs.Location = New-Object System.Drawing.Point(10, 88)
    $script:rtbLogs.Size = New-Object System.Drawing.Size(840, 357)
    $script:rtbLogs.Anchor = [System.Windows.Forms.AnchorStyles]::Top -bor [System.Windows.Forms.AnchorStyles]::Bottom -bor [System.Windows.Forms.AnchorStyles]::Left -bor [System.Windows.Forms.AnchorStyles]::Right
    $script:rtbLogs.Font = New-Object System.Drawing.Font("Consolas", 9)
    $script:rtbLogs.ReadOnly = $true
    $script:rtbLogs.WordWrap = $false
    $script:rtbLogs.ScrollBars = [System.Windows.Forms.RichTextBoxScrollBars]::ForcedBoth

    if ($chkDarkMode.Checked) {
        $script:activeLogcatForm.BackColor = [System.Drawing.Color]::FromArgb(32, 32, 32)
        $script:activeLogcatForm.ForeColor = [System.Drawing.Color]::White
        $script:chkCrash.ForeColor = [System.Drawing.Color]::White
        $script:lblSearch.ForeColor = [System.Drawing.Color]::White
        $script:lblLogcatPackage.ForeColor = [System.Drawing.Color]::White

        $script:txtSearchLog.BackColor = [System.Drawing.Color]::FromArgb(45, 45, 48)
        $script:txtSearchLog.ForeColor = [System.Drawing.Color]::White

        $script:txtLogcatPackage.BackColor = [System.Drawing.Color]::FromArgb(45, 45, 48)
        $script:txtLogcatPackage.ForeColor = [System.Drawing.Color]::White

        $script:rtbLogs.BackColor = [System.Drawing.Color]::FromArgb(45, 45, 48)
        $script:rtbLogs.ForeColor = [System.Drawing.Color]::LightGray

        $script:cmbLevel.BackColor = [System.Drawing.Color]::FromArgb(45, 45, 48)
        $script:cmbLevel.ForeColor = [System.Drawing.Color]::White

        $flatBtns = @($script:btnStartLogcat, $script:btnStopLogcat, $script:btnClearLogcat, $script:btnExportLogcat)
        foreach ($btn in $flatBtns) {
            $btn.FlatStyle = [System.Windows.Forms.FlatStyle]::Flat
            $btn.BackColor = [System.Drawing.Color]::FromArgb(60, 60, 65)
            $btn.FlatAppearance.BorderColor = [System.Drawing.Color]::FromArgb(80, 80, 80)
            $btn.ForeColor = [System.Drawing.Color]::White
        }
    } else {
        $script:lblSearch.ForeColor = [System.Drawing.SystemColors]::ControlText
        $script:lblLogcatPackage.ForeColor = [System.Drawing.SystemColors]::ControlText
    }

    $script:activeLogcatForm.Controls.AddRange(@($script:cmbLevel, $script:chkCrash, $script:lblSearch, $script:txtSearchLog, $script:lblLogcatPackage, $script:txtLogcatPackage, $script:btnStartLogcat, $script:btnStopLogcat, $script:btnClearLogcat, $script:btnExportLogcat, $script:rtbLogs))

    # Add a typing delay timer so the search highlight doesn't freeze the app on large log buffers
    $script:searchDebounceTimer = New-Object System.Windows.Forms.Timer
    $script:searchDebounceTimer.Interval = 600

    $script:searchDebounceTimer.Add_Tick({
        $script:searchDebounceTimer.Stop()
        $keyword = $script:txtSearchLog.Text

        $script:rtbLogs.SuspendLayout()
        $savedStart = $script:rtbLogs.SelectionStart
        $savedLength = $script:rtbLogs.SelectionLength

        $script:rtbLogs.SelectAll()
        if ($chkDarkMode.Checked) {
            $script:rtbLogs.SelectionBackColor = [System.Drawing.Color]::FromArgb(45, 45, 48)
            $script:rtbLogs.SelectionColor = [System.Drawing.Color]::LightGray
        } else {
            $script:rtbLogs.SelectionBackColor = [System.Drawing.SystemColors]::Window
            $script:rtbLogs.SelectionColor = [System.Drawing.SystemColors]::WindowText
        }

        if (-not [string]::IsNullOrWhiteSpace($keyword)) {
            $idx = 0
            $matchCount = 0
            while ($idx -lt $script:rtbLogs.TextLength -and $matchCount -lt 1000) {
                $found = $script:rtbLogs.Find($keyword, $idx, [System.Windows.Forms.RichTextBoxFinds]::None)
                if ($found -ne -1) {
                    $script:rtbLogs.SelectionStart = $found
                    $script:rtbLogs.SelectionLength = $keyword.Length

                    if ($chkDarkMode.Checked) {
                        $script:rtbLogs.SelectionBackColor = [System.Drawing.Color]::DodgerBlue
                        $script:rtbLogs.SelectionColor = [System.Drawing.Color]::White
                    } else {
                        $script:rtbLogs.SelectionBackColor = [System.Drawing.Color]::Yellow
                        $script:rtbLogs.SelectionColor = [System.Drawing.Color]::Black
                    }

                    $idx = $found + $keyword.Length
                    $matchCount++
                } else {
                    break
                }
            }
        }

        $script:rtbLogs.SelectionStart = $savedStart
        $script:rtbLogs.SelectionLength = $savedLength
        $script:rtbLogs.ResumeLayout()
    })

    $script:txtSearchLog.Add_TextChanged({
        if ($null -ne $script:searchDebounceTimer) {
            $script:searchDebounceTimer.Stop()
            $script:searchDebounceTimer.Start()
        }
    })

    $script:btnStartLogcat.Add_Click({
        $packageFilterInput = $script:txtLogcatPackage.Text.Trim()
        if (-not [string]::IsNullOrWhiteSpace($packageFilterInput) -and -not (Test-PackageName -Name $packageFilterInput)) {
            [void][System.Windows.Forms.MessageBox]::Show("Invalid package name '$packageFilterInput'. Use a plain package name (letters, digits, dot, underscore, hyphen only), or leave the field empty to show all apps.", "Warning", [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Warning)
            return
        }

        $script:btnStartLogcat.Enabled = $false
        $script:cmbLevel.Enabled = $false
        $script:chkCrash.Enabled = $false
        $script:txtSearchLog.Enabled = $false
        $script:txtLogcatPackage.Enabled = $false

        $script:rtbLogs.Clear()
        $script:rtbLogs.AppendText("Initializing ADB Logcat stream...`n")

        Invoke-AdbCommand "-s `"$($script:logcatTargetDevice)`" logcat -c" | Out-Null

        $levelParam = "*:V"
        switch ($script:cmbLevel.SelectedIndex) {
            0 { $levelParam = "*:V" }
            1 { $levelParam = "*:D" }
            2 { $levelParam = "*:I" }
            3 { $levelParam = "*:W" }
            4 { $levelParam = "*:E" }
            5 { $levelParam = "*:F" }
        }

        $argList = @("-s", $script:logcatTargetDevice, "logcat")

        if ($script:chkCrash.Checked) {
            $argList += "AndroidRuntime:E"
            $argList += "*:S"
            $script:rtbLogs.AppendText("Mode: App Crash Detection (AndroidRuntime)`n")
        } else {
            $argList += $levelParam
            $script:rtbLogs.AppendText("Mode: Standard Stream (Filter: $levelParam)`n")
        }
        $script:rtbLogs.AppendText("------------------------------------------------`n")

        Invoke-LogcatCleanup

        $script:logcatPackageFilter = $packageFilterInput
        $script:logcatFilterProcessIds = @()
        if (-not [string]::IsNullOrWhiteSpace($script:logcatPackageFilter)) {
            $script:logcatFilterProcessIds = @(Get-PackageProcessId -TargetDevice $script:logcatTargetDevice -PackageName $script:logcatPackageFilter)
            if ($script:logcatFilterProcessIds.Count -gt 0) {
                $script:rtbLogs.AppendText("Package filter: $($script:logcatPackageFilter) (PIDs: $($script:logcatFilterProcessIds -join ', '))`n")
            } else {
                $script:rtbLogs.AppendText("Package filter: $($script:logcatPackageFilter) is not running yet; its logs will appear once it starts (PID tracked automatically).`n")
            }
        }

        $tempGuid = [Guid]::NewGuid().ToString("N").Substring(0,8)
        $script:logFile = Join-Path ([System.IO.Path]::GetTempPath()) "adb_logcat_proxy_$tempGuid.log"

        try {
            $script:logcatProcess = Start-Process -FilePath "adb.exe" -ArgumentList $argList -RedirectStandardOutput $script:logFile -WindowStyle Hidden -PassThru -ErrorAction Stop

            $waitTicks = 0
            while (-not (Test-Path $script:logFile -ErrorAction SilentlyContinue) -and $waitTicks -lt 15) {
                Start-Sleep -Milliseconds 100
                $waitTicks++
            }

            if (Test-Path $script:logFile -ErrorAction SilentlyContinue) {
                $script:logStream = New-Object System.IO.FileStream($script:logFile, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
                $script:logReader = New-Object System.IO.StreamReader($script:logStream, [System.Text.Encoding]::UTF8, $true)

                $script:logTimer = New-Object System.Windows.Forms.Timer
                $script:logTimer.Interval = 200

                $script:logTimer.Add_Tick({
                    if ($null -ne $script:logReader) {
                        # Package filter: refresh the app's PID set about every 5 seconds
                        # without blocking the UI thread or re-entering this tick handler.
                        # The ps snapshot runs as a detached process polled on later ticks.
                        if (-not [string]::IsNullOrWhiteSpace($script:logcatPackageFilter)) {
                            $script:logcatTickCount++
                            if ($null -ne $script:pidRefreshProcess) {
                                if ($script:pidRefreshProcess.HasExited) {
                                    try {
                                        $psOutput = [string](Get-Content $script:pidRefreshFile -Raw -ErrorAction SilentlyContinue)
                                        $script:logcatFilterProcessIds = @(Get-ProcessIdFromPsOutput -PsOutput $psOutput -PackageName $script:logcatPackageFilter)
                                    } catch { Write-Debug $_ }
                                    try { $script:pidRefreshProcess.Dispose() } catch { Write-Debug $_ }
                                    $script:pidRefreshProcess = $null
                                    if (-not [string]::IsNullOrWhiteSpace($script:pidRefreshFile)) {
                                        Remove-Item $script:pidRefreshFile -Force -ErrorAction SilentlyContinue
                                        $script:pidRefreshFile = ""
                                    }
                                }
                            } elseif (($script:logcatTickCount % 25) -eq 0) {
                                $script:pidRefreshFile = Join-Path ([System.IO.Path]::GetTempPath()) "adb_ps_$([Guid]::NewGuid().ToString('N').Substring(0,8)).tmp"
                                try {
                                    $script:pidRefreshProcess = Start-Process -FilePath "adb.exe" -ArgumentList @("-s", $script:logcatTargetDevice, "shell", "ps", "-A") -RedirectStandardOutput $script:pidRefreshFile -WindowStyle Hidden -PassThru -ErrorAction Stop
                                } catch {
                                    Write-Debug $_
                                    $script:pidRefreshProcess = $null
                                }
                            }
                        }

                        $newLogs = New-Object System.Text.StringBuilder
                        $readCount = 0

                        while (($line = $script:logReader.ReadLine()) -ne $null -and $readCount -lt 2000) {
                            $cleanLine = $line.Replace("`0", "")

                            if (-not [string]::IsNullOrWhiteSpace($script:logcatPackageFilter)) {
                                $lineProcessId = Get-LogcatLineProcessId -Line $cleanLine
                                if ($null -eq $lineProcessId -or $script:logcatFilterProcessIds -notcontains $lineProcessId) {
                                    $readCount++
                                    continue
                                }
                            }

                            [void]$newLogs.AppendLine($cleanLine)
                            $readCount++
                        }

                        if ($newLogs.Length -gt 0) {
                            if (Remove-ExcessBufferText -Control $script:rtbLogs -MaxChars $script:LogcatMaxBufferChars -TrimToChars $script:LogcatTrimBufferChars) {
                                [void]$newLogs.Insert(0, "--- LOG BUFFER TRIMMED (OLDEST LINES REMOVED) ---`n")
                            }

                            $script:rtbLogs.SuspendLayout()
                            $startIndex = $script:rtbLogs.TextLength
                            $script:rtbLogs.AppendText($newLogs.ToString())

                            $keyword = $script:txtSearchLog.Text
                            if (-not [string]::IsNullOrWhiteSpace($keyword)) {
                                $idx = $startIndex
                                $matchCount = 0
                                while ($idx -lt $script:rtbLogs.TextLength -and $matchCount -lt 50) {
                                    $found = $script:rtbLogs.Find($keyword, $idx, [System.Windows.Forms.RichTextBoxFinds]::None)
                                    if ($found -ne -1) {
                                        $script:rtbLogs.SelectionStart = $found
                                        $script:rtbLogs.SelectionLength = $keyword.Length
                                        if ($chkDarkMode.Checked) {
                                            $script:rtbLogs.SelectionBackColor = [System.Drawing.Color]::DodgerBlue
                                            $script:rtbLogs.SelectionColor = [System.Drawing.Color]::White
                                        } else {
                                            $script:rtbLogs.SelectionBackColor = [System.Drawing.Color]::Yellow
                                            $script:rtbLogs.SelectionColor = [System.Drawing.Color]::Black
                                        }
                                        $idx = $found + $keyword.Length
                                        $matchCount++
                                    } else {
                                        break
                                    }
                                }
                            }

                            $script:rtbLogs.SelectionStart = $script:rtbLogs.Text.Length
                            $script:rtbLogs.ScrollToCaret()
                            $script:rtbLogs.ResumeLayout()
                        }
                    }
                })

                $script:logTimer.Start()
                $script:btnStopLogcat.Enabled = $true
                $script:txtSearchLog.Enabled = $true
            } else {
                $script:rtbLogs.AppendText("`nError: Failed to locate proxy file stream.")
                $script:btnStartLogcat.Enabled = $true
                $script:cmbLevel.Enabled = $true
                $script:chkCrash.Enabled = $true
                $script:txtSearchLog.Enabled = $true
                $script:txtLogcatPackage.Enabled = $true
            }
        } catch {
            $script:rtbLogs.AppendText("`nError starting adb process: $_")
            $script:btnStartLogcat.Enabled = $true
            $script:cmbLevel.Enabled = $true
            $script:chkCrash.Enabled = $true
            $script:txtSearchLog.Enabled = $true
            $script:txtLogcatPackage.Enabled = $true
        }
    })

    $script:btnStopLogcat.Add_Click({
        Invoke-LogcatCleanup

        $script:rtbLogs.AppendText("`n------------------------------------------------`n")
        $script:rtbLogs.AppendText("Logcat capture stopped.`n")
        $script:rtbLogs.SelectionStart = $script:rtbLogs.Text.Length
        $script:rtbLogs.ScrollToCaret()

        $script:btnStartLogcat.Enabled = $true
        $script:cmbLevel.Enabled = $true
        $script:chkCrash.Enabled = $true
        $script:txtLogcatPackage.Enabled = $true
        $script:btnStopLogcat.Enabled = $false
    })

    $script:btnClearLogcat.Add_Click({
        $script:rtbLogs.Clear()
    })

    $script:btnExportLogcat.Add_Click({
        if ([string]::IsNullOrWhiteSpace($script:rtbLogs.Text)) {
            [void][System.Windows.Forms.MessageBox]::Show("The logcat buffer is empty.", "Information", [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Information)
            return
        }

        $sfd = New-Object System.Windows.Forms.SaveFileDialog
        $sfd.FileName = "logcat_$([DateTime]::Now.ToString('yyyyMMdd_HHmmss')).txt"
        $sfd.Filter = "Text Files (*.txt)|*.txt|Log Files (*.log)|*.log|All Files (*.*)|*.*"

        try {
            if ($sfd.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) {
                Set-Content -Path $sfd.FileName -Value $script:rtbLogs.Text -Encoding UTF8 -ErrorAction Stop
                [void][System.Windows.Forms.MessageBox]::Show("Logcat saved successfully!", "Success", [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Information)
            }
        } catch {
            [void][System.Windows.Forms.MessageBox]::Show("Failed to save logcat: $($_.Exception.Message)", "Error", [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Error)
        } finally {
            $sfd.Dispose()
        }
    })

    $script:activeLogcatForm.Add_FormClosing({ Invoke-LogcatCleanup })

    $script:activeLogcatForm.Add_FormClosed({
        Invoke-LogcatCleanup
        if ($null -ne $script:searchDebounceTimer) {
            $script:searchDebounceTimer.Stop()
            $script:searchDebounceTimer.Dispose()
            $script:searchDebounceTimer = $null
        }
        if ($null -ne $script:ttSearch) {
            try { $script:ttSearch.Dispose() } catch { Write-Debug $_ }
            $script:ttSearch = $null
        }
        if ($null -ne $script:rtbLogs -and $null -ne $script:rtbLogs.Font) {
            try { $script:rtbLogs.Font.Dispose() } catch { Write-Debug $_ }
        }
        # Release script-scope references so every reopened viewer does not
        # keep the previous viewer's controls alive (memory leak).
        $script:cmbLevel = $null
        $script:chkCrash = $null
        $script:lblSearch = $null
        $script:txtSearchLog = $null
        $script:lblLogcatPackage = $null
        $script:txtLogcatPackage = $null
        $script:btnStartLogcat = $null
        $script:btnStopLogcat = $null
        $script:btnClearLogcat = $null
        $script:btnExportLogcat = $null
        $script:rtbLogs = $null
        $script:logcatTargetDevice = $null
        $script:activeLogcatForm.Dispose()
        $script:activeLogcatForm = $null
    })

    $script:activeLogcatForm.Show()
})

[void]$menuTools.DropDownItems.Add($menuLogcat)

# =======================================================================================
# Pull Apps (Extractor Interface)
# =======================================================================================
$menuPullApp = New-Object System.Windows.Forms.ToolStripMenuItem("Pull Apps")
$menuPullApp.Add_Click({
    $form.Cursor = [System.Windows.Forms.Cursors]::WaitCursor
    $targetDev = Get-TargetDevice
    $form.Cursor = [System.Windows.Forms.Cursors]::Default

    if ([string]::IsNullOrEmpty($targetDev)) {
        $modeStr = Get-ConnectionModeText
        [void][System.Windows.Forms.MessageBox]::Show("No active $modeStr device detected! Please connect your device or switch modes in the Settings menu.", "Device Not Found", [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Warning)
        return
    }

    $script:targetDevLocked = $targetDev

    $pullForm = New-Object System.Windows.Forms.Form
    $pullForm.Text = "Pull Apps to PC - Device: $script:targetDevLocked"
    $pullForm.Size = New-Object System.Drawing.Size(460, 560)
    $pullForm.StartPosition = "CenterParent"
    $pullForm.FormBorderStyle = [System.Windows.Forms.FormBorderStyle]::FixedDialog
    $pullForm.MaximizeBox = $false
    $pullForm.MinimizeBox = $false
    Enable-DoubleBuffer $pullForm

    $pullForm.Add_HandleCreated({ Invoke-TitleBarTheme $pullForm $chkDarkMode.Checked })

    if ($chkDarkMode.Checked) {
        $pullForm.BackColor = [System.Drawing.Color]::FromArgb(32, 32, 32)
        $pullForm.ForeColor = [System.Drawing.Color]::White
    }

    $lblDest = New-Object System.Windows.Forms.Label
    $lblDest.Text = "Destination Folder (Where to save the apps):"
    $lblDest.Location = New-Object System.Drawing.Point(20, 15)
    $lblDest.Size = New-Object System.Drawing.Size(400, 20)
    $pullForm.Controls.Add($lblDest)

    $txtDest = New-Object System.Windows.Forms.TextBox
    $txtDest.Location = New-Object System.Drawing.Point(20, 42)
    $txtDest.Size = New-Object System.Drawing.Size(320, 20)
    if ($chkDarkMode.Checked) {
        $txtDest.BackColor = [System.Drawing.Color]::FromArgb(45, 45, 48)
        $txtDest.ForeColor = [System.Drawing.Color]::White
    }
    $pullForm.Controls.Add($txtDest)

    $btnBrowseDest = New-Object System.Windows.Forms.Button
    $btnBrowseDest.Text = "Browse"
    $btnBrowseDest.Location = New-Object System.Drawing.Point(345, 40)
    $btnBrowseDest.Size = New-Object System.Drawing.Size(75, 24)
    $pullForm.Controls.Add($btnBrowseDest)

    $grpFilter = New-Object System.Windows.Forms.GroupBox
    $grpFilter.Text = "App Filter"
    $grpFilter.Location = New-Object System.Drawing.Point(20, 80)
    $grpFilter.Size = New-Object System.Drawing.Size(400, 55)
    if ($chkDarkMode.Checked) { $grpFilter.ForeColor = [System.Drawing.Color]::White }
    $pullForm.Controls.Add($grpFilter)

    $radUser = New-Object System.Windows.Forms.RadioButton
    $radUser.Text = "User Apps"
    $radUser.Location = New-Object System.Drawing.Point(10, 20)
    $radUser.AutoSize = $true
    $radUser.Checked = $true
    $grpFilter.Controls.Add($radUser)

    $radSystem = New-Object System.Windows.Forms.RadioButton
    $radSystem.Text = "System Apps"
    $radSystem.Location = New-Object System.Drawing.Point(100, 20)
    $radSystem.AutoSize = $true
    $grpFilter.Controls.Add($radSystem)

    $radAll = New-Object System.Windows.Forms.RadioButton
    $radAll.Text = "All Apps"
    $radAll.Location = New-Object System.Drawing.Point(200, 20)
    $radAll.AutoSize = $true
    $grpFilter.Controls.Add($radAll)

    $btnLoadApps = New-Object System.Windows.Forms.Button
    $btnLoadApps.Text = "Load List"
    $btnLoadApps.Location = New-Object System.Drawing.Point(280, 18)
    $btnLoadApps.Size = New-Object System.Drawing.Size(110, 25)
    $grpFilter.Controls.Add($btnLoadApps)

    $listPull = New-Object System.Windows.Forms.CheckedListBox
    $listPull.Location = New-Object System.Drawing.Point(20, 150)
    $listPull.Size = New-Object System.Drawing.Size(400, 195)
    $listPull.HorizontalScrollbar = $true
    $listPull.CheckOnClick = $true
    if ($chkDarkMode.Checked) {
        $listPull.BackColor = [System.Drawing.Color]::FromArgb(45, 45, 48)
        $listPull.ForeColor = [System.Drawing.Color]::White
    }
    $pullForm.Controls.Add($listPull)

    $lblManual = New-Object System.Windows.Forms.Label
    $lblManual.Text = "Or type exact Package Name manually (e.g., com.facebook.katana):"
    $lblManual.Location = New-Object System.Drawing.Point(20, 360)
    $lblManual.Size = New-Object System.Drawing.Size(400, 20)
    $pullForm.Controls.Add($lblManual)

    $txtManualPkg = New-Object System.Windows.Forms.TextBox
    $txtManualPkg.Location = New-Object System.Drawing.Point(20, 385)
    $txtManualPkg.Size = New-Object System.Drawing.Size(400, 20)
    if ($chkDarkMode.Checked) {
        $txtManualPkg.BackColor = [System.Drawing.Color]::FromArgb(45, 45, 48)
        $txtManualPkg.ForeColor = [System.Drawing.Color]::White
    }
    $pullForm.Controls.Add($txtManualPkg)

    $btnExecutePull = New-Object System.Windows.Forms.Button
    $btnExecutePull.Text = "Pull Selected App(s)"
    $btnExecutePull.Location = New-Object System.Drawing.Point(20, 425)
    $btnExecutePull.Size = New-Object System.Drawing.Size(400, 35)
    $pullForm.Controls.Add($btnExecutePull)

    $script:pullProgress = Out-CustomProgressBar -Parent $pullForm -Location (New-Object System.Drawing.Point(20, 475)) -Size (New-Object System.Drawing.Size(400, 24))
    Invoke-ProgressUpdate -Control $script:pullProgress -Value 0 -Text "Ready."

    if ($chkDarkMode.Checked) {
        $flatBtns = @($btnBrowseDest, $btnLoadApps, $btnExecutePull)
        foreach ($b in $flatBtns) {
            $b.FlatStyle = [System.Windows.Forms.FlatStyle]::Flat
            $b.BackColor = [System.Drawing.Color]::FromArgb(60, 60, 65)
            $b.FlatAppearance.BorderColor = [System.Drawing.Color]::FromArgb(80, 80, 80)
            $b.ForeColor = [System.Drawing.Color]::White
        }
    }

    $btnBrowseDest.Add_Click({
        $fbd = New-Object System.Windows.Forms.FolderBrowserDialog
        $fbd.Description = "Select a folder to save the extracted apps"
        if ($fbd.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) {
            $txtDest.Text = $fbd.SelectedPath
        }
        $fbd.Dispose()
    })

    $btnLoadApps.Add_Click({
        $listPull.Items.Clear()
        $pullForm.Cursor = [System.Windows.Forms.Cursors]::WaitCursor
        $btnLoadApps.Enabled = $false
        Invoke-ProgressUpdate -Control $script:pullProgress -Value 10 -Text "Fetching packages from device... 10%"

        $flag = ""
        if ($radUser.Checked) { $flag = "-3" }
        elseif ($radSystem.Checked) { $flag = "-s" }

        $rawOutput = Invoke-AdbCommand "-s `"$script:targetDevLocked`" shell pm list packages $flag"
        $packages = @($rawOutput -split "`r?`n" | Where-Object { $_ -match "^package:" } | ForEach-Object { $_.Replace("package:","").Trim() } | Sort-Object -Unique)

        foreach ($p in $packages) {
            [void]$listPull.Items.Add($p, $false)
        }

        Invoke-ProgressUpdate -Control $script:pullProgress -Value 0 -Text "Found $($packages.Count) apps."
        $btnLoadApps.Enabled = $true
        $pullForm.Cursor = [System.Windows.Forms.Cursors]::Default
    })

    $btnExecutePull.Add_Click({
        if ([string]::IsNullOrWhiteSpace($txtDest.Text)) {
            [void][System.Windows.Forms.MessageBox]::Show("Please select a destination folder first.", "Warning", [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Warning)
            return
        }
        if (-not (Test-Path $txtDest.Text)) {
            [void][System.Windows.Forms.MessageBox]::Show("Destination folder does not exist.", "Error", [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Error)
            return
        }

        $packagesToPull = @()
        foreach ($item in $listPull.CheckedItems) { $packagesToPull += $item }
        if (-not [string]::IsNullOrWhiteSpace($txtManualPkg.Text)) {
            $pkgInput = $txtManualPkg.Text.Trim()
            if ($packagesToPull -notcontains $pkgInput) { $packagesToPull += $pkgInput }
        }

        if ($packagesToPull.Count -eq 0) {
            [void][System.Windows.Forms.MessageBox]::Show("Please select or type at least one package to pull.", "Warning", [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Warning)
            return
        }

        # The manually typed package name is untrusted input: it is interpolated into
        # adb shell commands and into a local temp path ("temp_<pkg>"). Reject anything
        # that is not a plain package name (blocks shell syntax and path traversal).
        $validPackages = @()
        foreach ($pkg in $packagesToPull) {
            if (Test-PackageName -Name $pkg) { $validPackages += $pkg }
            else { Write-AppLog "Skipping invalid package name: $pkg" }
        }
        if ($validPackages.Count -eq 0) {
            [void][System.Windows.Forms.MessageBox]::Show("Please enter a valid package name (letters, digits, dot, underscore, hyphen only).", "Warning", [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Warning)
            return
        }
        $packagesToPull = $validPackages

        $pullForm.Cursor = [System.Windows.Forms.Cursors]::WaitCursor
        $btnExecutePull.Enabled = $false
        $btnLoadApps.Enabled = $false
        $btnBrowseDest.Enabled = $false
        $txtManualPkg.Enabled = $false
        $listPull.Enabled = $false

        $tempDir = ""
        $pullFailed = @()
        $destPrefix = [System.IO.Path]::GetFullPath($txtDest.Text).TrimEnd('\', '/') + '\'

        try {
            foreach ($pkg in $packagesToPull) {
                Invoke-ProgressUpdate -Control $script:pullProgress -Value 20 -Text "Locating paths for $pkg... 20%"

                $rawPaths = Invoke-AdbCommand "-s `"$script:targetDevLocked`" shell pm path `"$pkg`""
                $paths = @($rawPaths -split "`r?`n" | Where-Object { $_ -match "^package:" } | ForEach-Object { $_.Substring(8).Trim() })

                if ($paths.Count -eq 0) {
                    $pullFailed += $pkg
                    Invoke-ProgressUpdate -Control $script:pullProgress -Value 0 -Text "$pkg not found on device. Skipping."
                    Start-Sleep -Seconds 1
                    continue
                }

                $tempDir = Join-Path $txtDest.Text "temp_$pkg"
                if (-not ([System.IO.Path]::GetFullPath($tempDir) + '\').StartsWith($destPrefix, [System.StringComparison]::OrdinalIgnoreCase)) {
                    $pullFailed += $pkg
                    Write-AppLog "Skipping $pkg`: unsafe temp path."
                    continue
                }
                if (Test-Path $tempDir) { Remove-Item $tempDir -Recurse -Force -ErrorAction SilentlyContinue }
                New-Item -ItemType Directory -Path $tempDir -Force | Out-Null

                Invoke-ProgressUpdate -Control $script:pullProgress -Value 40 -Text "Pulling APK(s) for $pkg... 40%"
                foreach ($p in $paths) {
                    Invoke-AdbCommand "-s `"$script:targetDevLocked`" pull `"$p`" `"$tempDir`"" | Out-Null
                }

                $pulledApks = @(Get-ChildItem -Path $tempDir -Filter *.apk -File -ErrorAction SilentlyContinue)
                if ($pulledApks.Count -ne $paths.Count) {
                    $pullFailed += $pkg
                    Write-AppLog "Warning: only $($pulledApks.Count) of $($paths.Count) APK file(s) were pulled for $pkg."
                }

                Invoke-ProgressUpdate -Control $script:pullProgress -Value 60 -Text "Checking OBB data for $pkg... 60%"
                $hasObb = $false

                $obbCheck = Invoke-AdbCommand "-s `"$script:targetDevLocked`" shell ls `"/sdcard/Android/obb/$pkg`""
                if ($obbCheck -notmatch "No such file" -and $obbCheck -notmatch "Permission denied") {
                    $checkDir = Invoke-AdbCommand "-s `"$script:targetDevLocked`" shell `"if [ -d /sdcard/Android/obb/$pkg ]; then echo 1; else echo 0; fi`""
                    if ($checkDir.Trim() -eq "1") {
                        $hasObb = $true
                        Invoke-ProgressUpdate -Control $script:pullProgress -Value 70 -Text "Pulling OBB data for $pkg... 70%"

                        $obbDest = Join-Path $tempDir "Android\obb"
                        New-Item -ItemType Directory -Path $obbDest -Force | Out-Null
                        Invoke-AdbCommand "-s `"$script:targetDevLocked`" pull `"/sdcard/Android/obb/$pkg`" `"$obbDest`"" | Out-Null
                    }
                }

                Invoke-ProgressUpdate -Control $script:pullProgress -Value 80 -Text "Packaging $pkg... 80%"

                if ($paths.Count -eq 1 -and -not $hasObb) {
                    $apkFile = Get-ChildItem -Path $tempDir -Filter *.apk | Select-Object -First 1
                    if ($null -ne $apkFile) {
                        Move-Item -Path $apkFile.FullName -Destination (Join-Path $txtDest.Text "$pkg.apk") -Force
                    }
                } else {
                    $ext = if ($hasObb) { ".xapk" } else { ".apks" }
                    $archivePath = Join-Path $txtDest.Text "$pkg$ext"
                    if (Test-Path $archivePath) { Remove-Item $archivePath -Force -ErrorAction SilentlyContinue }

                    $tempZipPath = Join-Path ([System.IO.Path]::GetTempPath()) "bundle_archive_$([Guid]::NewGuid().ToString('N')).zip"
                    Compress-Archive -Path "$tempDir\*" -DestinationPath $tempZipPath -Force
                    Move-Item -Path $tempZipPath -Destination $archivePath -Force
                }

                if (Test-Path $tempDir) { Remove-Item $tempDir -Recurse -Force -ErrorAction SilentlyContinue }
            }

            if ($pullFailed.Count -eq 0) {
                Invoke-ProgressUpdate -Control $script:pullProgress -Value 100 -Text "All selected apps successfully pulled! 100%"
                [System.Media.SystemSounds]::Exclamation.Play()
                [void][System.Windows.Forms.MessageBox]::Show("Pull complete! Check your destination folder.", "Success", [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Information)
            } else {
                Invoke-ProgressUpdate -Control $script:pullProgress -Value 0 -Text "Pull finished with errors."
                [void][System.Windows.Forms.MessageBox]::Show("Pull finished, but these packages failed:`n$($pullFailed -join ', ')", "Completed With Errors", [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Warning)
            }

        } catch {
            Invoke-ProgressUpdate -Control $script:pullProgress -Value 0 -Text "Error occurred during pull."
            [void][System.Windows.Forms.MessageBox]::Show($_.Exception.Message, "Error", [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Error)
        } finally {
            if (-not [string]::IsNullOrEmpty($tempDir) -and (Test-Path $tempDir)) {
                Remove-Item $tempDir -Recurse -Force -ErrorAction SilentlyContinue
            }

            if ($null -eq $script:logcatProcess -or $script:logcatProcess.HasExited) {
                Write-AppLog "Releasing ADB interface lock after App Pull operation..."
                Stop-AdbServer
            }

            $pullForm.Cursor = [System.Windows.Forms.Cursors]::Default
            $btnExecutePull.Enabled = $true
            $btnLoadApps.Enabled = $true
            $btnBrowseDest.Enabled = $true
            $txtManualPkg.Enabled = $true
            $listPull.Enabled = $true

            Start-Sleep -Seconds 2
            Invoke-ProgressUpdate -Control $script:pullProgress -Value 0 -Text "Ready."
        }
    })

    [void]$pullForm.ShowDialog()
    $pullForm.Dispose()
    $script:pullProgress = $null
})

[void]$menuTools.DropDownItems.Add($menuPullApp)

# =======================================================================================
# Main Window Setup
# =======================================================================================
$menuHelp = New-Object System.Windows.Forms.ToolStripMenuItem("Help")
$menuAbout = New-Object System.Windows.Forms.ToolStripMenuItem("About")

[void]$menuHelp.DropDownItems.Add($menuAbout)
[void]$menuStrip.Items.Add($menuFile)
[void]$menuStrip.Items.Add($menuSettings)
[void]$menuStrip.Items.Add($menuTools)
[void]$menuStrip.Items.Add($menuHelp)

$form.Controls.Add($menuStrip)
$form.MainMenuStrip = $menuStrip

$list = New-Object System.Windows.Forms.CheckedListBox
$list.Size = New-Object System.Drawing.Size(480,200)
$list.Location = New-Object System.Drawing.Point(10,35)
$list.HorizontalScrollbar = $true
$list.AllowDrop = $true
$list.Anchor = [System.Windows.Forms.AnchorStyles]::Top -bor [System.Windows.Forms.AnchorStyles]::Bottom -bor [System.Windows.Forms.AnchorStyles]::Left -bor [System.Windows.Forms.AnchorStyles]::Right
Enable-DoubleBuffer $list
$form.Controls.Add($list)

$tlpTopButtons = New-Object System.Windows.Forms.TableLayoutPanel
$tlpTopButtons.ColumnCount = 5
$tlpTopButtons.RowCount = 1
$tlpTopButtons.Location = New-Object System.Drawing.Point(10, 240)
$tlpTopButtons.Size = New-Object System.Drawing.Size(480, 28)
$tlpTopButtons.Anchor = [System.Windows.Forms.AnchorStyles]::Bottom -bor [System.Windows.Forms.AnchorStyles]::Left -bor [System.Windows.Forms.AnchorStyles]::Right
Enable-DoubleBuffer $tlpTopButtons

[void]$tlpTopButtons.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle([System.Windows.Forms.SizeType]::Percent, 20)))
[void]$tlpTopButtons.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle([System.Windows.Forms.SizeType]::Percent, 20)))
[void]$tlpTopButtons.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle([System.Windows.Forms.SizeType]::Percent, 20)))
[void]$tlpTopButtons.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle([System.Windows.Forms.SizeType]::Percent, 20)))
[void]$tlpTopButtons.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle([System.Windows.Forms.SizeType]::Percent, 20)))
$form.Controls.Add($tlpTopButtons)

$btnBrowse = New-Object System.Windows.Forms.Button
$btnBrowse.Text = "Browse App"
$btnBrowse.Dock = [System.Windows.Forms.DockStyle]::Fill
$btnBrowse.Margin = New-Object System.Windows.Forms.Padding(0, 0, 4, 0)
$tlpTopButtons.Controls.Add($btnBrowse, 0, 0)

$btnSelectAll = New-Object System.Windows.Forms.Button
$btnSelectAll.Text = "Select All"
$btnSelectAll.Dock = [System.Windows.Forms.DockStyle]::Fill
$btnSelectAll.Margin = New-Object System.Windows.Forms.Padding(0, 0, 4, 0)
$tlpTopButtons.Controls.Add($btnSelectAll, 1, 0)

$btnUnselectAll = New-Object System.Windows.Forms.Button
$btnUnselectAll.Text = "Unselect All"
$btnUnselectAll.Dock = [System.Windows.Forms.DockStyle]::Fill
$btnUnselectAll.Margin = New-Object System.Windows.Forms.Padding(0, 0, 4, 0)
$tlpTopButtons.Controls.Add($btnUnselectAll, 2, 0)

$btnRefresh = New-Object System.Windows.Forms.Button
$btnRefresh.Text = "Refresh List"
$btnRefresh.Dock = [System.Windows.Forms.DockStyle]::Fill
$btnRefresh.Margin = New-Object System.Windows.Forms.Padding(0, 0, 4, 0)
$tlpTopButtons.Controls.Add($btnRefresh, 3, 0)

$btnRemove = New-Object System.Windows.Forms.Button
$btnRemove.Text = "Remove App"
$btnRemove.Dock = [System.Windows.Forms.DockStyle]::Fill
$btnRemove.Margin = New-Object System.Windows.Forms.Padding(0, 0, 0, 0)
$tlpTopButtons.Controls.Add($btnRemove, 4, 0)

$script:mainProgress = Out-CustomProgressBar -Parent $form -Location (New-Object System.Drawing.Point(10, 275)) -Size (New-Object System.Drawing.Size(480, 24))
Invoke-ProgressUpdate -Control $script:mainProgress -Value 0 -Text "Ready"

$log = New-Object System.Windows.Forms.TextBox
$log.Multiline = $true
$log.ScrollBars = "Vertical"
$log.Size = New-Object System.Drawing.Size(480,100)
$log.Location = New-Object System.Drawing.Point(10,305)
$log.Anchor = [System.Windows.Forms.AnchorStyles]::Bottom -bor [System.Windows.Forms.AnchorStyles]::Left -bor [System.Windows.Forms.AnchorStyles]::Right
$form.Controls.Add($log)

$btnClearLog = New-Object System.Windows.Forms.Button
$btnClearLog.Text = "Clear Logs"
$btnClearLog.Size = New-Object System.Drawing.Size(95,25)
$btnClearLog.Location = New-Object System.Drawing.Point(10,410)
$btnClearLog.Anchor = [System.Windows.Forms.AnchorStyles]::Bottom -bor [System.Windows.Forms.AnchorStyles]::Left
$form.Controls.Add($btnClearLog)

$btnExportLog = New-Object System.Windows.Forms.Button
$btnExportLog.Text = "Export Log"
$btnExportLog.Size = New-Object System.Drawing.Size(95,25)
$btnExportLog.Location = New-Object System.Drawing.Point(115,410)
$btnExportLog.Anchor = [System.Windows.Forms.AnchorStyles]::Bottom -bor [System.Windows.Forms.AnchorStyles]::Left
$form.Controls.Add($btnExportLog)

$chkDarkMode = New-Object System.Windows.Forms.CheckBox
$chkDarkMode.Text = "Dark Mode"
$chkDarkMode.AutoSize = $false
$chkDarkMode.Size = New-Object System.Drawing.Size(85, 25)
$chkDarkMode.Location = New-Object System.Drawing.Point(405, 410)
$chkDarkMode.Anchor = [System.Windows.Forms.AnchorStyles]::Bottom -bor [System.Windows.Forms.AnchorStyles]::Right
$form.Controls.Add($chkDarkMode)

$grpSource = New-Object System.Windows.Forms.GroupBox
$grpSource.Text = "Installer Source (Fake Source)"
$grpSource.Size = New-Object System.Drawing.Size(480,55)
$grpSource.Location = New-Object System.Drawing.Point(10,450)
$grpSource.Anchor = [System.Windows.Forms.AnchorStyles]::Bottom -bor [System.Windows.Forms.AnchorStyles]::Left -bor [System.Windows.Forms.AnchorStyles]::Right
$form.Controls.Add($grpSource)

$radPlayStore = New-Object System.Windows.Forms.RadioButton
$radPlayStore.Text = "Play Store"
$radPlayStore.Location = New-Object System.Drawing.Point(10,20)
$radPlayStore.AutoSize = $true
$radPlayStore.Checked = $true
$grpSource.Controls.Add($radPlayStore)

$radAurora = New-Object System.Windows.Forms.RadioButton
$radAurora.Text = "Aurora Store"
$radAurora.Location = New-Object System.Drawing.Point(90,20)
$radAurora.AutoSize = $true
$grpSource.Controls.Add($radAurora)

$radFdroid = New-Object System.Windows.Forms.RadioButton
$radFdroid.Text = "F-Droid Basic"
$radFdroid.Location = New-Object System.Drawing.Point(180,20)
$radFdroid.AutoSize = $true
$grpSource.Controls.Add($radFdroid)

$radCustom = New-Object System.Windows.Forms.RadioButton
$radCustom.Text = "Custom:"
$radCustom.Location = New-Object System.Drawing.Point(275,20)
$radCustom.AutoSize = $true
$grpSource.Controls.Add($radCustom)

$processName = [System.Diagnostics.Process]::GetCurrentProcess().ProcessName
$cfgFolder = Join-Path $env:APPDATA $processName

if (-not (Test-Path $cfgFolder)) {
    New-Item -Path $cfgFolder -ItemType Directory -Force | Out-Null
}

$cfgPath = Join-Path $cfgFolder "custom_source.txt"
$script:AdbUpdateStatePath = Join-Path $cfgFolder "adb_update_check.txt"

$txtCustomSource = New-Object System.Windows.Forms.TextBox
$txtCustomSource.Location = New-Object System.Drawing.Point(340,19)
$txtCustomSource.Size = New-Object System.Drawing.Size(100,20)
$txtCustomSource.Enabled = $false
$txtCustomSource.Anchor = [System.Windows.Forms.AnchorStyles]::Top -bor [System.Windows.Forms.AnchorStyles]::Left -bor [System.Windows.Forms.AnchorStyles]::Right

if (Test-Path $cfgPath) {
    $savedSource = Get-Content -Path $cfgPath | Select-Object -First 1
    if ($null -ne $savedSource) {
        $txtCustomSource.Text = $savedSource.Trim()
    }
}
$grpSource.Controls.Add($txtCustomSource)

$txtCustomSource.Add_TextChanged({
    Set-Content -Path $cfgPath -Value $txtCustomSource.Text.Trim() -Encoding UTF8 -Force -ErrorAction SilentlyContinue
})

$btnClearCustom = New-Object System.Windows.Forms.Button
$btnClearCustom.Text = "X"
$btnClearCustom.Size = New-Object System.Drawing.Size(25,22)
$btnClearCustom.Location = New-Object System.Drawing.Point(445,18)
$btnClearCustom.Anchor = [System.Windows.Forms.AnchorStyles]::Top -bor [System.Windows.Forms.AnchorStyles]::Right
$btnClearCustom.Enabled = $false
$grpSource.Controls.Add($btnClearCustom)

$btnClearCustom.Add_Click({
    $txtCustomSource.Clear()
    if (Test-Path $cfgPath) {
        Remove-Item -Path $cfgPath -Force -ErrorAction SilentlyContinue
    }
})

$radCustom.Add_CheckedChanged({
    $txtCustomSource.Enabled = $radCustom.Checked
    $btnClearCustom.Enabled = $radCustom.Checked
})

$chkReinstall = New-Object System.Windows.Forms.CheckBox
$chkReinstall.Text = "Reinstall App(s) (use '-r' flag to keep data)"
$chkReinstall.AutoSize = $true
$chkReinstall.Location = New-Object System.Drawing.Point(10,515)
$chkReinstall.Anchor = [System.Windows.Forms.AnchorStyles]::Bottom -bor [System.Windows.Forms.AnchorStyles]::Left
$chkReinstall.Checked = $true
$form.Controls.Add($chkReinstall)

$tlpBottomButtons = New-Object System.Windows.Forms.TableLayoutPanel
$tlpBottomButtons.ColumnCount = 2
$tlpBottomButtons.RowCount = 1
$tlpBottomButtons.Location = New-Object System.Drawing.Point(10, 550)
$tlpBottomButtons.Size = New-Object System.Drawing.Size(480, 35)
$tlpBottomButtons.Anchor = [System.Windows.Forms.AnchorStyles]::Bottom -bor [System.Windows.Forms.AnchorStyles]::Left -bor [System.Windows.Forms.AnchorStyles]::Right
Enable-DoubleBuffer $tlpBottomButtons

[void]$tlpBottomButtons.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle([System.Windows.Forms.SizeType]::Percent, 50)))
[void]$tlpBottomButtons.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle([System.Windows.Forms.SizeType]::Percent, 50)))
$form.Controls.Add($tlpBottomButtons)

$btnInstall = New-Object System.Windows.Forms.Button
$btnInstall.Text = "Install Selected"
$btnInstall.Dock = [System.Windows.Forms.DockStyle]::Fill
$btnInstall.Margin = New-Object System.Windows.Forms.Padding(0, 0, 5, 0)
$tlpBottomButtons.Controls.Add($btnInstall, 0, 0)

$btnUninstall = New-Object System.Windows.Forms.Button
$btnUninstall.Text = "Uninstall App"
$btnUninstall.Dock = [System.Windows.Forms.DockStyle]::Fill
$btnUninstall.Margin = New-Object System.Windows.Forms.Padding(5, 0, 0, 0)
$tlpBottomButtons.Controls.Add($btnUninstall, 1, 0)

$script:apkMap = @{}

function Invoke-AppTheme([bool]$IsDark) {

    $form.SuspendLayout()
    Invoke-TitleBarTheme $form $IsDark

    if ($IsDark) {
        $bgMain = [System.Drawing.Color]::FromArgb(32, 32, 32)
        $bgControl = [System.Drawing.Color]::FromArgb(45, 45, 48)
        $fgText = [System.Drawing.Color]::White
        $btnStyle = [System.Windows.Forms.FlatStyle]::Flat
        $btnBorder = [System.Drawing.Color]::FromArgb(80, 80, 80)

        $menuStrip.RenderMode = [System.Windows.Forms.ToolStripRenderMode]::System
        $menuStrip.BackColor = [System.Drawing.Color]::FromArgb(45, 45, 48)
        $menuStrip.ForeColor = [System.Drawing.Color]::White

        $menuFile.DropDown.BackColor = [System.Drawing.Color]::FromArgb(45, 45, 48)
        $menuFile.DropDown.ForeColor = [System.Drawing.Color]::White
        $menuSettings.DropDown.BackColor = [System.Drawing.Color]::FromArgb(45, 45, 48)
        $menuSettings.DropDown.ForeColor = [System.Drawing.Color]::White
        $menuSource.DropDown.BackColor = [System.Drawing.Color]::FromArgb(45, 45, 48)
        $menuSource.DropDown.ForeColor = [System.Drawing.Color]::White
        $menuTools.DropDown.BackColor = [System.Drawing.Color]::FromArgb(45, 45, 48)
        $menuTools.DropDown.ForeColor = [System.Drawing.Color]::White
        $menuHelp.DropDown.BackColor = [System.Drawing.Color]::FromArgb(45, 45, 48)
        $menuHelp.DropDown.ForeColor = [System.Drawing.Color]::White
    } else {
        $bgMain = [System.Drawing.SystemColors]::Control
        $bgControl = [System.Drawing.SystemColors]::Window
        $fgText = [System.Drawing.SystemColors]::ControlText
        $btnStyle = [System.Windows.Forms.FlatStyle]::Standard
        $btnBorder = [System.Drawing.SystemColors]::ControlDark

        $menuStrip.RenderMode = [System.Windows.Forms.ToolStripRenderMode]::ManagerRenderMode
        $menuStrip.BackColor = [System.Drawing.SystemColors]::Control
        $menuStrip.ForeColor = [System.Drawing.SystemColors]::ControlText

        $menuFile.DropDown.BackColor = [System.Drawing.SystemColors]::Control
        $menuFile.DropDown.ForeColor = [System.Drawing.SystemColors]::ControlText
        $menuSettings.DropDown.BackColor = [System.Drawing.SystemColors]::Control
        $menuSettings.DropDown.ForeColor = [System.Drawing.SystemColors]::ControlText
        $menuSource.DropDown.BackColor = [System.Drawing.SystemColors]::Control
        $menuSource.DropDown.ForeColor = [System.Drawing.SystemColors]::ControlText
        $menuTools.DropDown.BackColor = [System.Drawing.SystemColors]::Control
        $menuTools.DropDown.ForeColor = [System.Drawing.SystemColors]::ControlText
        $menuHelp.DropDown.BackColor = [System.Drawing.SystemColors]::Control
        $menuHelp.DropDown.ForeColor = [System.Drawing.SystemColors]::ControlText
    }

    $form.BackColor = $bgMain
    $form.ForeColor = $fgText
    $list.BackColor = $bgControl
    $list.ForeColor = $fgText
    $log.BackColor = $bgControl
    $log.ForeColor = $fgText
    $txtCustomSource.BackColor = $bgControl
    $txtCustomSource.ForeColor = $fgText

    $grpSource.ForeColor = $fgText
    $radPlayStore.ForeColor = $fgText
    $radAurora.ForeColor = $fgText
    $radFdroid.ForeColor = $fgText
    $radCustom.ForeColor = $fgText
    $chkReinstall.ForeColor = $fgText
    $chkDarkMode.ForeColor = $fgText

    $buttons = @($btnBrowse, $btnSelectAll, $btnUnselectAll, $btnRefresh, $btnRemove, $btnClearLog, $btnExportLog, $btnClearCustom, $btnInstall, $btnUninstall)
    foreach ($btn in $buttons) {
        $btn.FlatStyle = $btnStyle
        $btn.ForeColor = $fgText
        if ($IsDark) {
            $btn.BackColor = [System.Drawing.Color]::FromArgb(60, 60, 65)
            $btn.FlatAppearance.BorderColor = $btnBorder
        } else {
            $btn.BackColor = [System.Drawing.SystemColors]::Control
        }
    }

    $form.ResumeLayout($true)

    if ($null -ne $script:activeLogcatForm -and -not $script:activeLogcatForm.IsDisposed) {

        $script:activeLogcatForm.SuspendLayout()
        Invoke-TitleBarTheme $script:activeLogcatForm $IsDark

        if ($IsDark) {
            $script:activeLogcatForm.BackColor = [System.Drawing.Color]::FromArgb(32, 32, 32)
            $script:activeLogcatForm.ForeColor = [System.Drawing.Color]::White
            $script:chkCrash.ForeColor = [System.Drawing.Color]::White
            $script:lblSearch.ForeColor = [System.Drawing.Color]::White
            $script:lblLogcatPackage.ForeColor = [System.Drawing.Color]::White

            $script:txtSearchLog.BackColor = [System.Drawing.Color]::FromArgb(45, 45, 48)
            $script:txtSearchLog.ForeColor = [System.Drawing.Color]::White

            $script:txtLogcatPackage.BackColor = [System.Drawing.Color]::FromArgb(45, 45, 48)
            $script:txtLogcatPackage.ForeColor = [System.Drawing.Color]::White

            $script:rtbLogs.BackColor = [System.Drawing.Color]::FromArgb(45, 45, 48)
            $script:rtbLogs.ForeColor = [System.Drawing.Color]::LightGray

            $script:cmbLevel.BackColor = [System.Drawing.Color]::FromArgb(45, 45, 48)
            $script:cmbLevel.ForeColor = [System.Drawing.Color]::White

            $logcatBtns = @($script:btnStartLogcat, $script:btnStopLogcat, $script:btnClearLogcat, $script:btnExportLogcat)
            foreach ($btn in $logcatBtns) {
                $btn.FlatStyle = [System.Windows.Forms.FlatStyle]::Flat
                $btn.BackColor = [System.Drawing.Color]::FromArgb(60, 60, 65)
                $btn.FlatAppearance.BorderColor = [System.Drawing.Color]::FromArgb(80, 80, 80)
                $btn.ForeColor = [System.Drawing.Color]::White
            }
        } else {
            $script:activeLogcatForm.BackColor = [System.Drawing.SystemColors]::Control
            $script:activeLogcatForm.ForeColor = [System.Drawing.SystemColors]::ControlText
            $script:chkCrash.ForeColor = [System.Drawing.SystemColors]::ControlText
            $script:lblSearch.ForeColor = [System.Drawing.SystemColors]::ControlText
            $script:lblLogcatPackage.ForeColor = [System.Drawing.SystemColors]::ControlText

            $script:txtSearchLog.BackColor = [System.Drawing.SystemColors]::Window
            $script:txtSearchLog.ForeColor = [System.Drawing.SystemColors]::WindowText

            $script:txtLogcatPackage.BackColor = [System.Drawing.SystemColors]::Window
            $script:txtLogcatPackage.ForeColor = [System.Drawing.SystemColors]::WindowText

            $script:rtbLogs.BackColor = [System.Drawing.SystemColors]::Window
            $script:rtbLogs.ForeColor = [System.Drawing.SystemColors]::WindowText

            $script:cmbLevel.BackColor = [System.Drawing.SystemColors]::Window
            $script:cmbLevel.ForeColor = [System.Drawing.SystemColors]::WindowText

            $logcatBtns = @($script:btnStartLogcat, $script:btnStopLogcat, $script:btnClearLogcat, $script:btnExportLogcat)
            foreach ($btn in $logcatBtns) {
                $btn.FlatStyle = [System.Windows.Forms.FlatStyle]::Standard
                $btn.BackColor = [System.Drawing.SystemColors]::Control
                $btn.ForeColor = [System.Drawing.SystemColors]::ControlText
            }
        }

        $script:activeLogcatForm.ResumeLayout($true)
    }

    if ($null -ne $script:mainProgress) { $script:mainProgress.Invalidate() }
    if ($null -ne $script:pullProgress) { $script:pullProgress.Invalidate() }
}

function Import-ApkList {
    $list.Items.Clear()
    $script:apkMap.Clear()

    $files = @(Get-ChildItem -File -ErrorAction SilentlyContinue | Where-Object { $_.Extension -match '\.(apk|apks|xapk|apkm|zip)$' })

    foreach ($f in $files) {
        $sizeMB = [math]::Round($f.Length / 1MB, 2)
        $displayText = "$($f.FullName) ($sizeMB MB)"
        $script:apkMap[$displayText] = $f.FullName
        [void]$list.Items.Add($displayText, $false)
    }

    # Extracted bundle folders (e.g. an unpacked .apks) are queueable as a whole.
    $bundleFolders = @(Get-ChildItem -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '\.(apks|xapk|apkm|zip)$' })
    foreach ($folder in $bundleFolders) {
        $sizeBytes = (Get-ChildItem -Path $folder.FullName -File -Recurse -ErrorAction SilentlyContinue | Measure-Object -Property Length -Sum).Sum
        if ($null -eq $sizeBytes) { $sizeBytes = 0 }
        $sizeMB = [math]::Round($sizeBytes / 1MB, 2)
        $displayText = "$($folder.FullName) ($sizeMB MB)"
        $script:apkMap[$displayText] = $folder.FullName
        [void]$list.Items.Add($displayText, $false)
    }
}

Import-ApkList

function Write-AppLog($text) {
    if ($null -ne $text -and $text.Trim() -ne "") {
        if (Remove-ExcessBufferText -Control $log -MaxChars $script:MainLogMaxChars -TrimToChars $script:MainLogTrimToChars) {
            $log.AppendText("--- LOG BUFFER TRIMMED (OLDEST LINES REMOVED) ---`r`n")
        }
        $log.AppendText($text.Trim() + "`r`n")
        $log.SelectionStart = $log.Text.Length
        $log.ScrollToCaret()
    }
    [System.Windows.Forms.Application]::DoEvents()
}

$list.Add_DragEnter({
    if ($_.Data.GetDataPresent([System.Windows.Forms.DataFormats]::FileDrop)) {
        $_.Effect = [System.Windows.Forms.DragDropEffects]::Copy
    }
})

$list.Add_DragDrop({
    $droppedFiles = $_.Data.GetData([System.Windows.Forms.DataFormats]::FileDrop)

    foreach ($file in $droppedFiles) {
        $fileInfo = Get-Item $file -ErrorAction SilentlyContinue
        if ($null -eq $fileInfo) { continue }

        $sizeBytes = $null
        if ($fileInfo.PSIsContainer) {
            # Accept whole bundle folders: named *.apks/*.xapk/*.apkm/*.zip, or any
            # folder whose top level holds a base APK (an extracted split bundle).
            $isBundleFolder = ($fileInfo.Name -match '\.(apks|xapk|apkm|zip)$')
            if (-not $isBundleFolder) {
                $topLevelApks = @(Get-ChildItem -Path $fileInfo.FullName -Filter '*.apk' -File -ErrorAction SilentlyContinue)
                $isBundleFolder = ($null -ne (Resolve-BundleBaseApk -ApkFiles $topLevelApks))
            }
            if (-not $isBundleFolder) { continue }
            $sizeBytes = (Get-ChildItem -Path $fileInfo.FullName -File -Recurse -ErrorAction SilentlyContinue | Measure-Object -Property Length -Sum).Sum
            if ($null -eq $sizeBytes) { $sizeBytes = 0 }
        } elseif ($fileInfo.Extension -match '\.(apk|apks|xapk|apkm|zip)$') {
            $sizeBytes = $fileInfo.Length
        } else {
            continue
        }

        $sizeMB = [math]::Round($sizeBytes / 1MB, 2)
        $displayText = "$($fileInfo.FullName) ($sizeMB MB)"

        if (-not $script:apkMap.ContainsKey($displayText)) {
            $script:apkMap[$displayText] = $fileInfo.FullName
            [void]$list.Items.Add($displayText, $true)
        }
    }
})

$btnSelectAll.Add_Click({
    for ($i = 0; $i -lt $list.Items.Count; $i++) { $list.SetItemChecked($i, $true) }
})

$btnUnselectAll.Add_Click({
    for ($i = 0; $i -lt $list.Items.Count; $i++) { $list.SetItemChecked($i, $false) }
})

$btnRefresh.Add_Click({ Import-ApkList })

$btnRemove.Add_Click({
    if ($list.CheckedIndices.Count -eq 0) {
        [void][System.Windows.Forms.MessageBox]::Show("Please check (tick) the App(s) from the list first to remove.", "Information", [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Information)
        return
    }

    for ($i = $list.CheckedIndices.Count - 1; $i -ge 0; $i--) {
        $idx = $list.CheckedIndices[$i]
        $itemText = $list.Items[$idx]
        $script:apkMap.Remove($itemText)
        $list.Items.RemoveAt($idx)
    }
})

$btnClearLog.Add_Click({
    $log.Clear()
})

$btnExportLog.Add_Click({
    if ([string]::IsNullOrWhiteSpace($log.Text)) {
        [void][System.Windows.Forms.MessageBox]::Show("The log is currently empty. Nothing to export.", "Information", [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Information)
        return
    }

    $saveFileDialog = New-Object System.Windows.Forms.SaveFileDialog
    $saveFileDialog.FileName = "installation.log"
    $saveFileDialog.Filter = "Log Files (*.log)|*.log|Text Files (*.txt)|*.txt|All Files (*.*)|*.*"
    $saveFileDialog.Title = "Save Installation Log"

    try {
        if ($saveFileDialog.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) {
            Set-Content -Path $saveFileDialog.FileName -Value $log.Text -Encoding UTF8 -ErrorAction Stop
            [void][System.Windows.Forms.MessageBox]::Show("Log successfully exported!", "Success", [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Information)
        }
    } catch {
        [void][System.Windows.Forms.MessageBox]::Show("Failed to export log: $($_.Exception.Message)", "Error", [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Error)
    } finally {
        $saveFileDialog.Dispose()
    }
})

$chkDarkMode.Add_CheckedChanged({
    Invoke-AppTheme $chkDarkMode.Checked
})

$btnBrowse.Add_Click({
    $openFileDialog = New-Object System.Windows.Forms.OpenFileDialog
    $openFileDialog.Filter = "Android Packages (*.apk;*.apks;*.xapk;*.apkm;*.zip)|*.apk;*.apks;*.xapk;*.apkm;*.zip|All Files (*.*)|*.*"
    $openFileDialog.Title = "Select App Packages"
    $openFileDialog.Multiselect = $true

    try {
        if ($openFileDialog.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) {
            foreach ($file in $openFileDialog.FileNames) {
                $fileInfo = Get-Item $file -ErrorAction SilentlyContinue
                if ($null -eq $fileInfo) { continue }
                $sizeMB = [math]::Round($fileInfo.Length / 1MB, 2)
                $displayText = "$($fileInfo.FullName) ($sizeMB MB)"

                if (-not $script:apkMap.ContainsKey($displayText)) {
                    $script:apkMap[$displayText] = $fileInfo.FullName
                    [void]$list.Items.Add($displayText, $true)
                }
            }
        }
    }
    finally {
        $openFileDialog.Dispose()
    }
})

$menuAbout.Add_Click({
    $aboutForm = New-Object System.Windows.Forms.Form
    $aboutForm.Text = "About"
    $aboutForm.Size = New-Object System.Drawing.Size(460, 260)
    $aboutForm.StartPosition = "CenterParent"
    $aboutForm.FormBorderStyle = [System.Windows.Forms.FormBorderStyle]::FixedDialog
    $aboutForm.MaximizeBox = $false
    $aboutForm.MinimizeBox = $false
    Enable-DoubleBuffer $aboutForm

    $aboutForm.Add_HandleCreated({
        Invoke-TitleBarTheme $aboutForm $chkDarkMode.Checked
    })

    if ($chkDarkMode.Checked) {
        $aboutForm.BackColor = [System.Drawing.Color]::FromArgb(32, 32, 32)
        $aboutForm.ForeColor = [System.Drawing.Color]::White
    }

    $aboutLabel = New-Object System.Windows.Forms.LinkLabel
    $aboutText = "Developed by: chihafuyu`nVersion: 48.480.0.0`nCopyright: © 2026 chihafuyu`nLicense: MIT License`n`nThis program is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. By using this software, you agree that the developer is not liable for any damages, data loss, or device bricks. Use at your own risk."
    $aboutLabel.Text = $aboutText
    $aboutLabel.Location = New-Object System.Drawing.Point(20, 20)
    $aboutLabel.Size = New-Object System.Drawing.Size(410, 140)

    if ($chkDarkMode.Checked) {
        $aboutLabel.LinkColor = [System.Drawing.Color]::LightSkyBlue
    }

    $targetLink = "MIT License"
    $gplStart = $aboutText.IndexOf($targetLink)

    if ($gplStart -ge 0) {
        $aboutLabel.LinkArea = New-Object System.Windows.Forms.LinkArea($gplStart, $targetLink.Length)
    }

    $aboutLabel.Add_LinkClicked({
        Start-Process "https://opensource.org/licenses/mit"
    })
    $aboutForm.Controls.Add($aboutLabel)

    $btnOk = New-Object System.Windows.Forms.Button
    $btnOk.Text = "OK"
    $btnOk.Size = New-Object System.Drawing.Size(100, 30)
    $btnOk.Location = New-Object System.Drawing.Point(170, 170)

    if ($chkDarkMode.Checked) {
        $btnOk.FlatStyle = [System.Windows.Forms.FlatStyle]::Flat
        $btnOk.BackColor = [System.Drawing.Color]::FromArgb(60, 60, 65)
        $btnOk.FlatAppearance.BorderColor = [System.Drawing.Color]::FromArgb(80, 80, 80)
        $btnOk.ForeColor = [System.Drawing.Color]::White
    }

    $btnOk.Add_Click({ $aboutForm.Close() })
    $aboutForm.Controls.Add($btnOk)

    [void]$aboutForm.ShowDialog()
    $aboutForm.Dispose()
})

$btnUninstall.Add_Click({
    $inputForm = New-Object System.Windows.Forms.Form
    $inputForm.Text = "Uninstall App"
    $inputForm.Size = New-Object System.Drawing.Size(460, 295)
    $inputForm.StartPosition = "CenterParent"
    $inputForm.FormBorderStyle = [System.Windows.Forms.FormBorderStyle]::FixedDialog
    $inputForm.MaximizeBox = $false
    $inputForm.MinimizeBox = $false
    Enable-DoubleBuffer $inputForm

    $inputForm.Add_HandleCreated({
        Invoke-TitleBarTheme $inputForm $chkDarkMode.Checked
    })

    if ($chkDarkMode.Checked) {
        $inputForm.BackColor = [System.Drawing.Color]::FromArgb(32, 32, 32)
        $inputForm.ForeColor = [System.Drawing.Color]::White
    }

    $lblInput = New-Object System.Windows.Forms.Label
    $lblInput.Text = "Enter the exact Package Name to uninstall:`n(e.g., com.facebook.katana)"
    $lblInput.Location = New-Object System.Drawing.Point(20, 15)
    $lblInput.Size = New-Object System.Drawing.Size(400, 35)
    $lblInput.Anchor = [System.Windows.Forms.AnchorStyles]::Top -bor [System.Windows.Forms.AnchorStyles]::Left -bor [System.Windows.Forms.AnchorStyles]::Right
    $inputForm.Controls.Add($lblInput)

    $txtPkg = New-Object System.Windows.Forms.TextBox
    $txtPkg.Location = New-Object System.Drawing.Point(20, 55)
    $txtPkg.Size = New-Object System.Drawing.Size(400, 20)
    $txtPkg.Anchor = [System.Windows.Forms.AnchorStyles]::Top -bor [System.Windows.Forms.AnchorStyles]::Left -bor [System.Windows.Forms.AnchorStyles]::Right
    if ($chkDarkMode.Checked) {
        $txtPkg.BackColor = [System.Drawing.Color]::FromArgb(45, 45, 48)
        $txtPkg.ForeColor = [System.Drawing.Color]::White
    }
    $inputForm.Controls.Add($txtPkg)

    $grpUninstMode = New-Object System.Windows.Forms.GroupBox
    $grpUninstMode.Text = "Uninstallation Mode"
    $grpUninstMode.Location = New-Object System.Drawing.Point(20, 90)
    $grpUninstMode.Size = New-Object System.Drawing.Size(400, 120)
    $grpUninstMode.Anchor = [System.Windows.Forms.AnchorStyles]::Top -bor [System.Windows.Forms.AnchorStyles]::Left -bor [System.Windows.Forms.AnchorStyles]::Right
    if ($chkDarkMode.Checked) { $grpUninstMode.ForeColor = [System.Drawing.Color]::White }
    $inputForm.Controls.Add($grpUninstMode)

    $radStd = New-Object System.Windows.Forms.RadioButton
    $radStd.Text = "Standard (Wipe app and data completely)"
    $radStd.Location = New-Object System.Drawing.Point(10, 20)
    $radStd.AutoSize = $true
    $radStd.Checked = $true
    if ($chkDarkMode.Checked) { $radStd.ForeColor = [System.Drawing.Color]::White }
    $grpUninstMode.Controls.Add($radStd)

    $radKeep = New-Object System.Windows.Forms.RadioButton
    $radKeep.Text = "Keep Data (Uninstall app but save data)"
    $radKeep.Location = New-Object System.Drawing.Point(10, 45)
    $radKeep.AutoSize = $true
    if ($chkDarkMode.Checked) { $radKeep.ForeColor = [System.Drawing.Color]::White }
    $grpUninstMode.Controls.Add($radKeep)

    $radSys = New-Object System.Windows.Forms.RadioButton
    $radSys.Text = "System App (Uninstall for current user / User 0)"
    $radSys.Location = New-Object System.Drawing.Point(10, 70)
    $radSys.AutoSize = $true
    if ($chkDarkMode.Checked) { $radSys.ForeColor = [System.Drawing.Color]::White }
    $grpUninstMode.Controls.Add($radSys)

    $radDisable = New-Object System.Windows.Forms.RadioButton
    $radDisable.Text = "Disable / Hide App (Xiaomi/Oppo strict bypass)"
    $radDisable.Location = New-Object System.Drawing.Point(10, 95)
    $radDisable.AutoSize = $true
    if ($chkDarkMode.Checked) { $radDisable.ForeColor = [System.Drawing.Color]::White }
    $grpUninstMode.Controls.Add($radDisable)

    $tlpUninstBtns = New-Object System.Windows.Forms.TableLayoutPanel
    $tlpUninstBtns.ColumnCount = 2
    $tlpUninstBtns.RowCount = 1
    $tlpUninstBtns.Location = New-Object System.Drawing.Point(20, 220)
    $tlpUninstBtns.Size = New-Object System.Drawing.Size(400, 28)
    $tlpUninstBtns.Anchor = [System.Windows.Forms.AnchorStyles]::Bottom -bor [System.Windows.Forms.AnchorStyles]::Left -bor [System.Windows.Forms.AnchorStyles]::Right
    Enable-DoubleBuffer $tlpUninstBtns

    [void]$tlpUninstBtns.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle([System.Windows.Forms.SizeType]::Percent, 50)))
    [void]$tlpUninstBtns.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle([System.Windows.Forms.SizeType]::Percent, 50)))
    $inputForm.Controls.Add($tlpUninstBtns)

    $btnOk = New-Object System.Windows.Forms.Button
    $btnOk.Text = "Uninstall"
    $btnOk.DialogResult = [System.Windows.Forms.DialogResult]::OK
    $btnOk.Dock = [System.Windows.Forms.DockStyle]::Fill
    $btnOk.Margin = New-Object System.Windows.Forms.Padding(0, 0, 5, 0)
    $tlpUninstBtns.Controls.Add($btnOk, 0, 0)

    $btnExportPkgs = New-Object System.Windows.Forms.Button
    $btnExportPkgs.Text = "Export Package List"
    $btnExportPkgs.Dock = [System.Windows.Forms.DockStyle]::Fill
    $btnExportPkgs.Margin = New-Object System.Windows.Forms.Padding(5, 0, 0, 0)
    $tlpUninstBtns.Controls.Add($btnExportPkgs, 1, 0)

    if ($chkDarkMode.Checked) {
        $flatBtns = @($btnOk, $btnExportPkgs)
        foreach ($b in $flatBtns) {
            $b.FlatStyle = [System.Windows.Forms.FlatStyle]::Flat
            $b.BackColor = [System.Drawing.Color]::FromArgb(60, 60, 65)
            $b.FlatAppearance.BorderColor = [System.Drawing.Color]::FromArgb(80, 80, 80)
            $b.ForeColor = [System.Drawing.Color]::White
        }
    }

    $btnExportPkgs.Add_Click({
        $btnExportPkgs.Enabled = $false
        $btnOk.Enabled = $false
        $txtPkg.Enabled = $false
        $grpUninstMode.Enabled = $false

        try {
            $targetDev = Get-TargetDevice
            if ([string]::IsNullOrEmpty($targetDev)) {
                $modeStr = Get-ConnectionModeText
                [void][System.Windows.Forms.MessageBox]::Show("No active $modeStr device detected! Please connect your device to export the package list.", "Device Not Found", [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Warning)
                return
            }

            $sfd = New-Object System.Windows.Forms.SaveFileDialog
            $sfd.FileName = "installed_packages_$([DateTime]::Now.ToString('yyyyMMdd_HHmmss')).txt"
            $sfd.Filter = "Text Files (*.txt)|*.txt|All Files (*.*)|*.*"
            $sfd.Title = "Save Package List"

            if ($sfd.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) {
                $inputForm.Cursor = [System.Windows.Forms.Cursors]::WaitCursor

                function Get-PackageList($rawOutput) {
                    # `pm list packages -f` emits "package:<path>=<name>"; every other
                    # flag emits plain "package:<name>". Normalize both to the name.
                    return @($rawOutput -split "`r?`n" | Where-Object { $_ -match "^package:" } | ForEach-Object {
                        $entry = $_.Replace("package:", "").Trim()
                        $separatorIndex = $entry.IndexOf('=')
                        if ($separatorIndex -ge 0) { $entry = $entry.Substring($separatorIndex + 1).Trim() }
                        $entry
                    } | Sort-Object -Unique)
                }

                $rawThirdParty = Invoke-AdbCommand "-s `"$targetDev`" shell pm list packages -3"
                $rawSystem = Invoke-AdbCommand "-s `"$targetDev`" shell pm list packages -s"
                $rawDisabled = Invoke-AdbCommand "-s `"$targetDev`" shell pm list packages -d"
                $rawEnabled = Invoke-AdbCommand "-s `"$targetDev`" shell pm list packages -e"
                $rawUninstalled = Invoke-AdbCommand "-s `"$targetDev`" shell pm list packages -u"
                $rawPaths = Invoke-AdbCommand "-s `"$targetDev`" shell pm list packages -f"
                $rawInstallers = Invoke-AdbCommand "-s `"$targetDev`" shell pm list packages -i"

                $outStr = New-Object System.Text.StringBuilder
                [void]$outStr.AppendLine("===============================================")
                [void]$outStr.AppendLine(" DEVICE: $targetDev")
                [void]$outStr.AppendLine(" EXPORT DATE: $([DateTime]::Now.ToString('yyyy-MM-dd HH:mm:ss'))")
                [void]$outStr.AppendLine("===============================================")
                [void]$outStr.AppendLine("")

                [void]$outStr.AppendLine("=== THIRD-PARTY APPS (-3) ===")
                foreach ($p in Get-PackageList $rawThirdParty) { [void]$outStr.AppendLine($p) }
                [void]$outStr.AppendLine("")

                [void]$outStr.AppendLine("=== SYSTEM APPS (-s) ===")
                foreach ($p in Get-PackageList $rawSystem) { [void]$outStr.AppendLine($p) }
                [void]$outStr.AppendLine("")

                [void]$outStr.AppendLine("=== DISABLED APPS (-d) ===")
                foreach ($p in Get-PackageList $rawDisabled) { [void]$outStr.AppendLine($p) }
                [void]$outStr.AppendLine("")

                [void]$outStr.AppendLine("=== ENABLED APPS (-e) ===")
                foreach ($p in Get-PackageList $rawEnabled) { [void]$outStr.AppendLine($p) }
                [void]$outStr.AppendLine("")

                [void]$outStr.AppendLine("=== ALL APPS INCLUDING UNINSTALLED/HIDDEN (-u) ===")
                foreach ($p in Get-PackageList $rawUninstalled) { [void]$outStr.AppendLine($p) }
                [void]$outStr.AppendLine("")

                [void]$outStr.AppendLine("=== APPS WITH INSTALLER SOURCES (-i) ===")
                foreach ($p in Get-PackageList $rawInstallers) { [void]$outStr.AppendLine($p) }
                [void]$outStr.AppendLine("")

                [void]$outStr.AppendLine("=== APPS WITH FILE PATHS (-f) ===")
                foreach ($p in Get-PackageList $rawPaths) { [void]$outStr.AppendLine($p) }

                Set-Content -Path $sfd.FileName -Value $outStr.ToString() -Encoding UTF8 -Force -ErrorAction SilentlyContinue

                $inputForm.Cursor = [System.Windows.Forms.Cursors]::Default
                [void][System.Windows.Forms.MessageBox]::Show("Detailed package list exported successfully!`n`nYou can open the text file to browse categories, copy the desired package name, and paste it into the uninstall field.", "Export Success", [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Information)
            }
            $sfd.Dispose()
        } catch {
            [void][System.Windows.Forms.MessageBox]::Show("Failed to export package list: $($_.Exception.Message)", "Error", [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Error)
        } finally {
            $btnExportPkgs.Enabled = $true
            $btnOk.Enabled = $true
            $txtPkg.Enabled = $true
            $grpUninstMode.Enabled = $true
            $inputForm.Cursor = [System.Windows.Forms.Cursors]::Default
        }
    })

    $inputForm.AcceptButton = $btnOk

    if ($form.WindowState -eq [System.Windows.Forms.FormWindowState]::Maximized -or $form.Width -gt 700) {
        $inputForm.Width = 650
    }

    try {
        if ($inputForm.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) {
            $pkgName = $txtPkg.Text.Trim()
            if ($null -ne $pkgName -and $pkgName -ne "") {

                # Check package name format to prevent shell injection
                if ($pkgName -notmatch '^[a-zA-Z0-9\._\-]+$') {
                    [void][System.Windows.Forms.MessageBox]::Show("Invalid package name format. Only alphanumeric characters, dots, underscores, and dashes are allowed.", "Validation Error", [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Warning)
                    return
                }

                $btnInstall.Enabled = $false
                $btnUninstall.Enabled = $false
                $menuStrip.Enabled = $false

                Write-AppLog "--------------------------------"
                Write-AppLog "Initializing ADB daemon and scanning for devices..."

                $targetDev = Get-TargetDevice

                if ([string]::IsNullOrEmpty($targetDev)) {
                    $modeStr = Get-ConnectionModeText
                    Write-AppLog "Error: No active $modeStr device found."
                    [void][System.Windows.Forms.MessageBox]::Show("No active $modeStr device detected! Please check your connection or switch the Source Connection in the Settings menu.", "Device Not Found", [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Warning)

                    $btnInstall.Enabled = $true
                    $btnUninstall.Enabled = $true
                    $menuStrip.Enabled = $true
                    return
                }

                Write-AppLog "Target device: $targetDev"
                Write-AppLog "Uninstalling: $pkgName"

                if ($radKeep.Checked) {
                    $uninstallArg = "-s `"$targetDev`" shell pm uninstall -k `"$pkgName`""
                    Write-AppLog "(Mode: Keep Data [-k])"
                } elseif ($radSys.Checked) {
                    $uninstallArg = "-s `"$targetDev`" shell pm uninstall -k --user 0 `"$pkgName`""
                    Write-AppLog "(Mode: System App / Debloat [-k --user 0])"
                } elseif ($radDisable.Checked) {
                    $uninstallArg = "-s `"$targetDev`" shell pm disable-user --user 0 `"$pkgName`""
                    Write-AppLog "(Mode: Disable/Hide App [pm disable-user])"
                } else {
                    $uninstallArg = "-s `"$targetDev`" shell pm uninstall `"$pkgName`""
                    Write-AppLog "(Mode: Standard Wipe)"
                }

                $uninstallResult = Invoke-AdbCommand $uninstallArg
                Write-AppLog "Result: $uninstallResult"

                [System.Media.SystemSounds]::Exclamation.Play()

                if ($null -eq $script:logcatProcess -or $script:logcatProcess.HasExited) {
                    Write-AppLog "Releasing ADB USB interface lock..."
                    Stop-AdbServer
                }

                $btnInstall.Enabled = $true
                $btnUninstall.Enabled = $true
                $menuStrip.Enabled = $true
            }
        }
    }
    finally {
        $inputForm.Dispose()
    }
})

# Enable/disable every main-window control involved in an install run. Single
# source of truth so the start/failure/finish paths can never drift apart.
function Set-InstallControlsEnabled {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param([bool]$Enabled)

    if (-not $PSCmdlet.ShouldProcess("main window controls", "Enabled = $Enabled")) { return }
    $btnInstall.Enabled = $Enabled
    $btnUninstall.Enabled = $Enabled
    $menuStrip.Enabled = $Enabled
    $btnRefresh.Enabled = $Enabled
    $btnSelectAll.Enabled = $Enabled
    $btnUnselectAll.Enabled = $Enabled
    $btnRemove.Enabled = $Enabled
    $btnBrowse.Enabled = $Enabled
    $btnClearLog.Enabled = $Enabled
    $btnExportLog.Enabled = $Enabled
    $chkReinstall.Enabled = $Enabled
    $chkDarkMode.Enabled = $Enabled
    $grpSource.Enabled = $Enabled
    $list.AllowDrop = $Enabled
}

$btnInstall.Add_Click({

    if ($list.CheckedItems.Count -eq 0) {
        [void][System.Windows.Forms.MessageBox]::Show("No App selected.", "Information", [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Information)
        return
    }

    $installerSource = "com.android.vending"
    if ($radAurora.Checked) {
        $installerSource = "com.aurora.store"
    } elseif ($radFdroid.Checked) {
        $installerSource = "org.fdroid.basic"
    } elseif ($radCustom.Checked) {
        if ([string]::IsNullOrWhiteSpace($txtCustomSource.Text)) {
            [void][System.Windows.Forms.MessageBox]::Show("Please enter a custom installer package name.", "Warning", [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Warning)
            return
        }
        $installerSource = $txtCustomSource.Text.Trim()
    }

    if (-not (Test-PackageName -Name $installerSource)) {
        [void][System.Windows.Forms.MessageBox]::Show("Invalid installer source '$installerSource'. Use a plain package name (letters, digits, dot, underscore, hyphen only).", "Warning", [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Warning)
        return
    }

    Set-InstallControlsEnabled -Enabled $false
    Invoke-ProgressUpdate -Control $script:mainProgress -Value 0 -Text "Ready"

    try {
        Write-AppLog "--------------------------------"
        Write-AppLog "Initializing ADB daemon and scanning for devices..."

        $targetDev = Get-TargetDevice

        if ([string]::IsNullOrEmpty($targetDev)) {
            $modeStr = Get-ConnectionModeText
            Write-AppLog "Error: No active $modeStr device found."
            [void][System.Windows.Forms.MessageBox]::Show("No active $modeStr device detected! Please check your connection or switch the Source Connection in the Settings menu.", "Device Not Found", [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Warning)

            return
        }

        Write-AppLog "Target device: $targetDev"

        $snapshotItems = @($list.CheckedItems)
        $succeededPackages = @()
        $failedPackages = @()
        $processedCount = 0

        # Split APKs queued one-by-one (same folder, one base-like file, rest config.*)
        # are installed together as a set instead of failing one-by-one as singles.
        $snapshotPaths = @($snapshotItems | ForEach-Object { $script:apkMap[$_] } | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
        $splitGroupByPath = @{}
        foreach ($group in @(Get-SplitApkGroup -Paths $snapshotPaths)) {
            foreach ($groupPath in $group.Paths) { $splitGroupByPath[$groupPath] = $group }
        }
        $processedGroups = @{}

        foreach ($itemText in $snapshotItems) {
            Invoke-ProgressUpdate -Control $script:mainProgress -Value 0 -Text "Starting..."
            $apk = $script:apkMap[$itemText]
            if ([string]::IsNullOrWhiteSpace($apk)) {
                Write-AppLog "Skipping '$itemText': file path is no longer available."
                $failedPackages += $itemText
                $processedCount++
                continue
            }
            $originalName = Split-Path $apk -Leaf
            $ext = [System.IO.Path]::GetExtension($apk).ToLower()

            $splitGroup = $splitGroupByPath[$apk]
            if ($null -ne $splitGroup) {
                if ($processedGroups.ContainsKey($splitGroup.BasePath)) { continue }
                $processedGroups[$splitGroup.BasePath] = $true
            }

            $processedCount++
            $isContainer = (Test-Path $apk -PathType Container)
            $isBundleMode = ($null -ne $splitGroup -or $isContainer -or $ext -match '\.(apks|xapk|apkm|zip)$')

            Write-AppLog "--------------------------------"
            Write-AppLog "Processing: $originalName"

            if ($isBundleMode) {
                $tempExtDir = $null
                $bundleDir = $null
                $splitApks = @()
                $extractionFailed = $false

                if ($null -ne $splitGroup) {
                    Write-AppLog "Detected split APK set ($($splitGroup.Paths.Count) files in one folder). Installing together via install-multiple..."
                    $splitApks = @($splitGroup.Paths | ForEach-Object { Get-Item $_ -ErrorAction SilentlyContinue } | Where-Object { $null -ne $_ })
                } elseif ($isContainer) {
                    Write-AppLog "Detected Bundle Folder. Scanning split APKs..."
                    $bundleDir = $apk
                } else {
                    Write-AppLog "Detected Bundle/Split Package ($ext). Validating & Extracting..."
                    Invoke-ProgressUpdate -Control $script:mainProgress -Value 10 -Text "Validating Archive... 10%"
                    Invoke-ProgressUpdate -Control $script:mainProgress -Value 20 -Text "Extracting Bundle... 20%"

                    $tempExtDir = Join-Path ([System.IO.Path]::GetTempPath()) "bundle_$([Guid]::NewGuid().ToString('N').Substring(0,8))"
                    New-Item -ItemType Directory -Path $tempExtDir -Force | Out-Null

                    try {
                        # Single pass: zip-bomb caps (10000 entries / 3.5 GB) and
                        # zip-slip path-traversal checks before extraction.
                        $null = Expand-SafeArchive -ArchivePath $apk -DestinationPath $tempExtDir
                        $bundleDir = $tempExtDir
                    } catch {
                        $extractionFailed = $true
                        $failedPackages += $originalName
                        Write-AppLog "Error: Failed to extract bundle '$originalName': $($_.Exception.Message). Skipping..."
                    }
                }

                if (-not $extractionFailed -and $null -eq $splitGroup -and -not [string]::IsNullOrEmpty($bundleDir)) {
                    $splitApks = @(Find-BundleApkFile -Path $bundleDir)
                }

                if (-not $extractionFailed) {
                    # Base APK may be "base.apk" (bundletool/APKMirror) or a suffixed
                    # name such as "base-487-lspatched.apk" (LSPatch-style bundles).
                    $baseApkFile = Resolve-BundleBaseApk -ApkFiles $splitApks

                    if ($splitApks.Count -eq 0) {
                        $failedPackages += $originalName
                        Write-AppLog "Error: No valid APK files found inside the bundle."
                    } elseif ($null -eq $baseApkFile) {
                        $failedPackages += $originalName
                        Write-AppLog "Error: No base APK (base.apk or base-*.apk) found in the bundle. Invalid archive structure. Skipping..."
                    } elseif ($splitApks.Count -gt 150) {
                        $failedPackages += $originalName
                        Write-AppLog "Error: APK fragment count exceeds safe limit ($($splitApks.Count) files). Skipping to prevent command-line overflow."
                    } else {
                        Write-AppLog "Found $($splitApks.Count) split APKs (base: $($baseApkFile.Name)). Installing via install-multiple..."
                        Write-AppLog "(Fake Source: $installerSource)"
                        if ($chkReinstall.Checked) { Write-AppLog "(Using -r flag for reinstallation)" }
                        Invoke-ProgressUpdate -Control $script:mainProgress -Value 50 -Text "Installing Split APKs... 50%"

                        $multipleArgs = Get-InstallMultipleArgument -TargetDevice $targetDev -ApkFiles $splitApks -Reinstall:$chkReinstall.Checked -InstallerSource $installerSource
                        $installEx = Invoke-AdbCommandEx -ArgumentString $multipleArgs
                        Write-AppLog "Result: $($installEx.Output)"
                        $installOk = Test-InstallSuccess -Output $installEx.Output -ExitCode $installEx.ExitCode

                        if (-not $installOk) {
                            # Universal bundles (like the LSPatch one) carry splits for
                            # every ABI/density; some devices reject that full set.
                            # Retry once with only this device's compatible splits.
                            Write-AppLog "install-multiple was rejected; retrying with device-compatible splits only..."
                            $deviceAbis = @(Get-TargetDeviceAbi -TargetDevice $targetDev)
                            $deviceDensity = Get-TargetDeviceDensity -TargetDevice $targetDev
                            $compatibleApks = @(Select-CompatibleSplitApk -ApkFiles $splitApks -AbiList $deviceAbis -DensityDpi $deviceDensity)
                            if ($compatibleApks.Count -gt 0 -and $compatibleApks.Count -lt $splitApks.Count) {
                                Write-AppLog "Retrying install-multiple with $($compatibleApks.Count) compatible APK(s)..."
                                $retryArgs = Get-InstallMultipleArgument -TargetDevice $targetDev -ApkFiles $compatibleApks -Reinstall:$chkReinstall.Checked -InstallerSource $installerSource
                                $retryEx = Invoke-AdbCommandEx -ArgumentString $retryArgs
                                Write-AppLog "Retry result: $($retryEx.Output)"
                                $installOk = Test-InstallSuccess -Output $retryEx.Output -ExitCode $retryEx.ExitCode
                            } else {
                                Write-AppLog "No incompatible splits to filter out; keeping the original result."
                            }
                        }

                        Invoke-ProgressUpdate -Control $script:mainProgress -Value 80 -Text "Finishing Installation... 80%"

                        if ($installOk) {
                            $succeededPackages += $originalName

                            if (-not [string]::IsNullOrEmpty($bundleDir)) {
                                $obbFolder = Join-Path $bundleDir "Android\obb"
                                if (Test-Path $obbFolder) {
                                    $obbItems = Get-ChildItem -Path $obbFolder -Directory
                                    foreach ($obbAppFolder in $obbItems) {
                                        Write-AppLog "Found OBB data. Pushing $($obbAppFolder.Name) to device..."
                                        [System.Windows.Forms.Application]::DoEvents()
                                        $pushObbArg = "-s `"$targetDev`" push `"$($obbAppFolder.FullName)`" `"/sdcard/Android/obb/`""
                                        $pushObbResult = Invoke-AdbCommand $pushObbArg
                                        Write-AppLog "OBB Push Result: $pushObbResult"
                                    }
                                }
                            }

                            Invoke-ProgressUpdate -Control $script:mainProgress -Value 100 -Text "Completed: $originalName 100%"
                        } else {
                            $failedPackages += $originalName
                            Write-AppLog "Error: Installation failed for '$originalName'."
                            Invoke-ProgressUpdate -Control $script:mainProgress -Value 0 -Text "Failed: $originalName"
                        }
                    }
                }

                # Only the temp extraction folder is ours to delete; a dropped
                # bundle folder belongs to the user and must stay untouched.
                if (-not [string]::IsNullOrEmpty($tempExtDir) -and (Test-Path $tempExtDir)) {
                    Remove-Item $tempExtDir -Recurse -Force -ErrorAction SilentlyContinue
                }
            } else {
                # Handle standard single APK
                $safeName = "install_$([Guid]::NewGuid().ToString('N').Substring(0,8)).apk"

                Write-AppLog "Pushing to device..."
                Invoke-ProgressUpdate -Control $script:mainProgress -Value 30 -Text "Pushing to Device... 30%"

                $pushArg = "-s `"$targetDev`" push `"$apk`" `"/data/local/tmp/$safeName`""
                $pushEx = Invoke-AdbCommandEx -ArgumentString $pushArg
                Write-AppLog $pushEx.Output

                $installOk = $false
                if ($pushEx.ExitCode -ne 0) {
                    Write-AppLog "Error: Failed to push '$originalName' to the device. Skipping install."
                } else {
                    Write-AppLog "Installing..."
                    Write-AppLog "(Fake Source: $installerSource)"
                    Invoke-ProgressUpdate -Control $script:mainProgress -Value 70 -Text "Installing APK... 70%"

                    if ($chkReinstall.Checked) {
                        Write-AppLog "(Using -r flag for reinstallation)"
                        $installArg = "-s `"$targetDev`" shell pm install -r -i `"$installerSource`" `"/data/local/tmp/$safeName`""
                    } else {
                        Write-AppLog "(Clean install, not using -r flag)"
                        $installArg = "-s `"$targetDev`" shell pm install -i `"$installerSource`" `"/data/local/tmp/$safeName`""
                    }

                    $installEx = Invoke-AdbCommandEx -ArgumentString $installArg
                    Write-AppLog "Result: $($installEx.Output)"
                    $installOk = Test-InstallSuccess -Output $installEx.Output -ExitCode $installEx.ExitCode
                }

                if ($installOk) {
                    $succeededPackages += $originalName
                    Invoke-ProgressUpdate -Control $script:mainProgress -Value 100 -Text "Completed: $originalName 100%"
                } else {
                    $failedPackages += $originalName
                    Invoke-ProgressUpdate -Control $script:mainProgress -Value 0 -Text "Failed: $originalName"
                }

                for ($w = 0; $w -lt 15; $w++) {
                    [System.Windows.Forms.Application]::DoEvents()
                    Start-Sleep -Milliseconds 50
                }

                Invoke-AdbCommand "-s `"$targetDev`" shell rm `"/data/local/tmp/$safeName`"" | Out-Null
            }
        }

        Write-AppLog "--------------------------------"
        Write-AppLog "Processed $processedCount package(s): $($succeededPackages.Count) succeeded, $($failedPackages.Count) failed."
        if ($failedPackages.Count -gt 0) {
            Write-AppLog "Failed: $($failedPackages -join '; ')"
        }
        [System.Media.SystemSounds]::Exclamation.Play()

    }
    catch {
        Write-AppLog "Exception: $_"
        [void][System.Windows.Forms.MessageBox]::Show($_.Exception.Message, "Error", [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Error)
    }
    finally {
        Write-AppLog "Cleaning up temporary files..."
        Write-AppLog "ADB temporary files cleaned."

        if ($null -eq $script:logcatProcess -or $script:logcatProcess.HasExited) {
            Write-AppLog "Releasing ADB USB interface lock..."
            Stop-AdbServer
        }

        Start-Sleep -Seconds 1
        Invoke-ProgressUpdate -Control $script:mainProgress -Value 0 -Text "Ready"
        Set-InstallControlsEnabled -Enabled $true
    }
})

$form.Add_FormClosing({
    if ($null -ne $script:activeLogcatForm -and -not $script:activeLogcatForm.IsDisposed) {
        $script:activeLogcatForm.Close()
    }
})

# Background ADB update check plumbing: a 500 ms UI timer polls the runspace
# started by Start-AdbUpdateCheck (manual menu click or the throttled startup
# check below), so neither path ever blocks the interface on the network.
$script:AdbUpdateCheckTimer = New-Object System.Windows.Forms.Timer
$script:AdbUpdateCheckTimer.Interval = 500
$script:AdbUpdateCheckTimer.Add_Tick({
    Complete-AdbUpdateCheck
    if ($null -eq $script:AdbUpdateCheckInFlight) {
        $script:AdbUpdateCheckTimer.Stop()
        $form.Cursor = [System.Windows.Forms.Cursors]::Default
    }
})

$form.Add_Shown({
    if (Test-AdbUpdateCheckDue -StatePath $script:AdbUpdateStatePath -IntervalDays 7) {
        if (Start-AdbUpdateCheck) {
            $script:AdbUpdateCheckTimer.Start()
        }
    }
})

try {
    [void]$form.ShowDialog()
} finally {
    $script:AdbUpdateCheckTimer.Stop()
    if ($null -ne $script:AdbUpdateCheckInFlight) {
        try { $script:AdbUpdateCheckInFlight.PowerShell.Dispose() } catch { Write-Debug $_ }
        $script:AdbUpdateCheckInFlight = $null
    }
    Stop-AdbServer
    Stop-AuditTranscript
    $form.Dispose()
}
