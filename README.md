# App Installer & Uninstaller

![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)
![Platform: Windows](https://img.shields.io/badge/Platform-Windows-lightgrey.svg)
![Language: PowerShell](https://img.shields.io/badge/Language-PowerShell-blue.svg)

A lightweight, portable Windows GUI utility built in PowerShell to easily manage Android apps and app bundles via Android Debug Bridge (ADB). 

This tool gives you a clean graphical interface for common ADB operations—like wireless debugging, logcat monitoring, batch installations, and system app debloating—without the hassle of typing manual command-line inputs.

## 📸 Screenshots

| Main Interface (Dark Mode) | Logcat Viewer |
| :---: | :---: |
| <img src="docs/main-ui.png" width="400" alt="Main Interface"> | <img src="docs/logcat.png" width="400" alt="Logcat Viewer"> |
| **Wireless Pairing** | **Install Progress** |
| <img src="docs/pairing.png" width="400" alt="Wireless Pairing"> | <img src="docs/install-progress.png" width="400" alt="Install Progress"> |

## ✨ Features

* **Graphical Interface:** A WinForms-based GUI that handles ADB operations in the background, keeping the interface completely responsive.
* **Logcat Viewer:** Real-time log monitoring with standard level filtering (Verbose, Debug, Info, Warning, Error, Fatal) and a dedicated App Crash Detection mode (`AndroidRuntime:E`). Logs can be quickly exported to a text file. The buffers are wide rolling windows (oldest lines trimmed at the cap instead of wiping everything), and the optional **Package** field shows only logs from one app (e.g. `com.facebook.katana`) — its PIDs are tracked automatically while capturing, even across app restarts.
* **Wireless Debugging:** Connects to Android 11+ devices via mDNS over local Wi-Fi. It includes a manual IP fallback and a secure pairing dialog for unauthenticated devices.
* **Device Targeting:** The Source Connection menu offers **Automatic** (default: USB Cable first, then Local Wi-Fi, with an mDNS rediscovery pass when neither is listed yet), **USB Cable**, and **Wireless (Local Wi-Fi)**. Commands are routed to the correct device based on the selected mode.
* **Batch Installation:** Install multiple `.apk` files sequentially. It uses temporary GUID proxy filenames to prevent Android shell syntax errors when installing files with spaces or special characters.
* **App Extractor (Pull Apps):** Extract installed apps or games directly from your device to your PC!
  * **Automatic Bundling:** If an app is a split-APK, it will automatically zip all parts into a clean `.apks` file.
  * **OBB Detection:** It silently checks for OBB data. If found, it grabs the data, merges it with the APKs, and spits out a ready-to-share .xapk file!
  * **Filtering & Manual Pull:** Filter by User Apps, System Apps, or easily type the exact package name you want to pull.
* **Drag-and-Drop:** Add APK files to your queue easily by dragging them straight from Windows Explorer.
* **Uninstaller Options:**
  * **Standard:** Completely removes the app and its data.
  * **Keep Data:** Uninstalls the app but preserves user data (`-k` flag).
  * **System App:** Uninstalls OEM bloatware for the current user (`--user 0`). No root required.
  * **Disable App:** Hides and disables apps (useful for bypassing strict Xiaomi/Oppo OS restrictions).
* **Fake Installer Sources:** Spoofs the installation source (e.g., Play Store, Aurora Store, F-Droid Basic). Custom package names are completely supported and saved automatically for your next session.
  > **⚠️ Note:** Aurora Store and F-Droid Basic require their respective apps to be installed on your device beforehand to be recognized as valid sources.
  
  > **💡 OEM Store Spoofing Guide:**
  If you are using an OEM device (Samsung, OPPO, Vivo, Xiaomi, Realme, etc.), you can easily spoof its native app store. Just copy and paste one of these into the Custom field:
  * Samsung (Galaxy Store): 
  ```text
  com.sec.android.app.samsungapps
  ```
  * Huawei (AppGallery):
  ```text
  com.huawei.appmarket
  ```
  * OPPO/Realme/OnePlus (App Market):
  ```text
  com.oppo.market
  ```
  * VIVO (V-Appstore):
  ```text
  com.vivo.appstore
  ```
  * Xiaomi/POCO/Redmi (GetApps):
  ```text
  com.xiaomi.mipicks
  ```
  * Amazon Fire (Amazon AppStore):
  ```text
  com.amazon.venezia
  ```
  * Standard Android Package Installer: 
  ```text
  com.google.android.packageinstaller
  ```
  
  (For other devices, just look for a built-in app named "App Market" or similar, find its package ID, and drop it into the Custom field!)

* **Dark Mode:** Built-in toggle for a dark theme interface.
* **ADB Update Check:** **Settings > Check for ADB Updates** checks Google's repository for a newer Android Platform Tools version. An automatic check also runs on startup at most once a week (in the background, without freezing the UI). Every check ends with a clear log line; a popup appears only when a newer version exists — stable releases as updates, and newer canary/pre-release builds explicitly labelled as canary (latest stable stays the recommended channel). Accepting the prompt installs the update in-app with the same validated downloader used for first-run setup (download → quarantine extraction → Google signature check → replace binaries → PATH), no browser needed.
* **Process Management:** Automatically terminates the ADB daemon after tasks are completed to allow safe USB ejection. Cleans up temporary proxy files and background processes when closed to ensure zero memory leaks.
* **Bundle Support:** Natively process and install `.apk`, `.apkm`, `.xapk`, `.apks`, and raw `.zip` files! It automatically extracts them in the background, pushes the split packages via `install-multiple` adb command, and even auto-pushes OBB data if detected. The base APK may be named `base.apk` or suffixed (e.g. `base-487-lspatched.apk` from LSPatch-style bundles). Already-extracted bundle **folders** can be dragged in as-is, and split APKs from the same folder checked together are installed as one set. If a device rejects a universal bundle containing every ABI/density split, the tool automatically retries with only the splits matching your device.

> [!WARNING]
> **📦 Wait, what about `.aab` (Android App Bundle) files?**
>
> You might see developers drop `.aab` files in their GitHub releases. This tool **intentionally ignores** them. Why? Because an `.aab` is a raw "blueprint" format meant for the Google Play Store servers, not your phone. Your Android device literally doesn't know how to install it directly!
>
> To install an `.aab` using this tool, you need to compile it into an `.apks` file first using Google's official `bundletool`.
>
> **Here's a quick tutorial on how to convert it:**
> 1. Make sure you have Java (JRE or JDK) installed on your PC.
> 2. Download the latest `bundletool.jar` from [Google's GitHub](https://github.com/google/bundletool/releases).
> 3. Put your `.aab` file and `bundletool.jar` in the same folder.
> 4. Open your terminal/command prompt in that folder and run this exact command:
>    ```cmd
>    java -jar bundletool.jar build-apks --bundle=your_app.aab --output=your_app.apks --mode=universal
>
> 5. You now have a compiled `your_app.apks` file. Just drag and drop that into the tool, and it will install flawlessly!
>

## 🚀 Download & Run

You do not need to install any PowerShell development tools to use this application.

1. Download the latest `.exe` binary from the **[Releases Page](https://github.com/chihafuyu/APK-Installer-Uninstaller/releases)**.
2. Ensure `adb.exe` is in your system PATH. If you don't have it installed, don't worry—the tool will automatically download and configure it for you!
3. Enable **USB Debugging** or **Wireless Debugging** on your Android device and connect it to your PC.
4. Run the executable.

> **⚠️ Security Note:** Because the executable is compiled from a PowerShell script (via PS2EXE), Windows SmartScreen or antivirus software might flag it as a false positive. You can safely click "More info" -> "Run anyway", or just add it to your antivirus exclusions.

## 🛠️ Build from Source

If you prefer to compile the executable yourself:

### Prerequisites
1. Windows OS with Windows PowerShell 5.1 or later.
2. The **[PS2EXE](https://github.com/MScholtes/PS2EXE)** module. If you don't have it installed, simply open PowerShell as Administrator and run this one-line command:

   ```powershell
   Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope CurrentUser -Force; Install-Module ps2exe -Scope CurrentUser -Force

### Compilation Steps

1. Clone this repository:
   ```cmd
   git clone https://github.com/chihafuyu/APK-Installer-Uninstaller.git
   ```
2. Navigate to the directory containing the cloned script:
   ```powershell
   cd .\path\to\cloned\repo
   ```
3. Run the compilation command. The `-noConsole` flag is strictly required to hide the background terminal window and prevent stray output boxes:
   ```powershell
   Invoke-PS2EXE .\APK-Installer-Uninstaller.ps1 .\ADB-APK-Installer.exe -noConsole -title "APK Installer & Uninstaller" -version "1.0.0.0"
   ```
   
   _(Optional: You can add a custom icon by appending `-icon .\logo.ico` to the command above)._
   
4. The compiled `.exe` binary will be generated in the same directory.
   
## 📝 License

This project is created by **chihafuyu** and is open-sourced under the **[MIT License](https://opensource.org/licenses/mit)**.

**Copyright (c) 2026 chihafuyu**

Basically: you are free to use, modify, and distribute this software for any purpose, as long as you keep the original copyright notice above. It is provided _"as is"_, without warranty of any kind. Use it at your own risk!