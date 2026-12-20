# Coffey Compatibility Checker (Standalone)

Read-only diagnostic script for the **2025 onn. 4K Plus (`coffey`)**.
It checks device properties, kernel version/architecture, `/dev/tee*` permissions, and partition layout over ADB, then saves a **serial-redacted** JSON report file (`coffey-report-<timestamp>.json`) to send back.

---

## 1. Prepare Your `coffey` TV Box
1. Open **Settings → System → About** and click **Android TV OS build** 7 times to enable Developer options.
2. Open **Settings → System → Developer options** and turn on **USB debugging**.
3. Connect the box to your computer via USB (or connect to the same Wi-Fi network and note the box's IP address).
4. When **"Allow USB debugging?"** appears on the TV, check **Always allow** and click **OK**.

---

## 2. Windows
1. Install **[Python 3.8+](https://www.python.org/downloads/windows/)** (check **Add python.exe to PATH** during install).
2. Download **[Android SDK Platform-Tools for Windows](https://developer.android.com/tools/releases/platform-tools)** and extract it (for `adb.exe`).
3. Download **`coffey-compat-checker`**:
   ```powershell
   git clone https://github.com/firejackson1/coffey-compat-checker.git
   cd coffey-compat-checker
   ```
   *(Or click **Code → Download ZIP** on GitHub and extract it.)*
4. Run the checker (pass `--adb` if `adb.exe` is not in `PATH`):
   ```powershell
   python coffey_check.py --adb "C:\path\to\platform-tools\adb.exe"
   ```
   *(If connecting over Wi-Fi instead of USB, add `--target <TV-IP>:5555`.)*
5. Send back the **`coffey-report-<timestamp>.json`** file created in that folder.

---

## 3. Linux
1. Install `python3`, `git`, and `adb`:
   ```bash
   sudo apt update && sudo apt install -y python3 git android-tools-adb
   ```
   *(On Fedora/Arch, install `python3`, `git`, and `android-tools`.)*
2. Clone and run:
   ```bash
   git clone https://github.com/firejackson1/coffey-compat-checker.git
   cd coffey-compat-checker
   python3 coffey_check.py
   ```
   *(If connecting over Wi-Fi instead of USB, run `python3 coffey_check.py --target <TV-IP>:5555`.)*
3. Send back the **`coffey-report-<timestamp>.json`** file created in that folder.
