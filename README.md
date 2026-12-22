# Coffey Compatibility Checker v2.0 (Standalone)

Non-destructive diagnostic script for the **2025 onn. 4K Plus (`coffey`)**.
Tests **both** `jarvis2` permanent-unlock vectors and GhostLock readiness over ADB, then saves a **serial-redacted** JSON report file (`coffey-report-<timestamp>.json`) to send back:

1. **Direct `/dev/tee0` OP-TEE AVB TA probe (`bin/read_state`):** Read-only check (`TA_AVB_CMD_READ_LOCK_STATE`, command 2) from `adb shell`.
2. **App-only `ISystemControl` probe (`bin/ssmpoc-info-sdk34.apk` & `bin/ssmpoc-leak-sdk34.apk`):** Safe Stage 0 + Stage 1 probes adapted from [`tlsnine/ONN-4K-Pro-Simple`](https://github.com/tlsnine/ONN-4K-Pro-Simple) (automatically uninstalled afterward).
3. **Vendor SELinux & `systemcontrol` metadata:** Checks `/vendor/etc/selinux/*.cil` allow rules for `drm_device` / `systemcontrol_hwservice` and `systemcontrol` / `libpqcontrol` SHA-256 hashes.
4. **Device, kernel & partition layout:** Build/bootloader/slot properties (serial redacted), kernel match, `/dev/tee*` labels, and `init_boot`/`boot` layout.

See **[`PLAN.md`](PLAN.md)** for the full permanent unlock + Magisk root rollout plan once the v2.0 report comes back.

---

## Already Cloned Earlier? Update First
```bash
cd coffey-compat-checker
git pull
```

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

---

## Credits
* `read_state` read-only OP-TEE AVB probe from [`openensemble/onn-4k-pro-2026-unlock-root`](https://github.com/openensemble/onn-4k-pro-2026-unlock-root) / [`firejackson1/onn-14-oneclick-unlock-root`](https://github.com/firejackson1/onn-14-oneclick-unlock-root).
* `ssmpoc-info-sdk34.apk` & `ssmpoc-leak-sdk34.apk` read-only probes from [`tlsnine/ONN-4K-Pro-Simple`](https://github.com/tlsnine/ONN-4K-Pro-Simple).
