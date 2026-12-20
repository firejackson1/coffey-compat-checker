# Coffey Compatibility Checker (Standalone)

Read-only diagnostic script for the **2025 onn. 4K Plus (`coffey`)**.
It checks device properties, kernel version/architecture, `/dev/tee*` permissions, and partition layout over ADB, then saves a **serial-redacted** JSON report file (`coffey-report-<timestamp>.json`) to send back.

## Requirements
* Python 3.8+ (no `pip` packages needed)
* Android `adb` in `PATH` (or pass `--adb /path/to/adb`)
* USB debugging enabled on the `coffey` box

## Usage
```bash
python3 coffey_check.py
```
Or specify a Wi-Fi ADB target:
```bash
python3 coffey_check.py --target 192.168.1.50:5555
```
Send back the generated `coffey-report-*.json` file.
