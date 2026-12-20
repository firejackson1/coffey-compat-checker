#!/usr/bin/env python3
"""Standalone read-only compatibility checker for onn. 4K Plus (coffey).

Collects redacted device properties, kernel info, /dev/tee* permissions, and
partition layout over ADB, then writes a shareable JSON report file.
Zero third-party Python dependencies (stdlib only).
"""
from __future__ import annotations

import argparse
import datetime
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

EXPECTED_BUILD_ID = "URO4.260304.011.B1"
EXPECTED_KERNEL = "5.15.196-android14-11-g3d26c188ef7e-ab14657224"


def redact_serial(serial: str) -> str:
    if not serial:
        return ""
    prefix_len = 4 if len(serial) >= 8 else min(3, len(serial))
    return f"{serial[:prefix_len]}<REDACTED:{len(serial)}chars>"


def parse_getprop(text: str) -> dict[str, str]:
    props: dict[str, str] = {}
    for line in text.splitlines():
        m = re.match(r"^\[([^\]]+)\]: \[(.*)\]$", line.strip())
        if m:
            props[m.group(1)] = m.group(2)
    return props


def run_adb(adb_path: str, target: str | None, *args: str, timeout: int = 20) -> subprocess.CompletedProcess:
    cmd = [adb_path]
    if target:
        cmd.extend(["-s", target])
    cmd.extend(args)
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)


def list_devices(adb_path: str) -> list[tuple[str, str]]:
    res = run_adb(adb_path, None, "devices", timeout=10)
    out: list[tuple[str, str]] = []
    for line in res.stdout.splitlines()[1:]:
        parts = line.strip().split()
        if len(parts) >= 2:
            out.append((parts[0], parts[1]))
    return out


def resolve_target(adb_path: str, explicit: str | None) -> str:
    if explicit:
        if ":" in explicit:
            run_adb(adb_path, None, "connect", explicit, timeout=15)
        return explicit

    ready = [s for s, st in list_devices(adb_path) if st == "device"]
    if len(ready) == 1:
        return ready[0]
    if len(ready) > 1:
        print("Connected ADB devices:")
        for idx, serial in enumerate(ready, 1):
            print(f"  {idx}. {serial}")
        choice = input("Select device number: ").strip()
        if choice.isdigit() and 1 <= int(choice) <= len(ready):
            return ready[int(choice) - 1]
        raise SystemExit("Invalid selection.")

    addr = input("No USB ADB device found. Enter TV IP:5555 (or press ENTER to exit): ").strip()
    if not addr:
        raise SystemExit("No ADB device connected.")
    target = addr if ":" in addr else f"{addr}:5555"
    res = run_adb(adb_path, None, "connect", target, timeout=15)
    if res.returncode != 0:
        raise SystemExit(f"ADB connect failed: {res.stdout} {res.stderr}".strip())
    return target


def collect_report(adb_path: str, target: str) -> dict:
    props_res = run_adb(adb_path, target, "shell", "getprop", timeout=15)
    if props_res.returncode != 0:
        raise SystemExit(f"Failed to read getprop from {target}: {props_res.stderr.strip()}")
    props = parse_getprop(props_res.stdout)

    def _sh(cmd: str) -> str:
        r = run_adb(adb_path, target, "shell", cmd, timeout=15)
        return r.stdout.strip()

    uname_r = _sh("uname -r")
    uname_m = _sh("uname -m")
    selinux = _sh("getenforce 2>/dev/null || true")
    perf_paranoid = _sh("cat /proc/sys/kernel/perf_event_paranoid 2>/dev/null || true")
    tee_nodes = _sh("ls -lZ /dev/tee* 2>&1 || true")
    by_name = _sh("ls -l /dev/block/by-name 2>/dev/null | grep -E 'init_boot|boot|vbmeta|misc' || true")

    device_name = props.get("ro.product.device", "")
    build_id = props.get("ro.build.id", "")

    return {
        "generated_at_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "read_only": True,
        "identity_redacted": {
            "device": device_name,
            "model": props.get("ro.product.model", ""),
            "brand": props.get("ro.product.brand", ""),
            "serial_redacted": redact_serial(props.get("ro.serialno", "")),
            "build_id": build_id,
            "build_incremental": props.get("ro.build.version.incremental", ""),
            "fingerprint": props.get("ro.build.fingerprint", ""),
            "android_release": props.get("ro.build.version.release", ""),
            "security_patch": props.get("ro.build.version.security_patch", ""),
            "bootloader": props.get("ro.bootloader", ""),
            "slot_suffix": props.get("ro.boot.slot_suffix", ""),
            "abilist": props.get("ro.product.cpu.abilist", ""),
            "verifiedbootstate": props.get("ro.boot.verifiedbootstate", ""),
            "flash_locked": props.get("ro.boot.flash.locked", ""),
            "vbmeta_device_state": props.get("ro.boot.vbmeta.device_state", ""),
        },
        "kernel_and_security": {
            "uname_r": uname_r,
            "uname_m": uname_m,
            "selinux_enforce": selinux,
            "perf_event_paranoid": perf_paranoid,
        },
        "coffey_ghostlock_check": {
            "is_coffey": device_name.lower() == "coffey",
            "expected_build_id": EXPECTED_BUILD_ID,
            "exact_build_match": build_id == EXPECTED_BUILD_ID,
            "expected_kernel": EXPECTED_KERNEL,
            "exact_kernel_match": uname_r == EXPECTED_KERNEL,
            "is_aarch64_kernel": uname_m == "aarch64",
        },
        "tee_nodes": tee_nodes.splitlines(),
        "partition_layout_excerpt": by_name.splitlines()[:20],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Read-only compatibility checker for onn. 4K Plus (coffey)."
    )
    parser.add_argument("--target", help="Explicit ADB serial or IP:5555")
    parser.add_argument("--adb", help="Explicit path to adb binary")
    parser.add_argument("--out", help="Output JSON path (default: coffey-report-<timestamp>.json)")
    args = parser.parse_args(argv)

    adb_path = args.adb or shutil.which("adb")
    if not adb_path:
        raise SystemExit("adb not found in PATH. Install Android platform-tools or pass --adb /path/to/adb.")

    target = resolve_target(adb_path, args.target)
    report = collect_report(adb_path, target)

    ts = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    out_path = Path(args.out) if args.out else Path(f"coffey-report-{ts}.json")
    out_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    print(json.dumps(report, indent=2))
    print(f"\nSaved serial-redacted report to: {out_path.resolve()}")
    print("Please send back that JSON file.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
