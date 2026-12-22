#!/usr/bin/env python3
"""Standalone non-destructive compatibility checker for onn. 4K Plus (coffey).

Tests BOTH jarvis2 permanent-unlock vectors and GhostLock readiness over ADB:
1. Direct /dev/tee0 OP-TEE AVB TA read-only probe (bin/read_state).
2. App-only ISystemControl HIDL probe (bin/ssmpoc-info-sdk34.apk + ssmpoc-leak-sdk34.apk).
3. Vendor SELinux rules & systemcontrol/libpqcontrol binary metadata.
4. Kernel / build / partition layout check (serial redacted).

Zero third-party Python dependencies (stdlib only).
"""
from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import re
import shutil
import subprocess
import sys
import time
import uuid
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
BIN_DIR = SCRIPT_DIR / "bin"

KNOWN_BUILDS = ("URO4.260304.011.B1", "URO4.260304.092")
EXPECTED_KERNEL = "5.15.196-android14-11-g3d26c188ef7e-ab14657224"

BUNDLED_SHA256 = {
    "read_state": "03d2c353a7b748767b280370ff656fd8cb10040c812bc42d99756b9efa788460",
    "ssmpoc-info-sdk34.apk": "5a797cae5994a6c0d45f96d73830e8d0a581c4b77020f77f9bc0dd5ffe0157d6",
    "ssmpoc-leak-sdk34.apk": "c32c56405ae20207d912637c4732cc154872f66b77b184f3d2d9fa08c5988b3c",
}


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def verify_bundled_probes() -> dict[str, str]:
    verified: dict[str, str] = {}
    for name, expected in BUNDLED_SHA256.items():
        p = BIN_DIR / name
        if not p.is_file():
            raise SystemExit(f"Missing bundled probe file: {p} (run `git pull` to get bin/).")
        actual = sha256_file(p)
        if actual != expected:
            raise SystemExit(f"SHA-256 mismatch for {name}: expected {expected}, got {actual}")
        verified[name] = actual
    return verified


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


def run_adb(adb_path: str, target: str | None, *args: str, timeout: int = 30) -> subprocess.CompletedProcess:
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


def probe_optee_read_state(adb_path: str, target: str, abilist: str) -> dict:
    """Push read_state and invoke read-only OP-TEE AVB TA command 2 from shell."""
    if "armeabi-v7a" not in abilist.split(","):
        return {
            "attempted": False,
            "avb_ta_reachable_from_shell": False,
            "reason_skipped": f"armeabi-v7a not in abilist ({abilist})",
        }

    remote_dir = f"/data/local/tmp/coffey-tee-probe-{uuid.uuid4().hex[:10]}"
    remote_bin = f"{remote_dir}/read_state"
    run_adb(adb_path, target, "shell", f"mkdir -m 700 {remote_dir}", timeout=10)
    try:
        push_res = run_adb(adb_path, target, "push", str(BIN_DIR / "read_state"), remote_bin, timeout=20)
        if push_res.returncode != 0:
            return {
                "attempted": True,
                "avb_ta_reachable_from_shell": False,
                "push_error": (push_res.stdout + " " + push_res.stderr).strip(),
            }
        run_adb(adb_path, target, "shell", f"chmod 700 {remote_bin}", timeout=10)
        exec_res = run_adb(adb_path, target, "shell", remote_bin, timeout=15)
        lines = [ln.strip() for ln in exec_res.stdout.splitlines() if ln.strip()]
        events = []
        lock_state = None
        reachable = False
        for ln in lines:
            try:
                ev = json.loads(ln)
                events.append(ev)
                if (
                    ev.get("stage") == "lock_state"
                    and ev.get("rc") == 0
                    and ev.get("ret") == "0x00000000"
                    and ev.get("a") in (0, 1)
                ):
                    reachable = True
                    lock_state = ev["a"]
            except ValueError:
                pass
        return {
            "attempted": True,
            "returncode": exec_res.returncode,
            "avb_ta_reachable_from_shell": reachable,
            "lock_state": lock_state,
            "events": events,
            "raw_stdout": lines,
            "raw_stderr": exec_res.stderr.strip(),
        }
    finally:
        run_adb(adb_path, target, "shell", f"rm -rf {remote_dir}", timeout=10)


def _run_one_ssmpoc_apk(
    adb_path: str, target: str, apk_name: str, pkg: str, marker: str = "SSM_RESULT", timeout_s: int = 25
) -> dict:
    apk_path = BIN_DIR / apk_name
    try:
        inst = run_adb(adb_path, target, "install", "-r", str(apk_path), timeout=60)
        inst_out = (inst.stdout + "\n" + inst.stderr).strip()
        if inst.returncode != 0 or "Success" not in inst_out:
            return {"attempted": True, "installed": False, "install_output": inst_out}

        run_adb(adb_path, target, "shell", f"am force-stop {pkg}", timeout=10)
        run_adb(adb_path, target, "logcat", "-c", timeout=10)
        run_adb(adb_path, target, "shell", f"am start -n {pkg}/com.f01.poc.MainActivity", timeout=15)

        deadline = time.monotonic() + timeout_s
        result_line = ""
        all_lines: list[str] = []
        while time.monotonic() < deadline:
            lc = run_adb(adb_path, target, "logcat", "-d", "-s", "SSMPOC:I", timeout=10)
            all_lines = [ln.strip() for ln in lc.stdout.splitlines() if ln.strip() and not ln.startswith("---------")]
            matches = [ln for ln in all_lines if marker in ln or ("SSM_RESULT" in ln and "stage=" not in ln)]
            if matches:
                result_line = matches[-1]
                break
            time.sleep(1.0)

        return {
            "attempted": True,
            "installed": True,
            "ssm_result": result_line,
            "logcat_lines": all_lines[-30:],
        }
    finally:
        run_adb(adb_path, target, "uninstall", pkg, timeout=20)


def probe_systemcontrol_app(adb_path: str, target: str) -> dict:
    """Run safe read-only Stage 0 (service/vtable) and Stage 1 (leak+restore) probes."""
    print("[*] Running Stage 0 read-only ISystemControl probe (ssmpoc-info-sdk34.apk)...")
    stage0 = _run_one_ssmpoc_apk(
        adb_path, target, "ssmpoc-info-sdk34.apk", "com.ssmpoc.info", marker="SSM_RESULT stage=0"
    )
    stage0_ok = "stage=0 ok=1" in stage0.get("ssm_result", "")

    stage1: dict = {"attempted": False}
    if stage0_ok:
        print("[*] Stage 0 passed! Running Stage 1 non-destructive leak+restore probe (ssmpoc-leak-sdk34.apk)...")
        stage1 = _run_one_ssmpoc_apk(
            adb_path, target, "ssmpoc-leak-sdk34.apk", "com.ssmpoc.leak", marker="SSM_RESULT stage=1"
        )
    else:
        stage1["reason_skipped"] = "stage0 did not report `stage=0 ok=1`"

    leak_ok = "leak=ok" in stage1.get("ssm_result", "")
    return {
        "stage0_service_and_vtable_ok": stage0_ok,
        "stage1_stack_leak_ok": leak_ok,
        "stage0": stage0,
        "stage1": stage1,
    }


def collect_report(adb_path: str, target: str, skip_apk_probe: bool = False) -> dict:
    verified_bins = verify_bundled_probes()
    props_res = run_adb(adb_path, target, "shell", "getprop", timeout=15)
    if props_res.returncode != 0:
        raise SystemExit(f"Failed to read getprop from {target}: {props_res.stderr.strip()}")
    props = parse_getprop(props_res.stdout)

    def _sh(cmd: str) -> str:
        r = run_adb(adb_path, target, "shell", cmd, timeout=20)
        return r.stdout.strip()

    uname_r = _sh("uname -r")
    uname_m = _sh("uname -m")
    selinux = _sh("getenforce 2>/dev/null || true")
    shell_id = _sh("id")
    perf_paranoid = _sh("cat /proc/sys/kernel/perf_event_paranoid 2>/dev/null || true")
    tee_nodes = _sh("ls -lZ /dev/tee* 2>&1 || true")
    by_name = _sh("ls -l /dev/block/by-name 2>/dev/null | grep -E 'init_boot|boot|vbmeta|misc' || true")

    vendor_bins = _sh("ls -lZ /vendor/bin/hw/*systemcontrol* /vendor/lib*/libpqcontrol* 2>/dev/null || true")
    vendor_hashes = _sh("sha256sum /vendor/bin/hw/*systemcontrol* /vendor/lib*/libpqcontrol* 2>/dev/null || true")
    sepolicy_drm = _sh("grep -E 'allow .* drm_device' /vendor/etc/selinux/*.cil 2>/dev/null | head -n 40 || true")
    sepolicy_ssm = _sh("grep -E 'systemcontrol_hwservice' /vendor/etc/selinux/*.cil 2>/dev/null | head -n 40 || true")

    abilist = props.get("ro.product.cpu.abilist", "")
    print("[*] Running read-only /dev/tee0 OP-TEE AVB TA probe (read_state)...")
    optee_probe = probe_optee_read_state(adb_path, target, abilist)

    if skip_apk_probe:
        ssm_probe: dict = {"attempted": False, "reason_skipped": "--skip-apk-probe specified"}
    else:
        ssm_probe = probe_systemcontrol_app(adb_path, target)

    device_name = props.get("ro.product.device", "")
    build_id = props.get("ro.build.id", "")

    return {
        "generated_at_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "checker_version": "2.0",
        "read_only": True,
        "bundled_probes_sha256": verified_bins,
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
            "abilist": abilist,
            "verifiedbootstate": props.get("ro.boot.verifiedbootstate", ""),
            "flash_locked": props.get("ro.boot.flash.locked", ""),
            "vbmeta_device_state": props.get("ro.boot.vbmeta.device_state", ""),
        },
        "kernel_and_security": {
            "shell_id": shell_id,
            "uname_r": uname_r,
            "uname_m": uname_m,
            "selinux_enforce": selinux,
            "perf_event_paranoid": perf_paranoid,
        },
        "jarvis2_direct_tee0_probe": optee_probe,
        "jarvis2_systemcontrol_app_probe": ssm_probe,
        "vendor_systemcontrol_metadata": {
            "files_ls": vendor_bins.splitlines(),
            "files_sha256": vendor_hashes.splitlines(),
            "sepolicy_drm_device_allows": sepolicy_drm.splitlines(),
            "sepolicy_systemcontrol_hwservice": sepolicy_ssm.splitlines(),
        },
        "coffey_ghostlock_check": {
            "is_coffey": device_name.lower() == "coffey",
            "known_builds": list(KNOWN_BUILDS),
            "known_build_match": build_id in KNOWN_BUILDS,
            "expected_kernel": EXPECTED_KERNEL,
            "exact_kernel_match": uname_r == EXPECTED_KERNEL,
            "is_arm64_capable_kernel": uname_m in ("aarch64", "armv8l"),
        },
        "tee_nodes": tee_nodes.splitlines(),
        "partition_layout_excerpt": by_name.splitlines()[:20],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Non-destructive compatibility checker v2.0 for onn. 4K Plus (coffey)."
    )
    parser.add_argument("--target", help="Explicit ADB serial or IP:5555")
    parser.add_argument("--adb", help="Explicit path to adb binary")
    parser.add_argument("--out", help="Output JSON path (default: coffey-report-<timestamp>.json)")
    parser.add_argument(
        "--skip-apk-probe",
        action="store_true",
        help="Skip temporary install/uninstall of read-only ssmpoc info/leak APKs",
    )
    args = parser.parse_args(argv)

    adb_path = args.adb or shutil.which("adb")
    if not adb_path:
        raise SystemExit("adb not found in PATH. Install Android platform-tools or pass --adb /path/to/adb.")

    target = resolve_target(adb_path, args.target)
    report = collect_report(adb_path, target, skip_apk_probe=args.skip_apk_probe)

    ts = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    out_path = Path(args.out) if args.out else Path(f"coffey-report-{ts}.json")
    out_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    print(json.dumps(report, indent=2))
    print(f"\nSaved serial-redacted report to: {out_path.resolve()}")
    print("Please send back that JSON file.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
