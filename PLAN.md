# Coffey Permanent Unlock & Magisk Root Plan

Once `coffey_check.py` (v2.0) returns a report from a live **2025 onn. 4K Plus (`coffey`)**, follow the matching path below to add full permanent unlock + Magisk root support to [`firejackson1/onn-14-oneclick-unlock-root`](https://github.com/firejackson1/onn-14-oneclick-unlock-root).

---

## Step 1: Select the Permanent Bootloader Unlock Path

### Path A — `jarvis2_direct_tee0_probe.avb_ta_reachable_from_shell == true` (Best Case)
* No memory-corruption exploit needed — `coffey` unlocks directly from `adb shell` (`uid=2000`) via `/dev/tee0` OP-TEE AVB TA (`023f8f1a-292a-432b-8fc4-de8471358067`), just like `YOC` and `jarvis2`.
* Compile `unlock_once_coffey` from `unlock_logic.h` pinned to `coffey` / bootloader `01.01.260305.112513`.

### Path B — Direct `/dev/tee0` Blocked by SELinux, `jarvis2_systemcontrol_app_probe.stage1_stack_leak_ok == true`
* Check `vendor_systemcontrol_metadata.files_sha256` and `saved_lr` from Stage 1:
  * If `systemcontrol` matches `jarvis2` `15016191`, `ssmpoc-teewrite-sdk34.apk` works directly.
  * If gadget offsets differ on `coffey`, pull `/vendor/bin/hw/vendor.amlogic.hardware.systemcontrol@1.1-service`, extract the 3 Thumb/ARM gadget offsets (`pop {r0..r6, pc}`, `add r0, sp, #0x20 ; blx r3`, `system@plt`), and build `ssmpoc-teewrite-coffey.apk`.

### Path C — Fallback If `ISystemControl` Is Patched
* Use **GhostLock** (`CVE-2026-43499`, `uid=0` + SELinux Permissive on kernel `5.15.196-android14-11-g3d26c188ef7e-ab14657224`) **one time** to invoke `unlock_once_coffey` against `/dev/tee0`, permanently flipping OP-TEE `lock_state` `1 -> 0`.

---

## Step 2: Pin Stock `init_boot.img` for Both `coffey` Builds

* **Build `15051976` (`URO4.260304.011.B1`):**
  * Full Google OTA: `https://android.googleapis.com/packages/ota-api/package/db1ba0cd0b332be68b0488095966feeb6b39305a.zip`
  * Stock `init_boot` size: `8388608` (8 MiB)
  * Stock `init_boot` SHA-256: `bc2112c2531acbd375ed67eb31fcbaa7412232fce777e49ba025d2b34d30dc61`
* **Build `16202347` (`URO4.260304.092`):**
  * Read back untouched stock `init_boot_b` (`/dev/block/mmcblk0p23`, 8 MiB) via GhostLock temp root (or extract from the official Google `16202347` full OTA).
  * Validate Android Boot Header v4 (`kernel_size == 0`, generic ramdisk `has_init == True`) with `inspect_boot_image.py` and record its SHA-256.

---

## Step 3: Roll Out in `onn-14-oneclick-unlock-root`

1. Add `coffey-15051976` and `coffey-16202347` to `supported_profiles` in `assets/profiles.json`:
   * `device_names`: `["coffey"]`
   * `serial_prefixes`: `["CUSA"]`
   * `bootloader`: `"01.01.260305.112513"`
   * `abi`: `"armeabi-v7a"`
   * `supported_slots`: `["_a", "_b"]`
   * `root_partition_base`: `"init_boot"`
   * `stock_partition_size`: `8388608`
2. Register the unlock binary/APK SHA-256 in `assets/NATIVE_SHA256.json` and add profile tests in `tests/test_multi_workflow.py`.
3. Verify end-to-end on hardware:
   * **Stage 3:** Flip OP-TEE AVB `lock_state` `1 -> 0` and verify readback `0`.
   * **Stage 4:** Reboot + factory data reset -> confirm `ro.boot.verifiedbootstate=orange`, `ro.boot.flash.locked=0`, `ro.boot.vbmeta.device_state=unlocked`.
   * **Stages 5–8:** Patch 8 MiB `init_boot` with Magisk -> flash active slot via USB Fastbootd -> verify `su -c id` (`uid=0`, SELinux Enforcing) and disable automatic OTAs (`ota_disable_automatic_update=1`).
