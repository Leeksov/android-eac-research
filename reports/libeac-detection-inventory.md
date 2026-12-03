# Detection & telemetry inventory

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. One table of every signal the client collects or checks, its source, the record it feeds, and how it leaves. Synthesis of [env probes](libeac-envcheck-report.md), [reporters](libeac-reporters-pipeline.md)/[fields](libeac-reporters3-fields.md), [strings](libeac-strings-decryption.md), [syscalls](libeac-syscalls-surface.md) and [transport](libeac-serversim-findings.md). Evidence: **[S]** static, **[Y]** synthetic emulator. Nothing is device-observed.

## Signals collected (→ reporter record → wire)

| Signal | Source (syscall / JNI / property / path) | Record | Ev |
| --- | --- | --- | --- |
| Android ID | JNI `Settings.Secure.getString(cr,"android_id")` | Hardware `0x3FE8E969` | Y |
| Build fingerprint (13 fields) | `__system_property_get`: `ro.build.date`, `ro.product.{manufacturer,model,board}`, `ro.soc.model`, `ro.build.{id,fingerprint,version.release,version.security_patch}`, `ro.product.device`, `ro.bootloader`; SDK via JNI | Hardware | Y |
| First install time | JNI `PackageManager` → rendered `0x%X` seconds | Hardware | Y |
| Executable memory maps | `openat/read/close` `/proc/self/maps`, keep executable lines | Memory `0xA6BB9CB5` | Y |
| App paths | JNI `Context`: filesDir, dataDir, sourceDir (APK), nativeLibraryDir | Sandbox `0x6023FF3E` | Y |
| Root — su binaries | `newfstatat` on `/system/bin/su`, `/system/xbin/su`, `/vendor/bin/su` | Root `0x9591F867` (positive only) | Y |
| Root — Magisk paths | `newfstatat` on `/sbin/.magisk`, `/data/adb/magisk`, `/data/adb/modules`, `/debug_ramdisk/.magisk` | Root | Y |
| Root — SELinux contexts | `openat/write/read-back` `/sys/fs/selinux/context`; compares `u:r:magisk:s0`, `u:object_r:magisk_file:s0`, `u:object_r:magisk_log_file:s0` | Root | Y |
| Root — mounts / props | `/proc/self/mountinfo`, `/system/build.prop`, `ro.debuggable` | Root | Y |
| Zygisk native bridge | `ro.dalvik.vm.native.bridge` → `strstr "libzygisk"` (`0xD3FF4`) | Root / state | Y |
| Code integrity (load time) | self-checksum of RX `[0x35550,0xB8000)` + protected `[0xC8000,0x304000)` | → `exit_group(0xEAC)` on mismatch, not a record | Y |
| Code integrity (runtime) | comparator `0x4313C`: on-disk ELF vs live memory via `pread64(/proc/self/mem)` or `process_vm_readv`; import slots vs `dlsym`; `/proc/self/smaps` (needs `Swap:`) | Integrity `0xB906C148` | S (armed; not reached offline) |

## Checks that gate rather than report

| Check | Mechanism | Ev |
| --- | --- | --- |
| Debugger / tracer | **absent** — no `ptrace`, no `/proc/self/status` TracerPid, no SIGTRAP | S |
| seccomp / syscall filter | **absent** — no `prctl`/seccomp | S |
| Emulator (qemu/goldfish) | **absent** — only native-bridge + fingerprint | S |
| Timing | `clock_gettime` / one `CNTVCT_EL0`, used for scheduling & entropy, not deltas | Y/S |

## How it leaves the device

`reporter → record (header + TLV body) → stage-1 keystream → stage-2 RC4+ (at-rest) → pending queue 0xC2A30 → flush → protocol v5/v6 encrypt → transport(24B hdr + CRC-32C) → EOS MessageToServer → game callback → server`.

- Stage-2 is reversed at flush (not on the wire); protocol encryption uses the 16-byte session key, a **MODP-2048 DH** secret unreachable offline. See [wire format](libeac-wire-format.md).
- `Protect/UnprotectMessage` (game messages, separate from reports) = **AES-256-GCM / mbed TLS**.
- libeac opens **no socket** for reports; the game transports them. A separate HTTPS/mbedtls analytics channel exists off the reporter path.

## Scheduling

Five reporters built by `sub_52028` / listed at `0xC29F0`. Hardware ID runs once immediately; Root/Sandbox (delay 3 ms) and Integrity/Memory (delay 8 ms) are parked at `cEAC+0x1D68` with a 300000 ms (5 min) period. The periodic drain is gated behind a live session (unreachable offline). The worker re-runs a task only if its callback returns non-zero; all five return 0.
