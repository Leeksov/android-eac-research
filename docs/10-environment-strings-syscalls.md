# 10 · Environment probes, strings & syscalls

[← index](../README.md)

What the client inspects about its runtime, the obfuscated strings behind those probes, and the raw syscall surface. All **static** or **synthetic** (emulator); nothing is device-observed.

## Environment / anti-analysis probes

| Category | Present | Notes |
| --- | --- | --- |
| Hooking / integrity | yes | `/proc/self/maps` scan → memory record; `dl_iterate_phdr` module inventory; `/proc/self/smaps`; load-time RX self-checksum → `exit_group(0xEAC)`; armed inline-patch/GOT-PLT comparator `0x4313C` (ELF-on-disk vs live memory via `pread64` on `/proc/self/mem` or `process_vm_readv`) |
| Emulator | yes | native-bridge check (`ro.dalvik.vm.native.bridge` → `strstr "libzygisk"`), build/hardware fingerprint |
| /proc + properties | yes | SELinux-context write probe, 9 su/Magisk paths, `mountinfo`, `build.prop`, sandbox JNI dirs |
| Timing | partial | `clock_gettime` / one `CNTVCT_EL0` used for scheduling & entropy, not deltas |
| Debugger / tracer | **no** | no `ptrace`, no `/proc/self/status` TracerPid, no SIGTRAP |
| seccomp | **no** | no `prctl` / seccomp |

Correction captured in the report: `sub_B1A70` / `sub_B4288` (dl_iterate_phdr + `process_vm_readv` + `rt_sigreturn`) are **statically-linked libunwind**, not an anti-cheat probe. → [envcheck report](../reports/libeac-envcheck-report.md)

## Obfuscated strings

Detection/bootstrap strings are not stored in plaintext — each is decrypted **one byte per instruction inside the flattening handlers** (per-position key in the handler immediates + shared `.rodata` sboxes at `0x12460–0x12900`); no global key, recoverable only by executing the decoders. 61 strings across 6 blobs recovered, 19 detection-relevant: su/Magisk paths, SELinux contexts, `/proc/self/{maps,smaps,mountinfo}`, `build.prop`, `ro.debuggable`, `ro.dalvik.vm.native.bridge`, plus the `ro.*` fingerprint keys and JNI class/method names. → [strings report](../reports/libeac-strings-decryption.md)

## Syscall surface

76 `svc #0` (33 inline static + 43 restore-context gateways; 29 resolved, 14 unreached). 13 distinct numbers: `fcntl, ioctl, openat, close, read, write, pread64, newfstatat, fstat, exit_group, clock_gettime, getpid, process_vm_readv`.

Notably **absent** as direct syscalls: `ptrace`, `mprotect`, `mmap/munmap`, `futex`, `getrandom`, `socket/connect`, `execve/clone` (locks go through bionic libc→futex; sockets via libc PLT; entropy via `/dev/urandom`). → [syscall surface](../reports/libeac-syscalls-surface.md)
