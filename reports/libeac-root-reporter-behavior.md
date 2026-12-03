# Root reporter callback: bounded local behavior

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. RTTI and the reporter's virtual method at `0x38870` link its scheduled callback to `0x3AD80`; that callback enters protected code through `0xD39DC`. The following paths are **offline synthetic executions** with explicit syscall, property, libc, and clock responses. They do not prove execution on an Android device or any EAC verdict.

## Filesystem and SELinux probes

The first protected path calls `openat(AT_FDCWD, "/sys/fs/selinux/context", O_WRONLY)` at `0xD6A50`. An earlier trace stopped at `0xD247C` with a null call pointer. That pointer is an unrelocated import of `memset`; with the ELF relocation modeled, the call is `memset(path,0,24)` and execution continues.

When the model returns file descriptor `3`, the callback makes three separate `openat` calls to that path and passes these generated strings to `write(fd, text, length)`, closing each descriptor afterward:

- `u:r:magisk:s0`
- `u:object_r:magisk_file:s0`
- `u:object_r:magisk_log_file:s0`

A simulated `openat=-13` skips those writes. Under both branches, with artificial `fstatat=-2`, the callback checks the same nine paths: `/sbin/.magisk`, `/sbin/.magisk/device/socket`, `/debug_ramdisk/.magisk`, `/debug_ramdisk/.magisk/device/socket`, `/data/adb/magisk`, `/data/adb/modules`, `/system/bin/su`, `/system/xbin/su`, and `/vendor/bin/su`. It also attempts to open `/proc/self/mountinfo`; the modeled successful-open path performs a `read` and `close`. The actual result handling for existing files and real mount contents is still unresolved. [Machine-readable syscall traces](libeac-root-reporter-extended-synthetic-traces.json).

## Android properties and branch differences

The callback queries `ro.dalvik.vm.native.bridge` and `ro.debuggable`. If the native-bridge value is nonempty, it calls `strstr(value, "libzygisk")` at `0xD3FF4`. With `openat=-13` and `fstatat=-2`, three seeds per artificial property case produced:

| Property case | Protected transitions | Additional local observation |
| --- | ---: | --- |
| Both empty | 76 | No `strstr` call. |
| `ro.debuggable=1` | 79 | Attempts `openat("/system/build.prop")`. |
| `ro.dalvik.vm.native.bridge=libhoudini.so` | 79 | Calls `strstr`; no `libzygisk` match. |
| `ro.dalvik.vm.native.bridge=libzygisk.so` | 153 | Takes a longer protected path. |
| Both `libzygisk.so` and `ro.debuggable=1` | 156 | Longer path plus `/system/build.prop` open attempt. |

All fifteen property-variant runs reached the synthetic caller return with `X0=0`. That value is the callback's return register in this model, **not an anti-cheat verdict**. The report does not identify task-record contents, aggregation, telemetry, or server enforcement. [Property differential](libeac-root-property-differential.json).

The offline harness and explicit external responses are in `scripts/devirt_probe.py`, `scripts/trace_root_reporter_extended.py`, and `scripts/trace_root_property_differential.py`. No real SELinux path was opened or written during these experiments.
