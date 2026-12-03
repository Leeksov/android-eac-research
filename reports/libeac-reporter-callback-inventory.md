# EAC reporter callback inventory

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. RTTI and the reporter registration routine at `0x36D60` identify root, memory, sandbox, integrity, and hardware reporters. The table below describes callback entry paths and bounded local behavior. Registration and offline execution do not prove which callbacks run during a real game session.

| Reporter | Scheduled callback | First protected entry | Verified local surface |
| --- | --- | --- | --- |
| Root | `0x3AD80` | `0xD39DC` | SELinux context write probe, Magisk/su paths, Android properties, mountinfo; see [root report](libeac-root-reporter-behavior.md). |
| Memory | `0x3BDA8` | `0xCFFB8` | `openat("/proc/self/maps")`; reads and parses mapping lines. |
| Sandbox | `0x3D334` | `0xCF880` | JNI lookups of app directories and APK/native-library paths. |
| Integrity | `0x3FB00` | `0xD60F0` | `dl_iterate_phdr` module inventory, then `/proc/self/smaps` open/read. |
| Hardware ID | `0x37E5C` | `0xD1ADC` | JNI Android ID, `PackageInfo.firstInstallTime`, six build/hardware properties; see [hardware report](libeac-hardware-id-reporter.md). |

## Memory reporter

With `openat=-13`, the bounded callback returns after seven protected transitions. With a synthetic empty maps file, it calls `read` and `close` and returns after nine. A single artificial mapping line causes `memchr` to find its newline and `sscanf` with format `%*s %7s %*s %*s %*s %n` to extract permissions and the consumed prefix length. One system-library line took 85 transitions; adding a second neutral sample-library line took 138 and caused an additional `memcmp` of parsed line/path data. Three seeds agreed in each case. This is parsing/collection evidence, not proof of live-memory comparison or an integrity verdict. [Machine-readable paths](libeac-memory-reporter-maps-synthetic-traces.json).

## Sandbox reporter and Java

IDA decompilation identifies `0x75CD8` as a JNI environment acquisition helper: it calls `JavaVM->GetEnv` (vtable index 6) with `JNI_VERSION_1_6`; on `JNI_EDETACHED=-2` it calls `AttachCurrentThread` (index 4) and marks the attachment. Companion `0x75D54` calls `JNIEnv->ExceptionCheck` (index 228), conditionally `ExceptionClear` (index 17), and `JavaVM->DetachCurrentThread` (index 5) only when this path attached the thread. These indices and signatures match the installed Android NDK `jni.h`. The global at `0xC4948` was renamed `g_EacJavaVM` in the annotated IDA database.

A standalone callback has that global unset and stops at its first indirect JavaVM call. With an **artificial** JavaVM/JNIEnv and path responses, three seeds made the same JNI sequence: `FindClass("android/content/Context")`, `GetMethodID("getFilesDir", "()Ljava/io/File;")`, `GetMethodID("getApplicationInfo", "()Landroid/content/pm/ApplicationInfo;")`, calls through `CallObjectMethodV`, `File.getAbsolutePath()`, `GetStringUTFChars`, then `ApplicationInfo` fields `dataDir`, `sourceDir`, and `nativeLibraryDir` through `GetFieldID`/`GetObjectField`/`GetStringUTFChars`. Local references and UTF strings were released between steps. The modeled path then repeats handler `0x1E68BC` with state `0xDC6C2544B5D6CC1B`, reaching the 80-transition bound. The fake objects and strings do not establish Android runtime reachability or result handling. [Machine-readable JNI path](libeac-sandbox-reporter-jni-synthetic-traces.json).

## Integrity reporter

The bounded callback first calls `dl_iterate_phdr` with callback `0x40034`. IDA pseudocode for that callback reads `dl_phdr_info` base, name, program-header pointer, and header count; it bounds the count at `0x80`, copies module names, and accumulates 56-byte program-header records into a vector. This is a module inventory stage, not itself a comparison or verdict.

With an empty synthetic module enumeration, the callback attempts `openat("/proc/self/smaps", O_CLOEXEC)` at `0x45BD4`. An artificial denied open returns after 14 protected transitions; an artificial descriptor with EOF performs `read` at `0x45D20`, `close` at `0x46254`, and returns after 15. Three seeds agreed per case. Contents of actual loaded modules and smaps were not modeled. [Machine-readable empty-module paths](libeac-integrity-reporter-empty-phdr-synthetic-traces.json).

All four areas still require tracing task records, aggregation, telemetry, and any server response before claiming what EAC enforces. The local analysis workspace has an IDA pseudocode archive for these callbacks and helpers (`libeac-reporter-decompiled.tar.gz`); it is not included in this repository.
