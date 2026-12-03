# 01 · Loading & JNI

[← index](../README.md)

`EacInitProvider.onCreate()` loads the native library with `System.loadLibrary("eac")`. The EAC Java classes declare no native methods of their own — all logic lives in the shared object and runs from `JNI_OnLoad`.

```mermaid
flowchart TD
    A["EacInitProvider.onCreate()"] -->|"System.loadLibrary(eac)"| B["JNI_OnLoad @ 0x355B0"]
    B --> G["GetEnv"]
    G --> F["FindClass android/app/ActivityThread"]
    F --> M["GetStaticMethodID / GetMethodID"]
    M --> N["NewGlobalRef / DeleteLocalRef"]
    N --> I["integrity checks → cEAC init"]
    I --> R["return JNI_VERSION_1_6"]

    E["libEOSSDK.so"] -->|dlopen + dlsym| X["EOS_AntiCheatClient_GetInterface @ 0x35DE0"]
```

## Exports

| Export | Address |
| --- | --- |
| `JNI_OnLoad` | `0x355B0` |
| `EOS_AntiCheatClient_GetInterface` | `0x35DE0` |

## What runs during `JNI_OnLoad`

In the fixed synthetic model (RELATIVE relocations applied, import stubs), `JNI_OnLoad` returns `JNI_VERSION_1_6` after 33,757 protected transitions. Along the way it reads the stack guard (`TPIDR_EL0`), calls `GetEnv`, `FindClass("android/app/ActivityThread")`, `GetStaticMethodID`, `GetMethodID`, `ExceptionCheck`, `NewGlobalRef`, `DeleteLocalRef`, runs the two integrity-check functions `sub_36134` / `sub_36548`, then builds `cEAC`, registers five reporters and starts two worker threads.

## Reports

- [JNI success path](../reports/libeac-jni-onload-extended.md)
- [JNI_OnLoad to return (fixed model)](../reports/libeac-model-jni-onload.md)
- [Failure branches](../reports/libeac-jni-onload-failure-branches.md)
- [EOS SDK boundary](../reports/libeac-eos-sdk-boundary.md)
