# `JNI_OnLoad`: bounded synthetic failure branches

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. Each row changes exactly one artificial JNI response while the other responses remain successful. Three deterministic offline seeds were run for every case. The return sentinel is distinct from the synthetic JNI stubs. These are control-flow experiments, not Android-runtime results.

| Altered JNI result | Observed JNI tail | `JNI_OnLoad` return (`jint`) | Protected transitions |
| --- | --- | --- | ---: |
| `FindClass` returns null | `ExceptionClear` | `JNI_ERR` (`-1`) | 13 |
| `GetStaticMethodID` returns null | `GetMethodID`, `DeleteLocalRef`, `ExceptionClear` | `JNI_ERR` | 29 |
| `GetMethodID` returns null | `DeleteLocalRef`, `ExceptionClear` | `JNI_ERR` | 29 |
| `CallStaticObjectMethodV` returns null | `DeleteLocalRef`, `ExceptionCheck`, `ExceptionClear` | `JNI_ERR` | 31 |
| `ExceptionCheck` returns true | `ExceptionClear` | `JNI_ERR` | 31 |
| `CallObjectMethodV` returns null | `DeleteLocalRef`, `ExceptionCheck`, `ExceptionClear` | `JNI_ERR` | 33 |
| `NewGlobalRef` returns null | `DeleteLocalRef` | `JNI_ERR` | 33 |

All 21 runs reached the synthetic caller return address `0x7400000` with `X0=0xFFFFFFFF`. JNI table index 17 is `ExceptionClear`, confirmed against the installed Android NDK `jni.h`. A null static method result did not prevent the subsequent `GetMethodID` call on this modeled path. The matrix proves these local branches under the supplied responses; it does not establish how Android supplies exceptions or whether these failure conditions occur in production. Machine-readable evidence: `reports/libeac-jni-onload-synthetic-failure-matrix.json`; replay: `scripts/trace_jni_onload_failures.py`.
