# `JNI_OnLoad`: extended bounded JNI path

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. This is a **synthetic, bounded** execution starting at the protected `JNI_OnLoad` continuation `0xD65BC`. It is not an Android runtime trace.

## Relocation that stopped the earlier trace

At `0x16A1BC`, the protected block loads a pointer from `0xB9168`; at `0xC93A0` it calls that pointer as `X8`. The raw ELF holds zero at `0xB9168`. `.rela.dyn` has an `R_AARCH64_ABS64` relocation there for the undefined symbol `memset`; IDA's loaded image displays the import slot as `0x304020`. Thus the earlier null call was an unmodeled linker relocation, not an unknown JNI method. The arguments at `0xC93A0` are `dst=0x7102F70`, `value=0`, `size=0x1B`. The offline model routes all twelve `memset` ABS64 slots to the local `.memset` hook at `0xB4A60`.

## JNI calls on the modeled success path

A simulated `JavaVM->GetEnv` succeeds with `JNI_VERSION_1_6` and supplies a synthetic `JNIEnv*`. JNI table indices below were verified against the installed Android NDK `jni.h`; the class and method strings were reconstructed by the protected code in memory and observed immediately before each call.

| Order | JNI API | Relevant arguments | Call site |
| ---: | --- | --- | --- |
| 1 | `FindClass` | `android/app/ActivityThread` | `0xD4708` |
| 2 | `GetStaticMethodID` | `currentActivityThread`, `()Landroid/app/ActivityThread;` | `0xCAAD0` |
| 3 | `GetMethodID` | `getApplication`, `()Landroid/app/Application;` | `0xD6564` |
| 4 | `CallStaticObjectMethodV` | synthetic ActivityThread class and method ID | `0x35E78` |
| 5 | `DeleteLocalRef` | class reference | `0xCF1EC` |
| 6 | `ExceptionCheck` | modeled false | `0xCD26C` |
| 7 | `CallObjectMethodV` | synthetic ActivityThread object and `getApplication` method ID | `0x35F14` |
| 8 | `DeleteLocalRef` | ActivityThread object | `0xD7E40` |
| 9 | `ExceptionCheck` | modeled false | `0xD0648` |
| 10 | `NewGlobalRef` | Application object | `0xD88F8` |
| 11 | `DeleteLocalRef` | local Application reference | `0xCAB5C` |

The observed sequence indicates that this path obtains `Application` through `ActivityThread` and retains a global JNI reference. It does not show which later EAC checks or EOS sessions use that reference.

## Later native initialization and limit

With synthetic successful pthread calls, deterministic entropy, fixed time values, and local allocation hooks, the path also opens `/dev/urandom` in `rb` mode twice, reads bytes, initializes mutexes/condition variables, and registers a destructor. These calls were observed in the offline model; neither their production timing nor success is established.

Three deterministic seeds reached the same control-state cycle: transition 109 is `0x1DEA88` with input and output state `0x803648207FD9ECED`, target `0xD0B68`; sixteen matching state/target repeats were captured before the 125-transition bound. A preceding `0x266344` transition first wrote that state. Later frame snapshots show that `ctx+0` changes across these repeats, and a local exit proof also permits a `v682=0` branch to `0xD4D50`. See [the cycle analysis](libeac-jni-control-cycle.md). The trace stops without a `JNI_OnLoad` return; the repeated branch is a property of the artificial model, not an Android-runtime conclusion.

Machine-readable evidence: `reports/libeac-jni-onload-extended-synthetic-trace.json`. The model is implemented in `scripts/devirt_probe.py` and the replay in `scripts/trace_jni_onload_extended.py`.

Seven modeled JNI failure variants all returned `JNI_ERR` across three offline seeds each. Most cleared an exception before return; the null `NewGlobalRef` variant returned after deleting its local reference. See `reports/libeac-jni-onload-failure-branches.md` and the machine-readable failure matrix.
