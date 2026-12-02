# Hardware ID reporter callback: bounded input inventory

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. The reporter factory at `0x36D60` constructs the hardware reporter at `0x36DD0`. Its subobject vtable is `0xB93E0`; method `+0x10` points to `0x37898`, which schedules callback `0x37E5C`. That wrapper enters protected code through `0x37B08 -> 0xD1ADC`. Registration does not prove execution in a game session.

An isolated callback has no `JavaVM*` at global `0xC4948` and stops at the JNI environment helper. With an **artificial** JavaVM/JNIEnv and object responses, three bounded seeds followed the same early JNI sequence:

1. `FindClass("android/content/Context")`, `GetMethodID("getContentResolver", "()Landroid/content/ContentResolver;")`, and `CallObjectMethodV`.
2. `FindClass("android/provider/Settings$Secure")`, `GetStaticMethodID("getString", "(Landroid/content/ContentResolver;Ljava/lang/String;)Ljava/lang/String;")`, `NewStringUTF("android_id")`, and `CallStaticObjectMethodV`. The result is converted with `GetStringUTFChars`.
3. `Context.getPackageManager()`, `PackageManager.getPackageInfo("android", flags)`, then `GetFieldID("firstInstallTime", "J")` and `GetLongField` on the returned `PackageInfo`.

The path also reads six Android properties with `__system_property_get`: `ro.build.date`, `ro.product.manufacturer`, `ro.product.model`, `ro.product.board`, `ro.soc.model`, and `ro.hardware`. The installed NDK `jni.h` confirms the JNI table indices in the trace.

The model supplied Android ID `0123456789abcdef`, a synthetic `firstInstallTime`, empty property values, fixed clock values, and the same fake object for several Java return types. After 33 JNI calls, it reached the 245-transition bound; no final identifier representation, task record, network payload, or EAC verdict was established. [Machine-readable trace](libeac-hardware-reporter-jni-synthetic-traces.json).

The reporter's JNI helper and the other four callbacks are described in [the callback inventory](libeac-reporter-callback-inventory.md). All conclusions above are about local code paths under supplied responses, not device behavior.
