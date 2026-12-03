# On-the-fly string decryption: scheme and recovered inventory

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`, IDA base 0. Stream "strings". This documents the obfuscated string decryption and the strings recovered from it. It contains no bypass guidance.

Evidence levels: **[static]** = decoded ELF/`.rodata` bytes (IDA / file); **[synthetic]** = the actual decoder handlers executed unmodified in Unicorn under an artificial JNI/libc/syscall/property model. **Nothing here is Android/device evidence.** All string recovery is [synthetic]: the real obfuscated handlers were run and their decoded output captured; the model only supplies environment responses, never the string bytes.

## 1. Verdict / decode scheme

The detection-sensitive strings are **not stored in plaintext**. They are decrypted **on the fly, one byte per instruction, inside the control-flow-flattened VM handlers** described in [the VM architecture report](libeac-vm-architecture.md). There is no single decryptor routine and no global key: every string has its own run of handlers.

Per string:

1. The ciphertext is a contiguous blob in `.rodata` at a fixed address (the blobs are scattered, one group per decoder — see §3). **[static]**
2. A dedicated handler chain reads it **one byte at a time**: `LDRB Wn,[cipher+i]` at a fixed address per instruction, then an MBA (mixed boolean-arithmetic) transform, then `STRB` of the decoded byte into a scratch buffer. Example decoder bytes at `0x1B6E04` (`LDRB W10,[X16,X13]`) … `0x1B72A8` (`STRB W12,[X9,X19]`). **[static]**
3. The transform mixes a **per-character-position key baked into the handler's `MOV`/`MOVK` immediates** (e.g. `MOVK X17,#0xAD65,LSL#32`) with **shared `.rodata` substitution tables** at `0x12460-0x12900` (16-entry printable-ASCII runs: `0x20-2f`, `0x30-3f`, `0x50-5f`, `0x60-6f`, `0x70-7f`, `0xc0-cf`, `0xd0-df`, `0xe0-ef`, `0xf0-ff`, plus inline constants and the checksum lane seeds). Every decoder reads these tables. **[static]**
4. The finished buffer is passed straight to its sink: `FindClass`/`GetMethodID`/`GetFieldID` names, an `openat`/`fstatat`/`newfstatat` path, a `__system_property_get` key, or a `snprintf` format. **[synthetic]**

**Algebra.** The effective per-byte operation is a **position-dependent substitution/XOR**. It is *not* a simple global transform: on the `android/app/ActivityThread` pair (ciphertext `0x123E0`, 26 bytes) no fixed XOR, byte-LCG, address-linear keystream, `plain=enc-k`, or self-chaining reproduces the plaintext, and the same ciphertext byte `0x65` decodes to **`a`** at position 0 and **`A`** at position 12. The derived XOR keystream `04 bd 97 56 81 ac 76 f9 67 be 70 50 24 d9 7a f5 69 1a d1 9b e2 fd 28 42 66 6b` is not stored anywhere in the file. **Consequence:** the table cannot be recovered by applying one formula to the ciphertext; it is recovered by **executing the decoders** (done here). Each plaintext is encrypted independently, so a string that appears on two paths has two distinct ciphertext copies at two addresses (e.g. `android/content/Context` at both the sandbox and hardware blobs).

**Validation [synthetic].** The handlers were run unmodified; outputs equal the expected sinks. `0x123E0` → `android/app/ActivityThread`, matching the prior synthetic `JNI_OnLoad` trace. Blob sizes match the decoded-string totals including NUL terminators (the `0x123E0` blob is 123 B = the 5 bootstrap strings; the root blob `0x15C5A`+`0x15DBD` = 368 B ≈ the 17 root strings).

Ordinary C++/mbedtls/demangler/RTTI literals (e.g. `TLS-ECDHE-RSA-WITH-AES-128-CBC-SHA256`, `N13easyanticheat6client4cEACE`, `%*s %7s %*s %*s %*s %n`) sit in cleartext in `.rodata` and are **not** part of this scheme; only the detection/bootstrap strings are encrypted.

## 2. Counts

- **61 unique decrypted strings** recovered (from 6 reachable paths; duplicates across paths counted once).
- **6 ciphertext blobs** located in `.rodata` (plus the shared table region).
- **19 strings flagged detection-relevant** (root/Magisk/su paths, SELinux contexts, `/proc/self/*`, `ro.debuggable`, `ro.dalvik.vm.native.bridge`).
- Categories: jni member names 15, property keys 13, jni signatures 11, Magisk paths 6, SELinux contexts 4, su/root-tool paths 4, jni class names 4, `/proc` paths 3, format strings 1.

## 3. Ciphertext regions (encrypted `.rodata`)

| Blob | Range | Len (B) | Decoder path | Static xref |
|---|---|---:|---|---|
| J | `0x123E0-0x1245B` | 123 | `JNI_OnLoad` bootstrap | pointer stored at `0x301B90`/`0x301B98` (protected data pool) |
| R | `0x15C5A-0x15DA9` + `0x15DBD-0x15DDE` | 335+33 | Root reporter (`0xD39DC`) | none (address computed in handler from `ctx+0x8`) |
| M | `0x15DFF-0x15E0F` | 16 | Memory reporter (`0x3BDA8`) | none (VM-computed) |
| S | `0x15E22-0x15ED9` + `0x17D7C-0x17D8F` | 183+19 | Sandbox reporter (`0x3D334`) | none (VM-computed) |
| I | `0x15F0D-0x15F1E` | 17 | Integrity reporter (`0x3FB00`) | `ADR X9,0x15F0D` in `sub_45AD0` (`0x45AFC`), `LDR W8` at `0x45B48` |
| H | `0x17AE0-0x17CD4` + `0x17CE0-0x17D2C` + `0x17D48-0x17D7C` | 500+76+52 | Hardware-ID reporter (`0x37E5C`) | none (VM-computed) |

Shared substitution/const tables: **`0x12460-0x12900`** (read by every decoder). Confirmed ciphertext (not plaintext) by inspection, e.g. `0x15F0D` = `c3 9b ed 6d 15 1e e3 c2 …` decrypts to `/proc/self/smaps`; `0x15DFF` = `19 1c db 9f …` → `/proc/self/maps`.

Most blobs have **no direct code xref** because handlers form the address at runtime from `ctx+0x8` (the image delta), consistent with the VM design; the two exceptions (`0x123E0` via a relocated data pointer, `0x15F0D` via a direct `ADR`) are noted above.

## 4. Recovered strings (categorised)

### JNI class names
`android/app/ActivityThread`, `android/content/Context`, `android/content/pm/PackageManager`, `android/provider/Settings$Secure`

### JNI member names / fields
`currentActivityThread`, `getApplication`, `getContentResolver`, `getString`, `getPackageManager`, `getPackageInfo`, `getFilesDir`, `getApplicationInfo`, `getAbsolutePath`, `android_id`, `firstInstallTime`, `dataDir`, `sourceDir`, `nativeLibraryDir`, `android`

### JNI signatures / type descriptors
`()Landroid/app/ActivityThread;`, `()Landroid/app/Application;`, `()Landroid/content/ContentResolver;`, `(Landroid/content/ContentResolver;Ljava/lang/String;)Ljava/lang/String;`, `()Landroid/content/pm/PackageManager;`, `(Ljava/lang/String;I)Landroid/content/pm/PackageInfo;`, `()Ljava/io/File;`, `()Landroid/content/pm/ApplicationInfo;`, `()Ljava/lang/String;`, `Ljava/lang/String;`, `J`

### Android property keys
Root detection: **`ro.debuggable`**, **`ro.dalvik.vm.native.bridge`** (Houdini/zygisk bridge).
Device fingerprint: `ro.build.date`, `ro.build.id`, `ro.build.fingerprint`, `ro.build.version.release`, `ro.build.version.security_patch`, `ro.bootloader`, `ro.product.manufacturer`, `ro.product.model`, `ro.product.board`, `ro.product.device`, `ro.soc.model`

### File paths — `/proc` (DETECTION)
`/proc/self/maps`, `/proc/self/mountinfo`, `/proc/self/smaps`

### File paths — su / root tools (DETECTION)
`/system/bin/su`, `/system/xbin/su`, `/vendor/bin/su`, `/system/build.prop`

### File paths — Magisk (DETECTION)
`/sbin/.magisk`, `/sbin/.magisk/device/socket`, `/debug_ramdisk/.magisk`, `/debug_ramdisk/.magisk/device/socket`, `/data/adb/magisk`, `/data/adb/modules`

### SELinux contexts — Magisk (DETECTION)
`/sys/fs/selinux/context`, `u:r:magisk:s0`, `u:object_r:magisk_file:s0`, `u:object_r:magisk_log_file:s0`

### Format strings
`0x%X` (renders `PackageInfo.firstInstallTime`, per the hardware reporter)

## 5. What each path decrypts (usage)

- **`JNI_OnLoad` bootstrap** (blob J): `FindClass("android/app/ActivityThread")` → static `currentActivityThread()` → `getApplication()` — the standard route to the Android `Application`/`Context` without a passed-in context.
- **Root reporter** (blob R): checks su binaries, Magisk socket/module/daemon paths, Magisk SELinux file contexts against `/sys/fs/selinux/context`, parses `/proc/self/mountinfo` and `/system/build.prop`, and reads `ro.debuggable` and `ro.dalvik.vm.native.bridge` (zygisk/houdini). Matches [the reporter pipeline findings](libeac-reporters-pipeline.md).
- **Memory reporter** (blob M): `/proc/self/maps` (executable-mapping inventory).
- **Integrity reporter** (blob I): `/proc/self/smaps`. (The `linker64`/`linker` module-name filter noted in prior work uses a separate, non-VM comparison at `0x3FC18` and was not re-captured here.)
- **Sandbox reporter** (blob S): JNI `Context.getFilesDir`/`getApplicationInfo` and `ApplicationInfo.dataDir/sourceDir/nativeLibraryDir`.
- **Hardware-ID reporter** (blob H): JNI `Settings.Secure.getString(android_id)`, `PackageManager.getPackageInfo("android").firstInstallTime` (rendered `0x%X`), and 11 device-fingerprint properties.

## 6. Files

- `scripts/strings_decode_capture.py` — unified capture: runs each path's decoders in Unicorn, harvests decoded plaintext at the sinks and the `.rodata` ciphertext read-set. Per-case outputs `scripts/strings_decode_capture_{case}.json`.
- `scripts/strings_locate.py` — full-`.rodata` read-set probe used to locate each path's ciphertext blob.
- `scripts/strings_capture.py` — initial per-write decode-capture (correlates buffer writes to ciphertext reads; confirmed `0x123E0` → `android/app/ActivityThread`).
- `scripts/strings_probe_root.py` — full read-set probe for the root path.
- `reports/libeac-strings-inventory.json` — machine-readable inventory (scheme, blobs, 61 strings with category + detection flag + paths).

## 7. Open questions

1. **Exact per-string sub-addresses** inside the multi-string blobs (R, S, H) are not pinned; only blob ranges and string sets are given. Decode order ≈ use order, and the blob lengths match the string totals, but the precise byte offset of each string within a blob was not individually confirmed.
2. **The MBA transform's closed form** (how the baked immediates and the `0x12460` tables combine per position) is not lifted; recovery here is by execution, not by a static formula. A full lift would make static decryption of any new blob possible.
3. **Completeness.** Only strings on the 6 reached paths were captured. Other protected functions likely decrypt further strings (e.g. the `linker64`/`linker` filter, EOS/analytics paths). A broader driver would extend the inventory.
4. **Android confirmation.** All recovery is synthetic; in-memory bytes and decoder behaviour were not observed on a device.
