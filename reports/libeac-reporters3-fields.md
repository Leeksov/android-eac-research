# Reporters, stream 3: plaintext field layout of each reporter record before encryption

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`, IDA base 0. This documents **what data each reporter puts on the wire** (data-field documentation). It contains no bypass or evasion guidance. Nothing here was observed on an Android device or against a real server.

Evidence labels:
- **[static]**: IDA/Hex-Rays over the live DB `c922717633bc` and the relocated ELF.
- **[synthetic]**: unmodified `libeac` code run in the Unicorn **Model2** harness (`scripts/model2_probe.py`) from `scripts/model_snapshot_after_jni_onload.pkl`, with artificial JNI, property, syscall and file inputs and a deterministic clock/PRNG. Values such as `android_id = 0123456789abcdef` and `ro.product.manufacturer = SyntheticCo` are **model inputs**, not device data; what is evidence is the **layout** (which field sits at which offset, its size, framing and source).

## 1. Method

Each reporter callback was run in isolation under the semantic-JNI Model2. At the record constructor `0x50FD4(report, type, seq, data, len)` the `data` buffer is the **stage-1 ciphertext** (the plaintext record after the reporter's in-handler stage-1 cipher, before the stage-2 RC4+ in `0xCEC1C`). Fields were recovered two ways:

1. **Input differential.** Perturb one source value at a time and diff the pre-ctor buffer. The stage-1 keystream is input-independent and the clock/PRNG are fixed, so diffs are position-local; the stage-1 cipher is **chained** (a change propagates to the record end), so the **first-divergence offset marks the field start**. Same-length perturbations keep later fields aligned.
2. **Plaintext staging capture.** For hardware and sandbox the reporter assembles the plaintext body in a heap buffer before encryption; that buffer was snapshotted and TLV-decoded directly, giving the exact bytes.

The two methods agree on hardware to the byte.

## 2. Common record pipeline and header

**[static + synthetic]** A reporter handler builds a plaintext record `[header][TLV body]`, stage-1-encrypts it in place, then `0x50FD4` copies it and `0x51120 → 0xCEC1C` applies stage-2 (RC4+ keyed by the 32-byte trailer) and writes the trailer. `Report` object (0x40 bytes): `+0x00` u32 type, `+0x04` u16 process sequence counter, `+0x08` `vector<u8>` payload, `+0x20` 32-byte trailer (per-record PRNG nonce = stage-2 key). Crypto of both stages is covered in `libeac-crypto-findings.md`/`libeac-reporters2-findings.md`.

**Body framing [synthetic, proven on hardware].** The body is a sequence of **`[1-byte length][value]`** TLV fields; values are stored **verbatim** (a +1 input byte shifts all later fields by exactly 1). An absent optional field is a single `0x00` (length 0). The whole record is **NUL-padded to a 64-byte multiple**.

**Common header (record bytes 0–~36) [synthetic within-reporter + prior reporters2].** The header is stage-1 ciphertext and was not decrypted, but two fields are pinned by differentials because they change while the keystream stays fixed:

| Header offset | Role | Evidence |
| --- | --- | --- |
| 0–11 | fixed template (undecrypted) | static shape |
| **12–15** | **body length / entry-count** — changes with the number of body entries or total body length (varies for memory #maps-lines and sandbox; constant for hardware's fixed field set) | synthetic |
| 16–27 | fixed template (undecrypted) | — |
| **28–31** | **4-byte content digest/checksum over the body** — changes on *any* body byte change, in every reporter | synthetic |
| 32–36 | fixed/length template; TLV body begins ~byte 37 | synthetic |

## 3. Hardware-ID reporter — type `0x3FE8E969`  **[synthetic, fully recovered]**

Record built by `cHardwareIdReporter` callback `0x37E5C → sub_37B08 → sub_D1ADC` (protected). The full flat plaintext body was captured before encryption and TLV-decoded; every field offset is confirmed by an independent input differential. Body begins at record byte 37 (`android_id` length prefix). Example record length 320 (NUL-padded).

| Rec off (value) | Size | Field | Source | Fixed/env |
| --- | --- | --- | --- | --- |
| 38 | 16 | `android_id` | JNI `Settings.Secure.getString(cr,"android_id")` | env |
| 54 | 0 | *(empty optional slot)* | — | empty on clean device |
| 56 | 27 | `ro.build.date` | property | env |
| 84 | 11 | `ro.product.manufacturer` | property | env |
| 96 | 5 | `ro.product.model` | property | env |
| 102 | 8 | `ro.product.board` | property | env |
| 110 | 0 | *(empty optional slot)* | — | empty |
| 112 | 6 | `ro.soc.model` | property | env |
| 118 | 0 | *(empty optional slot)* | — | empty |
| 120 | 10 | first-install time | JNI `PackageManager.getPackageInfo("android",0).firstInstallTime`, rendered by libeac `snprintf("0x%X", ms/1000)` = install epoch **seconds**, hex | env |
| 131 | 14 | `ro.build.id` | property | env |
| 146 | 63 | `ro.build.fingerprint` | property | env |
| 210 | 9 | `ro.product.device` | property | env |
| 220 | 11 | `"<release> (API <sdk>)"` | `ro.build.version.release` + `" (API "` + `ro.build.version.sdk` + `")"`, composed by libeac | env |
| 232 | 5 | `"ARM64"` | libeac architecture constant (not a JNI/property call in the model) | **fixed per build** |
| 237 | 0 | *(empty optional slot)* | — | empty |
| 239 | 11 | `ro.bootloader` | property | env |
| 250 | 0 | *(empty optional slot)* | — | empty |
| 252 | 10 | `ro.build.version.security_patch` | property | env |
| 262… | — | NUL padding to 64-byte multiple | — | fixed |

Notes: fields are a device/build fingerprint. The five empty `0x00` slots are optional fields empty on the clean synthetic device; what they would carry on a real device is **unresolved**. Clean body hex is in `reports/libeac-reporters3-fields.json` / `scripts/reporters3_hw_body.json`.

## 4. Memory reporter — type `0xA6BB9CB5`  **[synthetic; path field prior-confirmed]**

Callback `0x3BDA8 → sub_3B2E8 → sub_CFFB8` (protected). One `/proc/self/maps` line is parsed per record entry; **only executable mappings (`r-xp`/`rwxp`)** produce an entry. Example length 128 for one non-system path.

| Rec off | Field | Source | Fixed/env |
| --- | --- | --- | --- |
| 12–15 | entry-count / body length (header) | grows with number of maps lines | env |
| 28–31 | content digest | derived | derived |
| 32 | path-length-related field | changes when path length changes | env |
| 36 | mapping permissions field | changes `r-xp`→`rwxp` | env |
| 38 | path length byte | — | env |
| 39 | `0x20` separator | fixed | fixed |
| 40… | **module path** (ASCII, verbatim) | `/proc/self/maps` path column | env |

**Mapping address range does NOT affect the record** (region-only change = no diff); the **path** does. This confirms and extends `libeac-crypto-findings.md` (which recovered the path field plaintext via the stage-1 keystream).

## 5. Sandbox reporter — type `0x6023FF3E`  **[synthetic]**

Callback `0x3D334 → sub_CF880` (protected). Body is the four app-directory paths, in this order, same `[len][value]` TLV framing. Example length 256.

| Order | Field | Source | Example value | Fixed/env |
| --- | --- | --- | --- | --- |
| 1 | files dir | JNI `Context.getFilesDir().getAbsolutePath()` | `/data/user/0/<pkg>/files` | env |
| 2 | data dir | JNI `ApplicationInfo.dataDir` | `/data/user/0/<pkg>` | env |
| 3 | source dir (APK) | JNI `ApplicationInfo.sourceDir` | `…/base.apk` | env |
| 4 | native library dir | JNI `ApplicationInfo.nativeLibraryDir` | `…/lib/arm64` | env |

Each path localized by differential (files dir value ≈ record byte 49; the rest follow in order). The flat contiguous body was not captured as cleanly as hardware, so exact offsets past the first path are approximate; the **field set, order and sources are confirmed**.

## 6. Root reporter — type `0x9591F867`  **[synthetic; emitted only on a positive finding]**

Callback `0x3AD80 → sub_38A70 → sub_D39DC` (protected). **A record is pushed only when a root/tamper check matches.** Confirmed triggers: `ro.dalvik.vm.native.bridge` containing `libzygisk`; `fstatat` success on a Magisk/su path (`/data/adb/magisk`, `/sbin/.magisk`, `/system/bin/su`, …). A clean device, `ro.debuggable=1` alone, or a benign bridge (`libhoudini`) produce **no record**. Record length 64.

| Rec off | Role |
| --- | --- |
| 0–27 | fixed header template (identical across all positive detections) |
| 28–31 | content digest |
| 32–35 | fixed |
| 36–63 | **detection body** — differs per detection type |

The 36–63 body **encodes which check matched** (zygisk-bridge, `/data/adb/magisk`, `/system/bin/su`, `/sbin/.magisk` all give **distinct** bodies), but **not the matched string**: `libzygisk.so` vs `libzygisk.sp` give byte-identical records. So root transmits a detection code/flag, not the raw path/property. Its stage-1 body plaintext was not decrypted (chained cipher), so the exact code↔check mapping is **static/open**.

## 7. Integrity reporter — type `0xB906C148`  **[synthetic reach + static entry structure]**

Callback `0x3FB00 → sub_3D754 → sub_D60F0` (protected); comparator `0x4313C`, appender `0x44130`. **Gating [synthetic]:** the comparator runs only after `/proc/self/smaps` parses successfully, which requires realistic per-mapping fields including `Swap:` lines. With the minimal stream-1 smaps the pass stops after module-metadata reads and pushes no record; with `Swap:` lines present the comparator is reached (it issues `process_vm_readv`, syscall 270) and a record of type `0xB906C148` is pushed. Record length 384 in this harness (the synthetic `process_vm_readv` is a self-read, so discrepancy content is model-dependent; see caveat).

Collection (all **[static]**, corroborated by reporters2): `dl_iterate_phdr` module list → `dlopen(RTLD_NOLOAD)` → read module ELF (header, program headers, `PT_DYNAMIC`, `.gnu.hash`/`.dynstr`) → parse `/proc/self/smaps` → compare on-disk `PT_LOAD` (R/RX, non-writable) and `PT_GNU_RELRO` bytes against live memory. Body entry per discrepancy (`0x44130`): **kind `0x28`, live address, file offset, up to 32 file bytes and up to 32 live bytes**; RELRO/GOT slots resolved via `dlsym` and mismatches recorded; read failures recorded as codes (`0x43CA8`). Byte-exact body layout under real multi-module/real-discrepancy conditions is **open** (the fuller synthetic behaviour is in `libeac-reporters2-findings.md` §5).

## 8. Confirmed vs static-only

| Reporter | Confirmed (synthetic) | Static-only / open |
| --- | --- | --- |
| Hardware | full body: 14 fields, exact offsets, sources, TLV framing, NUL-pad | plaintext of the ~37-byte header template; the 5 empty optional slots' real-device content |
| Memory | body structure: count@12-15, digest@28-31, length@32, perms@36, pathlen@38, 0x20@39, path@40; region excluded, path included | — (path plaintext already confirmed in crypto stream) |
| Sandbox | 4 paths, order, sources; TLV framing | exact offsets past the first path |
| Root | emitted only on positive finding; detection-type encoded in 36-63; raw strings not included | exact detection-code↔check mapping (body not decrypted) |
| Integrity | gated by smaps `Swap:`-line parsing; record type `0xB906C148` reached | byte-exact discrepancy-body layout under realistic conditions |

**Fixed vs environment-derived.** Fixed/template bytes: header 0–11 / 16–27 / 32–36, the memory `0x20` separator, hardware `"ARM64"`, NUL padding. Derived: content digest (28–31), body-length/count (12–15). Everything else in the bodies is **environment-derived** (device properties, `android_id`, install time, app paths, maps/smaps, root-check results, ELF/memory discrepancies).

## 9. Files

All under `scripts/` (scripts) and `reports/` (reports):

| File | Purpose |
| --- | --- |
| `scripts/reporters3_fields.py` | Model2 driver, JNI/property/path overrides, diff helper |
| `scripts/reporters3_hw_diff.py` → `scripts/reporters3_hw_diff.json` | hardware per-field differential |
| `scripts/reporters3_hw_body.py` → `scripts/reporters3_hw_body.json` | hardware flat body capture + TLV decode |
| `scripts/reporters3_frame.py` | hardware framing length sweeps (64-byte padding, verbatim packing) |
| `scripts/reporters3_sbmem.py` → `scripts/reporters3_sbmem.json` | sandbox + memory differentials |
| `scripts/reporters3_stage.py` | plaintext staging-buffer locator |
| `scripts/reporters3_integrity.py` | integrity reach via smaps `Swap:` lines + `process_vm_readv` model |
| `scripts/reporters3_emit.py` → `scripts/reporters3_capture.json` | capture consolidation |
| `scripts/reporters3_probe.py` | single-reporter smoke probe |
| `reports/libeac-reporters3-fields.json` | machine-readable field tables |

## 10. Open questions

1. Plaintext of the ~37-byte common header beyond the body-length (12–15) and digest (28–31) fields; the template bytes are stage-1-encrypted and were not isolated as plaintext staging.
2. What the hardware body's empty optional TLV slots carry on a real (non-clean) device.
3. Root's exact detection-code↔check mapping (body not decrypted).
4. Integrity's byte-exact body under realistic multi-module/real-discrepancy conditions.
5. Android runtime confirmation of every row above.
