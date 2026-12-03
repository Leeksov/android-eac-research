# Reporter pipeline: scheduling → collection → record → queue → EOS handoff

> **Исправление (2026-12-03):** задачи не периодические в смысле воркера: `0x6BF10` повторяет задачу только если колбэк вернул true, а все репортёры возвращают 0. Поле `u16` по смещению +4 — сквозной счётчик. 32-байтовый трейлер — случайный nonce, а не константа. См. [reporters2](libeac-reporters2-findings.md) и [model2](libeac-model2-run.md).

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; `libEOSSDK.so` SHA-256 `fe03b51d3d3f04f5d0da04f6719a32101409e9f48039d16ba6dac73ec280dad0`. IDA base zero. This note describes what the client collects and how it is packaged and handed over. It contains no bypass guidance.

Evidence labels:
- **[static]**: capstone disassembly, relocated ELF image, RTTI, or Hex-Rays dumps.
- **[machine]**: unmodified code run in Unicorn from a real entry point, with only libc and syscall stubs.
- **[synthetic]**: the same, but with artificial JNI, syscall, file, or property results.

Nothing here was observed on an Android device. Server-side policy is out of scope.

## 1. Overview

```
cBackgroundWorker (0x6B988 Enqueue / 0x6BF10 thread loop)
   └─ task = std::function<bool(void*)> + reporter* + (u32,u32) params     [static]
        └─ reporter callback (protected VM code)                            [synthetic]
             ├─ collect: syscalls / JNI / properties / dl_iterate_phdr
             ├─ PRNG 0x6E340 ×4, build opaque payload (64-byte multiples)
             ├─ Report ctor 0x50FD4(type_tag, sub=1, data, len) → 0x51240 → protected 0xCEC1C (transform + 32-byte trailer)
             └─ push into global pending-report vector 0xC2A30 (64-byte elements, mutex at +0x18)
cGameClientHydra (cEAC+8): flush 0x4CCF8→protected 0xCDBEC copies the vector when hydra+0x13CC==2,
             then calls the active protocol object (hydra+0x10 → v5 @+0x18 / v6 @+0x9D8)               [synthetic, partial]
   └─ outbound packet queue hydra+0x14A0 (0x5BB90 ctor, 0x5BEC8 pop)       [static]
raw libeac table +0x08 "poll" 0x4B3B8:
   while hydra.GetOutgoingMessage(0x4C928, &ptr,&len): cb(&{ClientData, ptr, len})       [static]
     mode 1 cb = off_C2A80  ← EOS BeginSession passes sub_9B3554
     mode 2 cbs = off_C2AA0/off_C2AA8 ← EOS sub_99A1A0 / sub_99A3EC
EOS sub_9B3554 → service+0x1C0 = MessageToServer notification registry → game's
   EOS_AntiCheatClient_AddNotifyMessageToServer callback(s) → game transport → server  [static]
```

## 2. Registration and scheduling **[static]**

`0x36D60` lazily builds a vector of five `shared_ptr<ISimpleCheatScan>` at `0xC29F0`. The base object is `{vptr, u8 stop_flag @+8, u32 id @+0xC}`, set by `0x51C58`. Slot 0 `0x37E2C` returns 1, slot 1 `0x51C70` sets the stop flag, and slot 2 is the per-class scheduler.

| Reporter | ID (`0x51C58` arg) | vtable | Scheduler (slot 2) | Callback | Task params `+0x80/+0x84` |
| --- | --- | --- | --- | --- | --- |
| Hardware ID | 70 (0x46) | `0xB93E0` | `0x37898` | `0x37E5C` | `0, 0` |
| Root | 71 | `0xB9520` | `0x38870` | `0x3AD80` → `0xD39DC` | `3, 300000` |
| Memory | 72 | `0xB95B8` | `0x3B0E8` | `0x3BDA8` | `8, 300000` |
| Sandbox | 73 | `0xB9650` | `0x3C124` | `0x3D334` | `3, 300000` |
| Integrity | 74 | `0xB96E8` | `0x3D554` | `0x3FB00` | `8, 300000` |

Each scheduler appends a 0x90-byte task to the caller's `vector<Task>`. Task layout:
- `+0x00..0x30`: `std::function<bool(void*)>` with vtable `0xB9470` and the callback address.
- `+0x40`: reporter `this`.
- `+0x60`: the value 1.
- `+0x80/+0x84`: two `u32` values; root and sandbox load `{3, 300000}` from `0x128E0`.

300000 is consistent with a 5-minute interval in milliseconds; the meaning of 3 and 8 is not established.

The `vector<Task>` is copied by `0x38194`, reserved by `0x52488`, and grown by `0x529F8`. None of these has a readable direct caller, so the code that hands tasks to the worker is inside protected code and remains unresolved.

`cBackgroundWorker` (vtable `0xBA210`):
- `Enqueue` is `0x6B988`. The wrappers `0x6B978`, `0x6BC14` and `0x6BC24` call it with `(flag, delay_ms, period_ms)`.
- The node built by `0x6BD60` gets its due time from `CLOCK_MONOTONIC` + `delay_ms`·10⁶. Nodes go into a multiset at worker `+0x98`.
- The thread loop `0x6BF10` runs each task's `std::function`. If the function returns **false** and the task was not cancelled, it re-enqueues the task (`0x6C0AC`) with the stored period. All five reporter wrappers return 0, so this design makes them periodic.

## 3. Collection and record formation per reporter

A protected callback pushes a record only when it reaches the record constructor. Results are in [detection differential](libeac-reporters-detection-differential.json), [sink probe](libeac-reporters-sink-probe.json) and [hardware/sandbox long runs](libeac-reporters-hardware-sandbox-long.json). Two seeds agreed in each case.

| Reporter | Trigger for a record (synthetic) | Data sources | Record (`type`, sub, payload length) | Evidence |
| --- | --- | --- | --- | --- |
| Root | Only on a positive finding: an artificial successful write of a Magisk SELinux context to `/sys/fs/selinux/context`, `fstatat` success on a Magisk or su path, or `ro.dalvik.vm.native.bridge` containing `libzygisk`. No record for none of these, `ro.debuggable=1` alone, or `libhoudini`. | SELinux context write probe, 9 Magisk/su paths, `/proc/self/mountinfo`, `ro.dalvik.vm.native.bridge`, `ro.debuggable`, `/system/build.prop` | `0x9591F867`, 1, 64 | synthetic |
| Memory | Any executable (`r-xp` or `rwxp`) line in `/proc/self/maps`. No record for empty maps. A `rw-p` line is excluded. The length grows for non-`/system` paths: one system line gives 64, sample-only gives 128. Renaming one path character changes the record, so path-derived data is included. | `/proc/self/maps` (`sscanf "%*s %7s %*s %*s %*s %n"`, `memchr`, `memcmp`) | `0xA6BB9CB5`, 1, 64·n | synthetic |
| Sandbox | Reached with the artificial JNI model and a 4,000-transition budget. | JNI `Context.getFilesDir`, `ApplicationInfo.dataDir/sourceDir/nativeLibraryDir` | `0x6023FF3E`, 1, 256 | synthetic |
| Hardware ID | Reached with a larger budget. | JNI `Settings.Secure.getString(android_id)`, `PackageManager.getPackageInfo("android").firstInstallTime` (rendered `"0x%X"` in seconds), and 11 properties (`ro.build.date`, `.product.manufacturer/model/board/device`, `ro.soc.model`, `ro.build.id`, `ro.build.fingerprint`, `ro.build.version.release`, `ro.bootloader`, `ro.build.version.security_patch`). The previous trace saw only the first six because of its transition cap. | `0x3FE8E969`, 1, 192 | synthetic |
| Integrity | No record in any tested case (§5). | `dl_iterate_phdr`, module-path `dlopen(path, RTLD_NOW\|RTLD_NOLOAD)`, on-disk ELF reads, `/proc/self/smaps` | none observed | synthetic |

The hardware run then calls `0x36D60` and `0x52810`, which dispatches reporter vtable slot 3 (a `ret` stub in all five). It later stops at an unmodelled indirect call.

### Record object (`Report`, 64 bytes) **[static + synthetic]**

| Offset | Field |
| --- | --- |
| `+0x00` | `u32` type tag |
| `+0x04` | `u16` sub (1 in every observed record) |
| `+0x08` | `vector<u8>` payload |
| `+0x20` | 32-byte trailer |

- The constructor `0x50FD4(this, type, sub, data, len)` copies the payload and calls `0x51240`. That is a branch into protected `0xCEC1C`, which rewrites the payload in place and writes the trailer.
- Other helpers: copy constructor `0x512F0`, assignment `0x5140C`, zeroing `0x50F94` and `0x50FB4`.
- In every run, the trailer was the same `43d68caac8eabd3bb44d4b45cc1fbd26943abb43d7fb33afec7c197299832d1a` for all four types. It is therefore not a digest of the payload. Its source (a key or session identifier) is unknown.

### Payload construction and transformation

| Property | Observation |
| --- | --- |
| Opacity | The payload is high-entropy at every readable boundary. Plaintext was **not** recovered. |
| Writes before the constructor | Byte stores in MBA-obfuscated handlers, e.g. `0x2B04E0`, `0x222F08`, `0x1043DC`. Bytes 28–35 are written twice, consistent with a patched checksum or length word. ([payload writes](libeac-reporters-payload-writes.json)) |
| Transformation layers | Two: the buffer handed to `0x50FD4` (`a684…`) differs from the queued payload (`689e…`) after `0xCEC1C`. |
| Randomness | Each record follows four calls to `0x6E340`. That is a Jenkins small-fast PRNG seeded from `0xF1EA5EED` and three `CLOCK_REALTIME` reads, giving 32 random bytes per record. Because the model's clock is fixed, results are deterministic across seeds. |
| Differential structure | Between inputs, bytes 0–11, 16–27 and 32–35 stay constant. Bytes 12–15 and 28–31 change. Body bytes from 36, or from 64 for a renamed path, change through to the end. This fits a header, a 32-bit content digest at `+28`, and a body under a chaining or diffusing cipher. Lengths are multiples of 64. |
| Not observed | No mbedtls, AES-GCM or zlib readable function is entered on this path. Any cipher is inside protected code. |

## 4. Aggregation, flush and EOS handoff

**Pending queue** **[static + synthetic]**
- Object: `vector<Report>` at `0xC2A30`, `pthread_mutex` at `+0x18` (`0x51518` constructor), `u16` at `+0x40`. Accessor `0x49D2C`; guard byte `0xC2A78`.
- Root, memory, sandbox and hardware callbacks lock it (`0x6B100` / `0x6B120`) and push with `0x519A4`. Two seeds agree.
- `0x51930` is `IsEmpty()`.

**Flush** **[synthetic, partial]**
- `0x4CCF8` branches to protected `0xCDBEC`. Chained after a root run ([chain probe](libeac-reporters-chain-probe.json)), it locks the queue and checks `vector.empty`.
- With hydra mode `+0x13CC = 2`, it copies the queue (`0x4FC74`) and reads hydra `+0x10` (the active protocol) and `+0xC` (state). It then makes an indirect call that is null on a zero-filled artificial hydra.
- Mode 0, 1 or 3 returns without consuming the queue.
- The prepare task `0x4DFF8` (branch to `0xD42B0`) reads `+0x13CC`, `+0x13E0` and `+0x1438`, then also makes an indirect call.
- Serialization into protocol packets is therefore **not traced**.

**`cGameClientHydra`** **[static]**
- Constructor `0x4BE28`, vtable `0xB9850`.
- Protocol objects: `netprotocol::hydra::v5::cGameClientProtocol` at `+0x18` (vtable `0xB9A98`) and v6 at `+0x9D8` (vtable `0xB9B68`).
- Other members: outbound packet queue at `+0x14A0` (`0x5BB90`, 0x200), max message 0x200 bytes at `+0x1498`, `cBackgroundWorker` at `+0x1638`.

**`GetOutgoingMessage 0x4C928`** **[static]**
- Requires hydra state `+0xC` to be 1 or 2.
- Byte budget per 2-second window: 64 KiB when `+0x13CC==1`; 4 KiB otherwise (including mode 2). Each message is at most `+0x1498` bytes.
- Enqueues one-shot worker task `0x4CCE0`, which calls `0x4DFF8`, then pops a message with `0x5BEC8`.
- `0x5BEC8` can also emit a 24-byte periodic packet built from queue `+0x59..+0x70`, which is keepalive-like.
- If nothing is pending, and both 120 s timers (`+0x13E8`, `+0x13F0`) have elapsed, and the report vector is not empty, it calls the flush `0x4CCF8`.

**Raw poll `0x4B3B8` (table `+0x8`)** **[static]**
- Mode 1 (`0xC2AB0==1`): loops `GetOutgoingMessage` and calls `off_C2A80(&{qword_C2AB8, ptr, u32 len})`.
- Mode 2: uses `off_C2AA0` the same way, plus `off_C2AA8` for a vector returned by `0x4E2CC`.
- On the EOS side, the service bridge `0x9A3EAC` (service vtable `+0x1B8`) calls raw `+0x8` when the inner object is null.

**EOS `BeginSession` `0x9989F0`** **[static]**
- Builds the raw options `{ApiVersion 3, sub_9B3554, …, ClientData=service, …, mode-2 callbacks sub_99A1A0/sub_99A3EC, timestamp}` and calls raw `+0x10`.
- Libeac's setter writes the mode to `0xC2AB0` ([session-mode report](libeac-eos-session-mode.md)). The callback globals `0xC2A80/0xC2AA0/0xC2AA8/0xC2AB8` are written only by protected code; `0x4B684` clears them.
- In client-server mode, EOS `sub_9B3554` reads `{ClientData, MessageData, Size}`. It snapshots the callback container at `service+0x1C0` (the **MessageToServer** registry, [notification registries](libeac-eos-notification-registries.md)) and invokes each registered callback with `(&data, &size)`.
- So reporter traffic leaves the library as `EOS_AntiCheatClient_OnMessageToServerCallback` payloads. The game sends them over its own connection; `libeac` does no socket I/O for them.
- Mode-2 callbacks go to the peer subsystem (`service+0x2F0/+0x300`).

**Inbound path and related channels** **[static]**
- `ReceiveMessageFromServer` (`+0x30` → `0x4B768`) goes to `0x4CDF0`, which uses hydra `+0x14A0/+0x17B0/+0x17D8/+0x1638`. Error branches call `0x4D2AC`, which builds integer analytics arguments (`"%i"`) and calls `Analytics::LogEventsAsync` (`0x57E0C`).
- That analytics path builds `cHTTPSClient` (`0x68A70`, mbedtls TLS) and runs on the worker. It is a **separate HTTPS telemetry channel** for protocol errors. It was not reached from any reporter.
- `ProtectMessage` / `UnprotectMessage` (`+0x40` → `0x62C48`, `+0x48` → `0x62E44`) use `cAES_GCM_mbedtls` methods `0x53310` and `0x53638`. That is game-message protection, not the reporter channel.

## 5. Integrity reporter versus the RX-segment checksum

[Integrity modules run](libeac-reporters-integrity-modules.json) **[synthetic]**: `dl_iterate_phdr` was modelled to invoke `0x40034` once with libeac itself as the module (base 0, real phdrs). Every syscall was modelled explicitly. The callback then performs:

1. Module-name filtering against XOR-decoded `linker64` and `linker` (`0x3FC18`, `strcmp`).
2. `dlopen(path, 6)`, i.e. `RTLD_NOW|RTLD_NOLOAD`.
3. Opens the module file (`0x45A00`: `openat O_CLOEXEC` + `fstat`) and `pread64`s the ELF header. It then reads 616 bytes at `e_phoff` (11 phdrs; this binary keeps them at the file end, `0x2F1508`), 0x770 bytes at the `PT_DYNAMIC` file offset `0xB61B8`, and 16 KiB from `0xFD8` (`.gnu.hash`, `.dynstr`). The ELF reader is `0x41AF4` / `0x415B8`.
4. Opens `/proc/self/smaps` (`0x45AD0`) and parses `%lx-%lx %7s %lx %x:%x %lu` headers plus one per-mapping `%llu` field (the `Anonymous:` value).
5. Closes both files and returns. This took 70 transitions.

In five cases, no record was pushed, `/proc/self/mem` and `process_vm_readv` were not used, and there was no `memcmp`:
- clean smaps;
- `Anonymous: 4 kB` and/or `Private_Dirty: 4 kB` on the text mapping;
- one live `.text` byte flipped at `0x80000`.

The readable ELF-versus-live comparator `0x4313C` has no static callers and was not reached. It does `pread` of the file, reads live memory through `0x44AD4` (cached `/proc/self/mem` fd or `process_vm_readv`), calls `memcmp`, and appends discrepancies with `0x44130`.

| | `JNI_OnLoad` checksum ([report](libeac-jni-text-checksum.md)) | Integrity reporter (ID 74) |
| --- | --- | --- |
| Code | Protected handlers `0x1DEA88` and `0x295090` | Callback `0x3FB00`, readable ELF/smaps helpers |
| Input | Own mapped bytes `[0x35550, 0xB7FF0)`, read directly | Loader module list, on-disk ELF metadata, smaps |
| Result | Local dispatch; mismatch → `exit_group(0xEAC)` | Would feed the report queue; nothing observed |
| Sensitivity to a flipped `.text` byte at `0x80000` | Yes (exit route) | No change in tested path |

No shared code, data or call edge links the two. The checksum is a load-time self-check enforced locally. The integrity reporter is a periodic inventory of module metadata and memory-map attributes. Whether it later compares live bytes (`0x4313C`) under real conditions, for example with multiple modules, accumulated state across runs, or a real `dlopen` handle, is **open**.

## 6. Scripts and data

All scripts are in `scripts/`. They use `devirt_probe.py`; `reporters_integrity_modules.py` loads it with an in-memory `sscanf` extension and does not modify it.

| Script | Purpose | Output |
| --- | --- | --- |
| `reporters_lib/{elfimg,a64,xrefs,funcs,rtti,grepins,callsof}.py` | Relocated image, PLT names, xrefs, eh_frame functions, RTTI | `scripts/reporters_vtables.json` |
| `reporters_sink_probe.py` | Readable-helper and global-write hooks over all reporter scenarios | `libeac-reporters-sink-probe.json` |
| `reporters_detection_differential.py` | Which inputs produce records; payload diffs | `libeac-reporters-detection-differential.json` |
| `reporters_payload_writes.py` | Writes into the pre-constructor payload buffer | `libeac-reporters-payload-writes.json` |
| `reporters_hardware_long.py` | Hardware and sandbox to the record constructor | `libeac-reporters-hardware-sandbox-long.json` |
| `reporters_chain_probe.py` | Reporter run, then flush / prepare in the same emulator | `libeac-reporters-chain-probe.json` |
| `reporters_integrity_modules.py` | Integrity callback with a synthetic module and modelled files | `libeac-reporters-integrity-modules.json` |

Machine-readable summary: [libeac-reporters-pipeline.json](libeac-reporters-pipeline.json).

## 7. Open questions

1. The protected code that calls each reporter's scheduler and passes `+0x80/+0x84` to `cBackgroundWorker::Enqueue`. This includes the meaning of 3 and 8, and whether 300000 ms is the period or the initial delay.
2. Payload plaintext layout and the cipher in protected handlers and `0xCEC1C`; the source of the constant 32-byte trailer.
3. Hydra flush serialization (`0xCDBEC`, `0xD42B0`) into v5/v6 protocol packets. It needs a realistic `cGameClientHydra` (constructor `0x4BE28`) and session state `+0xC`/`+0x13CC`.
4. Writers of `off_C2A80` and its siblings inside BeginSession, and the behaviour of the non-null inner-object (`service+0x2E0`) EOS route.
5. Integrity: conditions that reach `0x4313C` / `0x44130`, and whether any integrity record type exists.
6. Android runtime confirmation of every row above.
