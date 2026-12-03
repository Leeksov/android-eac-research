# `JNI_OnLoad` replay to return: corrected emulation model

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`, IDA base zero. This report documents behaviour only.

Evidence levels: **[static]** ELF bytes, relocations, RTTI. **[machine]** unmodified code executed in Unicorn with observation hooks. **[synthetic]** a full replay under artificial libc/JNI/syscall stubs. None of this is Android runtime evidence.

## 1. Why the earlier replay stopped at PC 0

* **[static]** `.rela.dyn` holds 2,130 `R_AARCH64_RELATIVE` relocations: 2,055 in `.data.rel.ro`, 62 in `.got`, 7 in `.data`, 4 in `.init_array` and 2 in `.fini_array`. In the raw file, 2,129 of those slots are zero. `devirt_probe.py` applied none of them, and it routed only the twelve `memset` ABS64 slots. As a result, every C++ vtable in its image was zero.
* **[machine]** `scripts/model_diag_devirt.py` reran the original model without changing it, with extra observation hooks only. The sequence of the stop is as follows. Handler `0x2F9554` (transition 33,630) branches to `0xD408C` with state `0x52810`. Function `0x52810` is called from `0xD40A0` with `w1=0x4201BDDC`. It calls `0x36D60`, which returns the global listener vector at `0xC29F0`, and then makes the virtual call `obj->vtbl[3](obj, w1)` at `0x52848`. The first object is `0x7502458` with vtable `0xB93E0` (RTTI `19cHardwareIdReporter`). The slot at `0xB93F8` is 0, so `blr x8` jumps to 0 and raises "Unhandled CPU exception". After relocation that slot is `0x37E34` (`ret`, an empty default method).
* **Correction to the earlier note:** `0x371E4 → 0x52828` is not a C++ landing pad. The earlier disassembly read file offsets rather than virtual addresses. The second `PT_LOAD` has `p_offset = p_vaddr − 0x4000`. At VA `0x52828` the code is the instruction after `bl 0x36D60`, and `0x371E4..0x37208` is the epilogue/`ret` of `0x36D60`. The stop does not involve a missing GOT import or the unwinder.
* Further gaps in the old model: `.init_array` (`0xB0484`, `0xB0954`, `0x5BB1C`, `0x70980`) was never run, and `.got` entries (for example `0xBE3F8`) read as 0.

## 2. Model changes (`scripts/model_probe.py`, all artificial and logged)

* All RELATIVE relocations are applied (value = addend). All 116 `JUMP_SLOT`s, the `GLOB_DAT` for `__sF` and the 12 `memset` ABS64 slots point to per-symbol stubs at `0x7A00000+`. The unmodified `.plt` code runs and branches through `.got.plt`.
* There are stubs for every import:
  * memory and string functions;
  * malloc/calloc/realloc/posix_memalign/free, using a bump heap;
  * a printf engine (variadic and `va_list`);
  * time functions with fixed values;
  * pthread mutex/cond/rwlock/key/once;
  * `pthread_create`, which is recorded and not run;
  * `__cxa_atexit` and `__register_atfork`, which are recorded;
  * dl\*: `dlsym` returns NULL, and `dl_iterate_phdr` calls back into the guest with the module itself;
  * stdio over synthetic files;
  * network calls, which always fail;
  * `abort`, `__stack_chk_fail` and `__assert2`, which stop the replay.

  Unmodeled imports, JNI indices and syscalls stop the replay with a reason.
* Raw `SVC` instructions are caught generically through `UC_HOOK_INTR`. Handled numbers: 113, 56, 63, 57, 172, 178, and 93/94 as a program-driven stop.
* `.init_array` runs before `JNI_OnLoad(JavaVM*, 0)`. The replay enters through the export `0x355B0`, which is `B 0xD65BC`. TLS uses a synthetic `TPIDR_EL0` with a stack guard.
* `AT_HWCAP=0x8FF` reports no LSE atomics. Unicorn's default CPU faults on `CASA`, and the outline-atomics init at `0xB0954` reads HWCAP.
* Snapshots pickle the Unicorn context, all memory and the model state:
  * `scripts/model_snapshot_after_checksums.pkl`: after the `0x295090` exit, transition 33,569;
  * `scripts/model_snapshot_after_jni_onload.pkl`: at return.

## 3. Result [synthetic]

`JNI_OnLoad` **returns `0x10006` (`JNI_VERSION_1_6`)** after 33,757 protected transitions. Up to transition 33,630 the sequence matches the old model (checked on the tail, and both second-pass exits are at 33,567). No `exit_group` occurs, no memory access is invalid and no page is auto-mapped.

* JNI: `GetEnv` plus the same 11 calls as before (ActivityThread → `getApplication` → `NewGlobalRef`). There are no JNI calls after transition 30.
* Raw syscalls: four `clock_gettime` calls (`0x6E414`/`0x6E464`/`0x6E494`). Libc: 405 calls, all modeled.
* After the checksums, in order:
  1. `time()`;
  2. creation of the listener set;
  3. `0x52810` broadcasts event `0x4201BDDC` to five reporter objects, each through vtable slot 3, which is the empty `0x37E34`;
  4. a `__cxa_atexit` destructor is registered for the `0xC29F0` vector;
  5. two `cBackgroundWorker` threads are created, and `pthread_setschedparam(tid, 5, …)` is called on each;
  6. five `std::function<bool(void*)>` tasks are built through a repeated 12-handler chain;
  7. one task is queued with a `CLOCK_MONOTONIC` timestamp and a `pthread_cond_broadcast`.

## 4. Thread entries and callbacks registered during init (next targets)

| Kind | Entry | Object / argument | Notes |
| --- | --- | --- | --- |
| `pthread_create` ×2 (call site `0x6B5D0`) | `0x6B420` → `(*(arg->vtbl+0x20))(arg)` = **`0x6BF10`** | `cBackgroundWorker` (vtable `0xBA210`) `0x7501B08`, `0x7501C80` | worker loop; a third worker object `0x75016D0` exists but no thread was started for it |
| task `std::function<bool(void*)>` (`__func` vtable `0xB9470`) | **`0x37E5C`** | `cHardwareIdReporter` `0x7502DE8` | queued with a timestamp (task record `0x75038A0`) |
| task | **`0x3AD80`** | Root | matches the static reporter inventory |
| task | **`0x3BDA8`** | Memory | `/proc/self/maps` |
| task | **`0x3D334`** | Sandbox | |
| task | **`0x3FB00`** | Integrity | `dl_iterate_phdr` and smaps |
| listener vtable slot 2 (`+0x10`) | Root `0x38870`, Sandbox `0x3C124`, Integrity `0x3D554`, HardwareId `0x37898`, Memory `0x3B0E8` | listener vector `0xC29F0` | slot 3 (`+0x18`) is the shared empty `0x37E34` |
| `__cxa_atexit` | `0x9502C`, `0x9588C` (static strings, `.init_array`), `0x4BDF8` (`0xC2AC0`), `0x4AED4` (`0xC2A30`), `0x373AC` (`0xC29F0` vector) | | destructors |

Other heap objects with RTTI: `easyanticheat::client::cEAC`, `client::hydra::cGameClientHydra`, and `netprotocol::hydra::v5/v6::cGameClientProtocol`. Details are in `libeac-model-callback-entries.json`.

## 5. Open model gaps

* Threads are not run, so the worker loop `0x6BF10` and the task bodies have not been executed. Next step: run each one from the final snapshot.
* `pthread_cond_wait` and `sem_wait` return immediately. `pthread_cond_timedwait` times out.
* `dlsym` returns NULL. `dl_iterate_phdr` reports only this module. No files are provided apart from `/dev/urandom`, so `fopen`, `openat` and `opendir` return ENOENT.
* JNI responses are fixed. Unknown indices stop the replay.
* Time and entropy are fixed or seeded. Properties are empty.
* HWCAP is reduced (no LSE).
* The page at address 0 holds the image, so null-pointer reads near 0 do not fault.
* Behaviour on Android, the in-memory bytes on a device and server-side policy are not observed.

## Files

`scripts/model_probe.py`, `scripts/model_run.py` (`prefix` mode runs everything), `scripts/model_diag_devirt.py`, `scripts/model_inspect_callbacks.py`, `scripts/model_jni_names.json`, `reports/libeac-model-jni-onload-continuation.json`, `reports/libeac-model-devirt-pc0-diagnosis.json`, `reports/libeac-model-callback-entries.json`.
