# model2: worker threads, reporter tasks and a minimal EOS session after `JNI_OnLoad`

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`, IDA base 0. This report documents behaviour only.

**Evidence level: [synthetic].** Unmodified library code runs in Unicorn, starting from `scripts/model_snapshot_after_jni_onload.pkl`. Every input is artificial: the libc, JNI, syscall, file, property, clock and EOS-side behaviour, plus two explicitly forced steps. Nothing in this report is Android evidence. Code-reading claims are marked **[static]**.

## 1. What was run

| Run (`MODEL2_TAG`) | Inputs | Model time | Wall |
| --- | --- | --- | --- |
| `A-faithful` | snapshot → cooperative threads → EOS GetInterface → AddNotify (Python only) → BeginSession(mode 1) → raw poll every 1 s | 660 s | 9 s |
| `B-inject-tasks` | A + **FORCED**: the four pending reporter tasks are handed to worker 2 | 660 s | 12 s |
| `C-inject-force-hydra` | B + **FORCED** hydra state: active protocol = v6 object, mode `+0x13CC`=2, `+0x13F0` refreshed before every poll | 660 s | 19 s |

In C, setting the protocol to v5 instead gave byte-identical results in a 130 s probe.

* None of the runs ended with a fault, invalid memory access or auto-mapped page.
* No `abort`, `exit`, `exit_group`, `kill`, `tgkill` or `ptrace` call occurred.
* All runs end with every thread blocked in an untimed `pthread_cond_wait` (empty worker queue) and the script exhausted.

### Scheduler and model (all artificial; see `scripts/model2_probe.py`)

* **Threads.** Each `pthread_create` start routine runs as its own Unicorn context with a 1 MiB stack and its own TLS copy:
  * the two recorded workers `0x6B420(0x7501B08)` and `0x6B420(0x7501C80)`;
  * a third thread, `0x6B420(0x75016D0)`, which is the hydra worker at `cGameClientHydra+0x1638`. **BeginSession** creates it (caller `0x6B5D0`).

  Threads switch only when they block: `pthread_cond_wait`/`timedwait`, a contended mutex, `sem_wait`, `nanosleep`, `sched_yield`. Mutexes have real ownership and are recursive; condition variables wake on `pthread_cond_broadcast`. There is no preemption.
* **Clocks.** `CLOCK_MONOTONIC` starts at the snapshot value 12345.123456789 s and `CLOCK_REALTIME` at 1700000000.123456789 s. Both advance together, by +1 µs per clock read. When nothing can run, model time jumps to the next timed-wait deadline or scripted action.
* **JNI.** JNI is modelled semantically, with handles for classes, methods, fields, objects and strings.
  * Workers start detached. `GetEnv` returns `JNI_EDETACHED`, and `AttachCurrentThread`/`DetachCurrentThread` are honoured; JavaVM invoke slots 3/4/5/7 were added for this.
  * Synthetic values: `android_id` = `0123456789abcdef`; `PackageInfo.firstInstallTime` = 1700000000000; app paths under `/data/user/0/com.epicgames.fortnite` and `/data/app/~~synthetic==/…`.
  * Unknown methods return default objects or strings, and each reply is labelled `default`.
* **Properties.** The model supplies a clean user build: `SyntheticCo/SYN-1`, `ro.debuggable=0`, `ro.dalvik.vm.native.bridge=0`, and others.
* **Files.**
  * Synthetic: `/proc/self/maps` (app_process64, libc, libeac r-xp, `[stack]`, `[vdso]`), `/proc/self/smaps`, `/proc/self/mountinfo` (clean), `/proc/self/status`, `/proc/self/cmdline` and `/system/build.prop`.
  * The real `libeac.so` bytes are served at the artificial path `/data/app/synthetic/lib/arm64/libeac.so`.
  * Everything else returns `ENOENT`. Write-opens under `/sys` and `/proc` return `EACCES`.
* **Syscalls.** Raw SVCs and libc `syscall()` share one dispatcher; unknown numbers stop the thread. The call log keeps every path and return value.
* **Observation only.** `memset(p, 0, n)` on heap buffers records the contents before they are wiped (the `wiped_buffers_*` fields).

## 2. EOS side (minimal; inputs artificial)

| Step | How | Result |
| --- | --- | --- |
| `EOS_AntiCheatClient_GetInterface` `0x35DE0` | options `{0x600000002, 240, cb, 6×"synthetic-i"}` (same as earlier probes) | returns 0 after 29 protected transitions; 240-byte table `+0x8=0x4B3B8`, `+0x10=0x4B57C`, … (`+0xC0`=0) |
| AddNotifyMessageToServer | **Python only**: this registry lives in libEOSSDK at `service+0x1C0`, and libeac is not involved | registry entry id 1 |
| BeginSession, raw `+0x10` `0x4B57C(opts, internal)` | Public options are `{ApiVersion 3, LocalUserId opaque, Mode 1}`. The internal struct copies the libEOSSDK `0x9989F0` layout: `{3, MessageToServer-cb, 0, 0, 0, ClientData, utf8 PUID "0002aa…a", len 32, 0, mode2 cb1=0, cb2=0, ts_us}`. The callback is a recording stub. | Returns 0 after 70 transitions. It writes mode 1 to `0xC2AB0`, `0xC2A80`=stub, `0xC2AB8`=ClientData and `0xC2AA0/8`=0. It also starts the hydra worker thread, reads 32 bytes from `/dev/urandom`, calls `gettimeofday`, and uses the RFC 3526 MODP prime string `FFFFFFFFFFFFFFFFC90FDAA2…` (key-exchange setup). |
| Poll, raw `+0x8` `0x4B3B8()` | every 1 s from 2.3 s to 659.3 s (658 polls) | see §4 |

The earlier `0x6C628` virtual-call failure in `libeac-eos-session-mode.md` came from a missing second argument. With the internal struct supplied, BeginSession completes.

## 3. Reporter tasks: per-task behaviour

**Hand-off.** The `JNI_OnLoad` replay queued only the Hardware ID task, as a one-shot via `0x6B978` (flag 1, delay 0) on worker 1. The other four tasks (Root, Sandbox, Integrity, Memory) sit in a live `vector<Task>` (0x90-byte elements) at `0x7501DF8` = `{0x7503660, 0x75038A0}`. No code in runs A–C hands them to a worker, so in run A they never execute. The trigger is inside protected code and was not reached here.

**Forced hand-off.** In runs B and C each task is passed to the real wrapper `0x6BC24(worker2, task, delay=u32 task+0x80, period=u32 task+0x84)` with the literal values: Root and Sandbox `{3, 300000}`, Integrity and Memory `{8, 300000}`. The choice of worker, delay units and trigger time (t = 2.25 s) are assumptions.

**No periodic re-runs.** **[static + synthetic]** The worker loop `0x6BF10` re-enqueues a task (`0x6C0AC`, delay = period) only if the callback returns true and the node flag is 0. All five callbacks (`0x37E5C`, `0x3AD80`, `0x3BDA8`, `0x3D334`, `0x3FB00`) end with `MOV W0, WZR` and so return false. Each task therefore runs exactly once, even though model time reached 660 s with the period at 300 s. This corrects the "return 0 → periodic" statement in `libeac-reporters-pipeline.md` §2. Any 5-minute repetition would have to be driven by the unknown protected-code hand-off.

The `sub` field of a report is a global sequence number (1 = the `0x4201BDDC` record from `JNI_OnLoad`, then 2, 3, 4). The 32-byte trailers now differ per record (the earlier "constant trailer" came from a frozen clock).

| Task | Thread / time | Protected transitions | Behaviour | Record (type, seq, len) |
| --- | --- | --- | --- | --- |
| Hardware ID `0x37E5C` | worker1, 0.003 ms (all runs) | 689 (81 distinct handlers) | 39 JNI calls in two Attach/Detach sessions: `Context.getContentResolver` → `Settings$Secure.getString(cr, "android_id")` → `GetStringUTFChars`; then `getPackageManager().getPackageInfo("android", 0).firstInstallTime`. Reads 12 properties: `ro.build.date`, `.product.manufacturer/model/board/device`, `ro.soc.model`, `ro.build.id`, `.fingerprint`, `.version.release`, `.version.sdk`, `ro.bootloader`, `.version.security_patch`. One `vsnprintf` and one `time()`. No syscalls. | `0x3FE8E969`, 2, 320 |
| Root `0x3AD80` | worker2, 2253 ms (B, C) | 109 | `openat("/sys/fs/selinux/context", write)` ×3 → `EACCES`. `newfstatat` on `/sbin/.magisk`, `/sbin/.magisk/device/socket`, `/debug_ramdisk/.magisk(/device/socket)`, `/data/adb/magisk`, `/data/adb/modules` and `/system/{bin,xbin}/su`, `/vendor/bin/su` → all `ENOENT`. Reads `/proc/self/mountinfo` and `/system/build.prop`; properties `ro.dalvik.vm.native.bridge`, `ro.debuggable`. No JNI. | none (clean inputs) |
| Sandbox `0x3D334` | worker2, 2253 ms | 344 | 36 JNI calls: `getFilesDir().getAbsolutePath()`, `getApplicationInfo()` fields `dataDir`, `sourceDir`, `nativeLibraryDir`. No syscalls. | `0x6023FF3E`, 3, 256 |
| Integrity `0x3FB00` | worker2, 2258 ms | 71 | `dl_iterate_phdr` (model: libeac only) → `dlopen(path)`/`dlclose`; `openat` + `fstat` + four `pread64` calls on the module file (header, phdrs, dynamic, 16 KiB); `/proc/self/smaps` read and parsed with 18 `sscanf` calls; 54 `strncmp`. | none |
| Memory `0x3BDA8` | worker2, 2258 ms | 210 | Reads `/proc/self/maps` and parses it with 9 `sscanf("%*s %7s …%n")`, `memchr` and `memcmp`. | `0xA6BB9CB5`, 4, 192 |
| Hydra prepare `0x4CCE0` (one-shot per poll) | hydra worker | 3 per run in A and B; 4 or 79–503 in C | In mode 0 it returns immediately. In C (mode 2) every 61st run (about every 61 s) does mutex, malloc, memmove and wipe work, but produces no outbound packet. | none |

In every run the pending queue `0xC2A30` ends with the records listed above plus `0x4201BDDC` (seq 1, 64 B) from `JNI_OnLoad`. Run A ends with 2 records; runs B and C end with 4.

## 4. Message flow and the bytes delivered

**No message reached the MessageToServer callback in any run: 0 deliveries and 0 EOS stub calls.**

* **Runs A and B.** `GetOutgoingMessage` `0x4C928` runs on every poll; hydra state `+0xC`=1. With mode `+0x13CC`=0 it enqueues the prepare task, pops from the packet queue `+0x14A0`, finds nothing, and returns 0. The flush `0x4CCF8` needs `now−[+0x13E8] > 120 s` **and** `now−[+0x13F0] < 120 s`. `+0x13F0` stays 0, so the flush never fires. **[static]** Inbound `ReceiveMessageFromServer` frames must carry the client's 8-byte connection id (`sub_5C4B8`: `*(a2+4) == *(queue+40)`) and a table CRC (`0x5390C`). No client packet ever leaves, so the client-server session appears to wait for server-originated traffic, which the model cannot supply.
* **Run C (forced state).** Every 121 s (polls #120, #241, #362, #483, #604) the flush runs (271 transitions). The pending records are copied, and the at-rest transform is **reversed**: each envelope body equals the bytes originally handed to the record constructor `0x50FD4`, not the stored queue payload. Each record is wrapped in an 18-byte header and handed to the protocol stage:

  ```
  04000000 07000000 00000000 <u16 seq> <u32 type>   + body
  e.g. 04000000070000000000000001 00 dcbd0142 + 64 B   (seq 1, type 0x4201BDDC, total 0x52)
  ```

  The protocol stage takes the lock at `0x7501408` and allocates `0x50 + (len+0x10)`. It zeroes the `len+0x10` region and the 16-byte fields at `0x7500C40`/`0x7500C50` (v6 object `+0x1D0/+0x1E0`), then frees everything. No packet is queued, the report vector is not cleared, and the same four envelopes are rebuilt byte-for-byte on each 121 s cycle. The likely cause is missing session key material (handshake not done); this is not proven.

  The captured envelopes, about 0x52 to 0x152 bytes each and therefore the last observable stage, are in `wiped_buffers_main_and_hydra` (caller `0xCA7E0`) in `libeac-model2-C-inject-force-hydra.json`. They are synthetic-input-derived and are not wire bytes.

## 5. Protected transitions, JNI, syscalls

* **Transitions after the snapshot:** A 2,762; B 3,496; C 8,538.
  * Compressed (handler, target) runs for each task are in `task_runs[].transitions_compressed` (capped at 400 rows), and for each EOS action through `eos_actions[].tr_start/tr_end`.
  * GetInterface: 29 transitions; BeginSession: 70.
* **JNI calls:** A 39 (Hardware ID only); B and C 75 (Hardware ID 39 + Sandbox 36). None occur on the EOS (main) thread or the hydra thread.
* **Raw syscalls:** only in Root, Integrity and Memory (listed above), plus `clock_gettime`. There were no `exit*`, `ptrace` or `kill` calls and no network calls.
* **Libc calls:** A 18,748; B 23,936; C 25,230. These are mostly the polls (mutex, `clock_gettime`, `malloc` of the task node).

## 6. Assumptions to vary and open gaps

* Two steps are FORCED and not observed: the reporter hand-off (B, C) and the hydra mode, protocol and `+0x13F0` (C). The real triggers are probably server messages or protected-code state, and neither was established.
* The real worker assignment and delay units for the four pending tasks are unknown. The literal values `3`/`8` were treated as milliseconds.
* No server traffic exists in the model: no valid inbound frames, connection id or handshake. Protocol encryption, outbound packet format and the bytes at `sub_9B3554` therefore remain untraced.
* Cooperative scheduling only. There is no preemption, so real races and interleavings are not represented.
* Clean-device inputs only: no root, emulator, or hooking artefacts. `dl_iterate_phdr` reports a single module, and unknown files return `ENOENT`.
* `GetInterface` options and strings are the same artificial values as earlier probes. The EOS `service`/`ClientData` pointer is opaque synthetic memory; libeac only stored it (`0xC2AB8`), and whether it is dereferenced was not instrumented.
* Snapshots taken at the end of each run (`scripts/model2_snapshot_<tag>.pkl`, about 29 MB each) allow continuation, for example injecting an inbound frame through raw `+0x30`.

## Files

* `scripts/model2_probe.py`: `Model2(Model)` subclass with the scheduler, clock, JNI, syscall and EOS stubs.
* `scripts/model2_run.py`: driver. Environment variables: `MODEL2_TAG`, `MODEL2_SECONDS`, `MODEL2_POLL_MS`, `MODEL2_INJECT_TASKS=1`, `MODEL2_FORCE_HYDRA=v5|v6`.
* `scripts/model2_progress_{A-faithful,B-inject-tasks,C-inject-force-hydra}.log` and `scripts/model2_snapshot_{…}.pkl`.
* `reports/libeac-model2-{A-faithful,B-inject-tasks,C-inject-force-hydra}.json`. Each contains threads, `task_runs` (per-task transitions, JNI, syscalls, files, properties, reports), `eos_actions`, `delivered_messages`, `pending_queue_0xC2A30_at_end`, `hydra_fields_at_end`, the property, syscall and write logs, and the wiped buffers.
