# Runtime object graph and task scheduler (stream "objmap")

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`, IDA base 0. Structural documentation only; no bypass guidance. Nothing here is Android-device evidence.

Evidence labels:
- **[static]**: capstone 5.0.7 over the relocated ELF image (`reporters_lib.Image`): RTTI/vtables, `.eh_frame` FDE bounds, disassembly, and a whole-image reference scan.
- **[synthetic]**: object identities and offsets from prior Unicorn replays (`libeac-reporters2-enqueue-trace.json`, `libeac-model2-*.json`, `libeac-vm-function-map.json`). Heap addresses such as `0x7500090` are the model's, not a device's.

Machine-readable companion: [`libeac-objmap-object-graph.json`](libeac-objmap-object-graph.json). Full 247-vtable RTTI dump: `scripts/objmap_rtti.json`.

## 1. Object table

RTTI was read from the typeinfo block `[0xB9160, 0xBE188)`; 247 vtables were recovered. The main runtime objects:

| Object | vtable | RTTI | Size | Where / ownership | Key fields |
| --- | --- | --- | --- | --- | --- |
| **cEAC** | `0xB9180` | `easyanticheat::client::cEAC` (22 slots), base `cEACBase` `0xB9788` | `0x1D88` | Singleton; pointer in **g_cEAC `0xC29E0`** (accessor `0x36128`). Built in the `JNI_OnLoad` protected tree. [static+synthetic] | `+8` hydra (embedded); `+0x16C` u32 counter; `+0x1A78` worker A (embedded); `+0x1BF0` worker B (embedded); `+0x1D68` parked `vector<Task>` |
| **cGameClientHydra** | `0xB9850` (3 slots) | `…client::hydra::cGameClientHydra` | — | Embedded at **cEAC+8**; ctor `0x4BE28`. [static] | `+0xC` state/mode; `+0x10` active protocol; `+0x18` v5 (embedded); `+0x9D8` v6 (embedded); `+0x13CC` traffic state; `+0x13E8/+0x13F0` 120 s timers; `+0x1498`=0x200 max; `+0x14A0` outbound queue (`0x5BB90`); `+0x1638` hydra worker (embedded, `0x6B810`) |
| **v5::cGameClientProtocol** | `0xB9A98` (19) | `…netprotocol::hydra::v5::cGameClientProtocol` | — | Embedded **hydra+0x18**; ctor `0x5E86C`. vtable[16]→5, vtable[17]→3. [static] | — |
| **v6::cGameClientProtocol** | `0xB9B68` (19) | `…hydra::v6::cGameClientProtocol` | — | Embedded **hydra+0x9D8**; ctor `0x5E86C`. vtable[16]→6, vtable[17]→3/15. [static] | — |
| **cBackgroundWorker** ×3 | `0xBA210` (7) | `easyanticheat::cBackgroundWorker` | `0x178` | Embedded: **cEAC+0x1A78**, **cEAC+0x1BF0**, **hydra+0x1638**. [static+synthetic] | `+0x98` `multiset<node>` by due time; `+0x16C` enqueue ctr; `+0x170` run ctr; `+0x174` atomic stop byte |
| 5 reporters | see §3 | `cRootReporter`/`cMemoryReporter`/`cSandboxReporter`/`cIntegrityReporter`/`cHardwareIdReporter`, base `ISimpleCheatScan` | — | `shared_ptr` in **listener vector `0xC29F0`** (built by `0x36D60`) | `{vptr; u8 stop@+8; u32 id@+0xC}` (ctor `0x51C58`) |
| Report record | — | — | `0x40` | Pushed into **pending queue `0xC2A30`** (`vector<Report>`, mutex `+0x18`) | `+0 type; +4 u16 seq; +8 vector<u8> payload; +0x20 32-byte trailer` |
| cAES_GCM_mbedtls | `0xB9918` | `cAES_GCM_mbedtls` | — | game-message Protect/Unprotect; pool `cResourcePool<mbedtls_gcm_context,8>` `0xB9978` | — |
| cHttpsClientImpl_mbedtls | `0xB9C20` | — | — | Analytics HTTPS telemetry (`0x68A70`), its own worker task | — |
| cUnixSocket / cThread / cHTTPClient / cHTTPSClient / CAndroidHardwareID | `0xBA108` / `0xBA1B8` / `0xBA050` / `0xBA0A8` / `0xBA2B0` | matching RTTI | — | socket + thread + HTTP helpers; `CAndroidHardwareID` backs the hardware reporter | — |
| protector (Protect/Unprotect) | — | — | — | Lazy global **`0xC2AC0`** (ctor `0x62914`); session key `+0x40`, default key `+0xED8` | — |

Objects **new to the inventory** (not in the earlier reporter notes): the **second embedded `cBackgroundWorker` at cEAC+0x1BF0**, `cUnixSocket`, `cThread`, `cHttpsClientImpl_mbedtls`, `cResourcePool<mbedtls_gcm_context>`, `cHTTPClient`/`cHTTPSClient`, `CAndroidHardwareID`, and the second listener-enumerator **`sub_52868`** reached through cEAC vtable slot 3 (`+0x18`→`0x36B3C`→`sub_52868`→`get_listeners`).

## 2. Object / ownership diagram

```
g_cEAC (0xC29E0) ─▶ cEAC  [vtable 0xB9180, size 0x1D88]        (synthetic inst 0x7500090)
  ├─ +0x08  cGameClientHydra            (embedded, ctor 0x4BE28, vtable 0xB9850)
  │           ├─ +0x18   v5::cGameClientProtocol  (embedded, 0xB9A98)
  │           ├─ +0x9D8  v6::cGameClientProtocol  (embedded, 0xB9B68)
  │           ├─ +0x10   active protocol ptr   +0xC state/mode
  │           ├─ +0x14A0 outbound packet queue (0x5BB90)   +0x1498 = 0x200
  │           └─ +0x1638 cBackgroundWorker  (embedded) ── thread 0x6BF10  (started by BeginSession)
  ├─ +0x1A78 cBackgroundWorker A (embedded) ── thread 0x6BF10  ◀── HardwareId one-shot
  ├─ +0x1BF0 cBackgroundWorker B (embedded) ── thread 0x6BF10  ◀── (candidate drain target)
  └─ +0x1D68 vector<Task> PARKED  = {Root, Sandbox, Integrity, Memory}   ← consumer unresolved

listener vector 0xC29F0 ─▶ 5× shared_ptr<ISimpleCheatScan>
    cHardwareIdReporter 0xB93E0 (id 0x46)   sched 0x37898  cb 0x37E5C   cfg (0,0)
    cRootReporter       0xB9520 (id 0x47)   sched 0x38870  cb 0x3AD80   cfg (3,300000)  @0x128E0
    cMemoryReporter     0xB95B8 (id 0x48)   sched 0x3B0E8  cb 0x3BDA8   cfg (8,300000)  @0x12840
    cSandboxReporter    0xB9650 (id 0x49)   sched 0x3C124  cb 0x3D334   cfg (3,300000)  @0x128E0
    cIntegrityReporter  0xB96E8 (id 0x4A)   sched 0x3D554  cb 0x3FB00   cfg (8,300000)  @0x12840

pending report queue 0xC2A30 ◀── reporter callbacks push 64B Report records
    ─▶ flush 0x4CCF8 ─▶ hydra active protocol (v5/v6) ─▶ EOS MessageToServer (0xC2A80)
```

Ownership: cEAC **embeds** the hydra, both reporter workers, and the parked task vector (they are byte ranges of the single 0x1D88 allocation, confirmed by `cEAC+0x1A78 == 0x7501B08`, `+0x1BF0 == 0x7501C80`, `+0x1D68 == 0x7501DF8` in the synthetic heap). The hydra embeds the two protocol objects and its own worker. The reporters are reference-counted and held by the global listener vector, and also captured (as `this`) inside each parked/enqueued Task.

## 3. Task scheduler mechanism [static]

### 3.1 Task struct (0x90 bytes)

| Offset | Field |
| --- | --- |
| `+0x00..0x30` | `std::function<bool(void*)>` (functor vtable `0xB9470`; callback address at `+0x08`) |
| `+0x40` | reporter `this` |
| `+0x48` | cancel/flag byte · `+0x4C`/`+0x50` u32 |
| `+0x58` | u64 (forwarded to node ctor) · `+0x60` = 1 · `+0x68` u64 |
| `+0x70` | u32 reporter ID (`0x46..0x4A`) |
| **`+0x80`** | **u32 cfg[0] → enqueue DELAY (ms)** |
| **`+0x84`** | **u32 cfg[1] → enqueue PERIOD (ms)** |
| `+0x88` | u32 |

Each reporter's scheduler (vtable slot 2) builds this struct and writes `+0x80/+0x84` from an 8-byte `.rodata` constant: Root & Sandbox read `0x128E0 = {3, 300000}`; Integrity & Memory read `0x12840 = {8, 300000}`; HardwareId writes `{0,0}`.

### 3.2 Enqueue primitives

`Enqueue` `0x6B988(worker, task, w2=flag, w3=delay_ms, w4=period_ms)`. Three thin wrappers only shuffle arguments:

| Wrapper | Sets | Use |
| --- | --- | --- |
| `0x6B978` | flag=1, delay=0, period=0 | one-shot (HardwareId, hydra prepare, analytics, HTTPS) |
| `0x6BC14` | flag=1, delay=arg2, period=0 | delayed one-shot |
| `0x6BC24` | flag=0, delay=arg2, period=arg3 | **periodic** (would consume a parked task's `+0x80/+0x84`) |

`node_ctor` `0x6BD60`: `clock_gettime(CLOCK_MONOTONIC)`, then node `due@+0x68 = sec·10⁹ + nsec + delay_ms·10⁶` (i.e. now + delay_ms); `period` is stored at node `+0x20`, ID at `+0x40`. The node is inserted into `worker+0x98`, a `multiset` ordered by due time, under the worker mutex.

Thread loop `0x6BF10` (started via `Start` `0x6B560` → `pthread_create` → `0x6B420` → `0x6BF10`): pops the earliest-due node, runs the task `std::function` (`blr` at `0x6C064`), then at `0x6C078`:
- if `result == 0 && !cancelled` → mark done, **no re-enqueue**;
- else (`result != 0` and not cancelled) → `0x6C0AC` re-`Enqueue(flag=0, delay=period, period)`, i.e. reschedule `period` ms later.

So **delay** = initial wait before the first run; **period** = the re-run interval, applied only on a *true*-returning, non-cancelled callback. All five reporter callbacks end `MOV W0, WZR` (return false), so **the worker never reschedules them by itself**.

### 3.3 What 3, 8, 300000 and (0,0) mean

- `task+0x80/+0x84` are consumed **only** by the Enqueue path, as `(delay_ms, period_ms)`.
- **300000** = 5 minutes (the period).
- **3** and **8** = the initial **delay in ms** — a fixed stagger between two reporter groups: Root/Sandbox start 3 ms after being handed to a worker, Integrity/Memory 8 ms after. The pairing is by shared config constant (`0x128E0` vs `0x12840`), not by reporter ID.
- **(0,0)** for HardwareId = no delay, no period; it is the only reporter enqueued immediately as a one-shot, so its period is moot.
- Caveat: because the callbacks return false, the 5-minute period only takes effect if the (unresolved) parked-list drainer re-enqueues them or makes them return true. In this build the periodic wrapper `0x6BC24` that would apply `(3/8, 300000)` is itself never referenced (§4).

## 4. The parked list at cEAC+0x1D68 and its consumer

### 4.1 Who fills it [synthetic ground truth + static]

`JNI_OnLoad → sub_36134 → sub_52028` (a protected function executed inside VM handlers). `sub_52028`:
1. `0x36D60` builds the 5-reporter listener vector; `0x52488` reserves a local `vector<Task>`.
2. Calls each reporter's slot-2 scheduler, which emplaces a Task into the local vector.
3. **HardwareId** → `0x6B978` `Enqueue(cEAC+0x1A78, task, flag=1, delay=0, period=0)` — runs once, immediately, on worker A.
4. **Root, Sandbox, Integrity, Memory** → `0x529F8` `vec_grow` into **cEAC+0x1D68** (the parked vector `0x7501DF8`). They are *not* enqueued.

(Ground truth: `libeac-reporters2-enqueue-trace.json`, re-derived here in `scripts/objmap_callers.py`.)

### 4.2 Who drains it — unresolved, with a strong static bound

The consumer was **not found in any reachable path**, static or synthetic. Specifically:

1. **No plain member access.** There is no `ldr/str [reg, #0x1D68]` anywhere in readable `[0x35550,0xB4A00)` or protected `[0xC8000,0x304000)` code (`scripts/objmap_offscan.py`). The handful of `+0x1A78/+0x1D88` hits are obfuscated `movk` constant-builds, not loads. Note this does not by itself prove reader-absence: the *writer* `sub_52028` also computes `&cEAC.parked` inside VM handlers with no literal displacement.
2. **The periodic wrapper is dead.** A whole-image scan (`scripts/objmap_drainhunt.py`) finds **zero** references of any kind to `0x6BC24` and `0x6BC14` — no `b/bl`, no `ADR/ADRP+ADD` address materialization, and no 64-bit data pointer (so they are not installed as a callback or vtable entry either). These are exactly the wrappers that pass a task's `(+0x80,+0x84)` through as `(delay, period)`.
3. **Enqueue itself has no fresh caller.** `0x6B988` is reached only by the wrapper tail-branches (`0x6B984/0x6BC20/0x6BC30`) and the loop re-enqueue `0x6C0AC`. The only reporter-enqueue path actually wired to callers is `0x6B978` (one-shot), used by `sub_52028` (HardwareId), the hydra prepare task (`0x4CAB8/0x4D110`), analytics (`0x5813C`) and the HTTPS client (`0x63C00/0x63FBC/0x643CC/0x64688`).
4. **No VM edge.** The 63-function VM map and the 1137-node state-transition graph contain no `call_state_target`/`tailjump` edge to `0x6BC24`/`0x6BC14`, and none to `0x6B988` for a parked task. (All four enqueue entries *are* distinct `.eh_frame` FDE starts, so the VM *could* target them; it was simply never observed to.)
5. **Synthetic negatives (prior).** No run read `cEAC+0x1D68`: `JNI_OnLoad`, `GetInterface`, `BeginSession` modes 1 & 2, the 1 s poll loop, worker drains, the synthetic transport handshake, inbound message types 0..39, and the forced flush.

**Conclusion.** The drain of `cEAC+0x1D68` is gated behind a condition that no offline path reaches — consistent with a live server/session trigger. The most plausible shape (hypothesis, not proven): once the hydra/EOS session is established, a protected handler iterates the parked vector and `Enqueue`s each task on a `cBackgroundWorker` (candidate target: the otherwise-idle **worker B at cEAC+0x1BF0**), applying the stored `(delay, period)`. The earlier "3/8 is a session/state threshold" guess is **not** supported by the enqueue mechanics: structurally these fields can only reach the scheduler as delay/period. If 3 and 8 have a non-timing meaning, it would have to be imposed by the unseen drainer, not by the enqueue path.

## 5. Files

Created by this stream (all under `scripts/` and `reports/`):

| File | Purpose |
| --- | --- |
| `scripts/objmap_scan.py` | RTTI/vtable inventory; cEAC accessor; offset scan driver → `scripts/objmap_rtti.json` |
| `scripts/objmap_offscan.py` | resync disp-scan of readable+protected code for member offsets → `scripts/objmap_offscan.json` |
| `scripts/objmap_callers.py` | static + VM-map callers of the worker/enqueue primitives → `scripts/objmap_callers.json` |
| `scripts/objmap_drainhunt.py` | whole-image hunt (branch/ADR/data-ptr) for the enqueue wrappers → `scripts/objmap_drainhunt.json` |
| `scripts/objmap_emit.py` | assembles `reports/libeac-objmap-object-graph.json` |
| `reports/libeac-objmap-report.md` | this report |
| `reports/libeac-objmap-object-graph.json` | machine-readable object table + scheduler + parked-list analysis |

## 6. Open questions

1. The protected handler that drains `cEAC+0x1D68`, its trigger (presumably a server/session state), and the worker it targets. Needs a live or faithfully-replayed server exchange.
2. Whether the 5-minute period is ever applied — it requires either a re-enqueuing drainer or callbacks that return true under real conditions.
3. The exact role of the second embedded worker (cEAC+0x1BF0): dedicated reporter worker vs. general queue.
4. `sub_52868` (cEAC vtable slot 3): a second listener enumerator that calls `0x94E24` per entry — likely a stop/teardown pass; its full semantics were not traced.
5. Android runtime confirmation of all of the above.
