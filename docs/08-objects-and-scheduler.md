# 08 · Objects & scheduler

[← index](../README.md)

247 vtables were recovered from RTTI. The runtime is anchored by the `cEAC` singleton.

```mermaid
flowchart TD
    G["g_cEAC @ 0xC29E0"] --> EAC["cEAC (vtable 0xB9180, size 0x1D88)"]
    EAC -->|"+0x8"| HY["cGameClientHydra"]
    EAC -->|"+0x1A78"| WA["cBackgroundWorker A"]
    EAC -->|"+0x1BF0"| WB["cBackgroundWorker B"]
    EAC -->|"+0x1D68"| PT["vector&lt;Task&gt; (parked)"]
    HY -->|"+0x18"| V5["protocol v5"]
    HY -->|"+0x9D8"| V6["protocol v6"]
    HY -->|"+0x1638"| HW["own worker"]
    LIST["listener vector 0xC29F0"] --> R["5 reporters (shared_ptr)"]
    R --> PEND["pending queue 0xC2A30"]
    PROT["protector 0xC2AC0 (AES-256-GCM)"]
```

New in this inventory: `cUnixSocket`, `cHttpsClientImpl_mbedtls`, a `cResourcePool<mbedtls_gcm_context>`, and `CAndroidHardwareID`.

## Background worker

- `cBackgroundWorker` (vtable `0xBA210`, `0x178` B): a due-ordered multiset of tasks at +0x98, a stop byte at +0x174, enqueue `0x6B988`, loop `0x6BF10`, node ctor `0x6BD60` (`due = CLOCK_MONOTONIC + delay_ms·10^6`).
- Wrappers: `0x6B978` one-shot; `0x6BC14` delayed one-shot; `0x6BC24` periodic. The loop re-enqueues (delay = period) **only if the callback returns non-zero and the task is not cancelled**. All reporter callbacks return 0, so none is rescheduled by the worker itself.
- The parked-list drain and the periodic wrappers `0x6BC24` / `0x6BC14` are unreferenced in the image → the periodic path is gated behind a live session and not reachable offline.

## Reports

- [`libeac-types.h`](../reports/libeac-types.h) — recovered C structs (context, cEAC, task, record, transport)
- [Object map](../reports/libeac-objmap-report.md) · [object graph JSON](../reports/libeac-objmap-object-graph.json)
