# 05 · Reporters

[← index](../README.md)

`sub_52028` (reached from `sub_36548` during `JNI_OnLoad`) builds five reporters. Hardware ID is enqueued immediately and runs once; the other four are parked in a list at `cEAC+0x1D68`. The background worker (`0x6BF10`) re-runs a task only if its callback returns non-zero — all five return 0, so each runs once in the offline model.

```mermaid
flowchart TD
    S["sub_52028"] --> HW["Hardware ID (70) → worker A, immediate"]
    S --> PK["parked list cEAC+0x1D68"]
    PK --> RT["Root (71)"]
    PK --> SB["Sandbox (73)"]
    PK --> MEM["Memory (72)"]
    PK --> IN["Integrity (74)"]
```

## Task struct & timing

A task is `0x90` bytes: `std::function` at +0x00 (callback at +0x08), reporter `this` at +0x40, ID at +0x70, and config `delay_ms` at +0x80 / `period_ms` at +0x84. The numbers seen are `(0, 0)` for Hardware ID, `(3, 300000)` for Root/Sandbox and `(8, 300000)` for Integrity/Memory: **3 and 8 are a millisecond start-stagger**, **300000 is a 5-minute period**. What drains the parked list is not reachable offline (the periodic wrappers `0x6BC24` / `0x6BC14` are unreferenced in the image), so it is gated behind a live session.

## What each reporter collects (synthetic, two seeds agree)

| Reporter | Type tag | Collects | Emits a record when |
| --- | --- | --- | --- |
| Hardware ID | `0x3FE8E969` | `android_id`, `firstInstallTime`, 11 system properties | always |
| Root | `0x9591F867` | SELinux-context write, su/Magisk paths, `libzygisk`, `mountinfo`, `build.prop` | positive finding only |
| Memory | `0xA6BB9CB5` | executable lines of `/proc/self/maps` | any executable line |
| Sandbox | `0x6023FF3E` | files dir and app paths (JNI) | given a larger budget |
| Integrity | `0xB906C148` | ELF headers vs live memory + import slots vs `dlsym`, `/proc/self/smaps` | a discrepancy (comparator `0x4313C`) |

The integrity comparator `0x4313C` is reached only from `sub_3d754`; it needs a full `/proc/self/smaps` (including `Swap:` lines), then compares file vs live memory and every import slot against `dlsym`, catching GOT/PLT redirection.

## Record format

A record is a type tag, a `u16` sequence counter at +4, an encrypted body, and a 32-byte random nonce trailer (sent in clear). The body is a `[1-byte length][value]` TLV list, NUL-padded to a 64-byte multiple; the ~37-byte header carries a body length/count at bytes 12-15 and a content digest at 28-31. The full pre-encryption field layout per reporter (e.g. the hardware record's 14-field device fingerprint) is in [`libeac-reporters3-fields.md`](../reports/libeac-reporters3-fields.md). See [07 · Cryptography](07-crypto.md) for the two encryption stages.

## Reports

- [Detection & telemetry inventory](../reports/libeac-detection-inventory.md) — every signal → source → record → wire
- [Field layouts](../reports/libeac-reporters3-fields.md)
- [Pipeline](../reports/libeac-reporters-pipeline.md) · [follow-up](../reports/libeac-reporters2-findings.md)
- [Thread/task model run](../reports/libeac-model2-run.md)
- [Callback inventory](../reports/libeac-reporter-callback-inventory.md) · [root](../reports/libeac-root-reporter-behavior.md) · [hardware ID](../reports/libeac-hardware-id-reporter.md)
