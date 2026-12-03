# android-eac-research

Reverse-engineering notes on `libeac.so` (Easy Anti-Cheat) from **Fortnite Android 43.11**, ARM64. This repository records a verifiable map of the Java/JNI entry path, the EOS SDK boundary, the control-flow-flattening obfuscation, the reporter pipeline and transport — together with the exact state of a partial devirtualization.

> This documents one specific build to understand the mechanism. It is not a universal devirtualizer and not a bypass. Anything marked *synthetic* below was produced in an emulator on artificial inputs and is **not** an observation on a device or from the server.

---

## At a glance

| | |
| --- | --- |
| **Obfuscation** | Control-flow flattening of 63 native functions. There is **no** bytecode VM, opcode fetch or dispatch table. |
| **Exit coverage** | **448 / 451** handlers, **1,131 / 1,137** literal inputs (1,029 with `(state, target)` pairs). |
| **Bridge writes** | **18 / 18** sites proven. |
| **Code protection** | Two checksums in `JNI_OnLoad` over both executable ranges; mismatch → `exit_group(0xEAC)` (synthetic). |
| **Encryption** | Protect/UnprotectMessage = **AES-256-GCM (mbed TLS)**. Reporter records: two-stage keystream (Weyl counter + nonlinear state, then RC4+). |
| **Transport** | `transport(hdr + CRC-32C) ⊃ protocol-encrypted([envelope + body])`, out via EOS `MessageToServer`. Session key is a MODP-2048 Diffie-Hellman secret, unreachable offline. |

---

## Overview

```mermaid
flowchart TD
    APK["EacInitProvider.onCreate()"] -->|"System.loadLibrary(eac)"| JNI["JNI_OnLoad @ 0x355B0"]
    JNI --> CHK["Integrity checks<br/>sub_36134 + sub_36548"]
    CHK -->|match| INIT["cEAC init<br/>protected handler tree"]
    CHK -. "mismatch (synthetic)" .-> EXIT["memset → SVC exit_group 0xEAC"]
    INIT --> REP["5 reporters + 2 worker threads"]
    INIT --> RET["return JNI_VERSION_1_6"]
    REP --> QUEUE["record queue"] --> PROTO["protocol v5/v6"] --> TR["transport"] --> MTS["EOS MessageToServer"] --> SRV["game → server"]
```

The detail is split by topic under [`docs/`](docs/):

| # | Topic | |
| --- | --- | --- |
| 01 | [Loading & JNI](docs/01-loading-and-jni.md) | `EacInitProvider`, `JNI_OnLoad`, exports |
| 02 | [Obfuscation](docs/02-obfuscation.md) | control-flow flattening, context, gateways, state word |
| 03 | [Integrity checks](docs/03-integrity-checks.md) | the two checksum passes and the mismatch path |
| 04 | [Handler coverage](docs/04-handler-coverage.md) | proof method, ledger, bridges |
| 05 | [Reporters](docs/05-reporters.md) | the five reporters and what each collects |
| 06 | [Transport & EOS](docs/06-transport-and-eos.md) | queue, protocol, transport header, EOS ABI, DH key |
| 07 | [Cryptography](docs/07-crypto.md) | AES-256-GCM, the record ciphers, keys |
| 08 | [Objects & scheduler](docs/08-objects-and-scheduler.md) | RTTI object graph, task scheduler |
| 09 | [Evidence & reproduction](docs/09-evidence-and-reproduction.md) | proof levels, how to re-run |
| 10 | [Environment, strings & syscalls](docs/10-environment-strings-syscalls.md) | anti-analysis probes, decrypted strings, syscall surface |
| 11 | [Java / APK integration](docs/11-java-integration.md) | how the game loads, configures and triggers EAC |

**Quick reference:** [detection & telemetry inventory](reports/libeac-detection-inventory.md) · [`libeac-types.h`](reports/libeac-types.h) (recovered structs) · [wire format](reports/libeac-wire-format.md).

`reports/` holds the write-ups and JSON artifacts — including [`handlers.md`](reports/handlers.md) (concise per-handler table) and the consolidated [`libeac-handler-exit-sets.json`](reports/libeac-handler-exit-sets.json); `scripts/` holds the Python (proof engines, emulator probes, builders). Open questions are tracked in [ROADMAP.md](ROADMAP.md).

---

## Samples

| File in APK | SHA-256 | Size |
| --- | --- | ---: |
| `lib/arm64-v8a/libeac.so` | `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191` | 3,098,240 B |
| `lib/arm64-v8a/libEOSSDK.so` | `fe03b51d3d3f04f5d0da04f6719a32101409e9f48039d16ba6dac73ec280dad0` | see APK |
| `fortnite-43-11-0-60687381-android.apk` | `e499b9c7a559022516b96f0f0cba486f321a52b65f6c31b5eaf31aea0543c870` | see local file |

Addresses in all reports use IDA base `0x0`. The APK, libraries, IDA databases and bulk Hex-Rays dumps are **not** included. To run scripts that need sample bytes, place your own verified `libeac.so` at `reports/libeac.so` and `libEOSSDK.so` at `scripts/native/libEOSSDK.so`.

> The name "Tung Tung" is treated as unofficial, not an established name for the mechanism.
