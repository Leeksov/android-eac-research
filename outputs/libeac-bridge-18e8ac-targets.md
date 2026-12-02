# Bridge `0x18E8AC`: target set

Sample: Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero.

Six-seed continuous-context traces recorded 90 changed-input links through `0x18F8E0: STR X8,[X20,#0x310]`. They all entered this bridge with state `0xBFA93D5F433B8977`, wrote `0x5B2CF68E8DDD145F`, and continued through target `0xD2FC4`. IDA defines the surrounding function `0x18E8AC..0x18F8EC`.

The Hex-Rays terminal target expression reduces to Boolean selectors after inlining `v177`, `v178`, `v180`, and `v181` and binding `ctx+0x8=-0xB62`. Exhaustive 64-bit Z3 enumeration gives this conservative **target-only** set:

| Target | IDA classification | Six-seed observation? |
| --- | --- | --- |
| `0xCE1A4` | `B 0x18E8AC` (bridge loop) | No |
| `0xCFF84` | Restore-for-call gateway | No |
| `0xD2FC4` | `B 0x22F4D8` | Yes |
| `0xD6A1C` | `B 0x2B2774` | No |
| `0xD7524` | Restore-for-call gateway | No |

The state write at `0x18F8E0` retains context-derived `v176` when its selector chain is zero, so the sampled next state is not a universal paired result. Alternative targets and the possible loop are not proven reachable. Other context/memory effects remain open.

Audit files: `outputs/libeac-proof-bridge-18e8ac-targets.json`, its config, IDA pseudocode, and six standalone synthetic samples.
