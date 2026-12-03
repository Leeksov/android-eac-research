# Bridge `0xDE858`: target set

Sample: Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero.

IDA defines `0xDE858..0xDFE78`, directly after another protected bridge. It writes the context state at `0xDFE6C: STR X9,[X20,#0x310]` and exits with `BR X0`. Six-seed continuous-context traces recorded six writes, all from actual bridge-entry state `0x987C4EB11B69B72F`, changing the next recognized handler's input to `0xF4328BED400581D3`.

This input is below `0x9914BE8B97F8820B` and `0xEF88518E74A6FAFF`, forcing the tail terms `v249=v251=v255=v270=v271=0`. With `ctx+0x8=-0xB62`, inlining `v245`, `v262`, `v264`, and `v277` leaves Boolean selectors `v284` and `v230`. Exhaustive 64-bit Z3 enumeration gives a conservative **target-only** set:

| Target | IDA classification | Standalone six-seed observation? |
| --- | --- | --- |
| `0xC9FD4` | `B 0x107554` | No |
| `0xCD798` | Restore-for-call gateway | No |
| `0xD29DC` | `B 0x229214` | Yes |

IDA initially classified `0xC9FD4` as data; its instruction was restored. The state-write expression retains context-derived values under some selector combinations, so its sampled value is not a universal paired result. Alternative targets and other bridge effects remain open.

Audit files: `reports/libeac-proof-bridge-de858-targets.json`, its config, IDA pseudocode, six standalone synthetic samples, and `reports/libeac-bridge-entry-state-audit.json`.
