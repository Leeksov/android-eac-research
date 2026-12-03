# Continuous synthetic path through `0x2361D4`

Sample: Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero.

The paired-exit proof for literal input `0xAFA928C3477FB7EF` includes a branch to `0xD33A8`, which IDA decodes as `B 0x2361D4`. I continued bounded Unicorn execution through that branch **without resetting or randomizing the saved context between handlers**. Seeds 2, 3, and 4 all reached the same sequence:

| Step | Handler | State written at `ctx+0x310` | Exit target | Next code |
| --- | --- | --- | --- | --- |
| 1 | `0x2361D4` | `0xD46F16FE3E672D0F` | `0xD33A8` | Branches back to `0x2361D4` |
| 2 | `0x2361D4` | `0xE0EDC2442CF19E55` | `0xD701C` | Branches to `0x2C18C8` |
| 3 | `0x2C18C8` | `0xAADE7AAEC26011A7` | `0xCC1E0` | Branches to `0x14F26C` |
| 4 | `0x14F26C` | `0xAEFF4` | `0xCA980` | `ADR X17; B 0xC83B8` restore-for-call gateway |

The branch edges were recorded during each complete run from the original literal input; the intermediate context was preserved. The second through fourth states are computed states and do not appear as exact literal thunk inputs. This demonstrates a path that the literal-thunk-only graph cannot close.

The result is a reproducible **synthetic path**, not proof that the app reaches it or that each handler has only these transitions. No Android/JNI environment or server behavior was emulated. Machine-readable per-seed records and edge assertions are in `reports/libeac-stateful-loop-trace.json`.
