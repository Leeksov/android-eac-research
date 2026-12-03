# `libeac.so`: exact exits and local writes at `0x4DC38`

Sample: Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. The result assumes the save-context gateway's established `ctx[0x8] = -0xB62` image-delta invariant.

IDA's 96-instruction block reads `ctx+0x2D0` (saved X8), `ctx+0x310` (state), and `ctx+0x8`; it writes only `ctx+0x310` and `ctx+0x318`. The opaque calculations from saved X8 affect a Boolean guard, but both identified input states make its value irrelevant to the exit.

| Input state | Next state at `ctx+0x310` | `ctx+0x318` | Exit target |
| --- | --- | --- | --- |
| `0x87ABA44880F5B77B` | `0xFFFFFFFFFFFFFF60` | `0xCB328` | `0xC833C` |
| `0xEA4CE20DCB92F759` | `0xEA613DBCCAD8BF7E` | `0xCB328` | `0xD3424` |

For the lower state, `state <= 0x9B3C60BC7FC661E3`, so `v10=v9=0`. For the higher odd state, `v10=1`; the exit expression ORs a Boolean term with `state&1=1`, fixing the target regardless of that Boolean. Three 64-bit Z3 counterexample queries (both high-state Boolean cases plus the lower state), with the opaque `v8` left arbitrary, were `unsat` for the target and both context writes. Both sampled transitions match. IDA decodes `0xC833C` as context restoration and `0xD3424` as an `ADR X17; B 0xC800C` restore gateway.

This establishes complete **local** context-write effects for these two literal inputs. It does not establish that either predecessor is reachable at runtime or describe behavior after the gateway. Reproduction: `reports/libeac-proof-4dc38-universal.json`, `reports/libeac-proof-4dc38-pairs.json`, `reports/libeac-proof-4dc38-config.json`, and `reports/libeac-handler-4dc38-hexrays.c`.
