# `libeac.so`: protected block `0x37B14..0x37DE8`

Sample: Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero.

Two exact state-setting predecessors enter this block through `0xC8FB0`: `0x7407C` supplies `0x963CDFA1D5DB2615`, and `0x289364` supplies `0x222A8C2B799C43CB`. The block writes a new value to context slot `+0x310` at `0x37DE4` and ends with `BR X0` at `0x37DE8`.

IDA's decompilation gives `next_state = image_delta - 0x6339928E3A552A18 + (input_state ^ 0x41131EA543C1534D)` and `target = image_delta - 7648*v33 + v29*(7648*v33+13256) + 849002`, with `image_delta=-0xB62`. The fixed threshold on each odd input state forces `v29=1` for the first state and `v29=0` for the second. `v33` remains Boolean and unresolved.

| Input state | Next state | Proven target set | Sampled target |
| --- | --- | --- | --- |
| `0x963CDFA1D5DB2615` | `0x73F62E765BC53FDE` | `0xD1CD0` | `0xD1CD0` |
| `0x222A8C2B799C43CB` | `0x7DB0C` | `0xCCB28`, `0xCE908` | `0xCE908` |

Z3 returned `unsat` for a target outside each set under its fixed state and Boolean `v33`. Bounded execution from the block with randomized remaining context bytes reproduced the listed sampled target in 16 runs per state. IDA confirms code at all three target addresses. Reachability of `0xCCB28` from a real predecessor and the block's other memory/register effects remain unresolved.
