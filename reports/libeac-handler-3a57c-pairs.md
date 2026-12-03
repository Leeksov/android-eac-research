# Handler `0x3A57C`: paired exits for four literal inputs

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. This is a conservative exit analysis for the identified literal states; side effects and runtime reachability remain separate questions.

IDA MCP decompilation shows a state write at `0x3ABC4` and computed call after it. All four known states are odd. Comparisons with `0x7750D5AF3F92B5FB`, `0xA7D60FAB32E72D0F`, and `0xCAF18AD802E178F5` determine `v11`, `v33`, and `v34` for each state. Below the highest range, `v31=v36=0`; in the highest range, `v34=1` fixes `v42=1`. This reduces the target and state tail expressions to at most one remaining Boolean `v35=v7&v13`, where `v7` and `v13` are themselves Boolean predicates. The parser enumerates both values when not forced. It uses 64-bit wraparound and the proven frame delta `ctx+0x8=-0xB62`.

| Literal state | Conservative `(next state, target)` set |
| --- | --- |
| `0x7A9C7CCB1486EF13` | `(0x4C810, 0xCB6B8)`, `(0x4920F359CD6C7CE9, 0xCBD30)` |
| `0xAED12B791DA33A4F` | `(0x5F264, 0xD4D5C)` |
| `0x68FA318E99C028C7` | `(0x5F264, 0xD5C64)` |
| `0xEC2795EDC22946F5` | `(0xFFFFFFFFFFFFFF70, 0xC833C)` |

The first pair in each row matches the six-seed synthetic corpus. An independent direct modulo-2⁶⁴ calculation reproduced all five pairs. The alternative in the first row is permitted by the encoded Boolean predicate, not proven reachable; the graph decodes `0xCBD30` as a branch to handler `0x144694` with a known literal input. `0xC833C` is a restore-for-call continuation. One additional local effect is exact under the frame-delta precondition: `v0[99]` (`ctx+0x318`) receives `ctx+0x8 + 838746 = 0xCC0F8`. The handler also writes other context slots and memory, whose complete effects are not covered here.

Evidence: `libeac-proof-3a57c-pairs.json`, matching config, IDA MCP decompilation at `0x3A57C`, [coverage ledger](libeac-coverage-ledger.json), and [state graph](libeac-state-transition-graph.json).
