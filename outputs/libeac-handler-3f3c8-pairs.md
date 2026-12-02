# Handler `0x3F3C8`: paired exits for four literal inputs

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. The result is a conservative local exit set for known literal states, not a proof of runtime execution or full context effects.

IDA MCP decompilation shows a state write at `0x3F99C` and a computed call after it. The four known states are odd and fall into four threshold ranges bounded by `0x677486C8480D6D71`, `0x9772DB86390815C3`, and `0xDB708865ABB976C7`. Those comparisons fix `v33`, `v32`, `v40`, and the availability of Boolean predicates `v34`, `v28`, and `v41`. For the lowest state, all three are zero. For the highest, `v40=1`; for the two middle states, `v41=0`. The parsed 64-bit tail formulas are enumerated over the remaining Boolean values and checked against six-seed synthetic outcomes. Independent direct arithmetic reproduces the same sets.

| Literal state | Conservative `(next state, target)` set |
| --- | --- |
| `0x1959F305B70EB9C3` | `(0xFFFFFFFFFFFFFF50, 0xC833C)` |
| `0xFF898401E98C0AAF` | `(0x4C460, 0xD6990)`, `(0x339BF99BF45FBCC9, 0xD7CB4)` |
| `0x91FD91B5A26A4375` | `(0x4C810, 0xD7B00)`, `(0x4C810, 0xCA7D0)` |
| `0xB50FBEC9C9759F71` | `(0xCD250, 0xCF914)`, `(0x125A59781306942B, 0xC99F0)` |

The first pair in each row was observed in the synthetic corpus; other pairs are Boolean alternatives, not demonstrated Android-runtime paths. `0xC833C` is a restore-for-call continuation. One additional local effect is exact under `ctx+0x8=-0xB62`: `v0[99]` (`ctx+0x318`) receives `ctx+0x8 + 838018 = 0xCBE20`. Other context writes and memory effects remain open.

Evidence: `libeac-proof-3f3c8-pairs.json`, matching config, IDA MCP decompilation at `0x3F3C8`, [coverage ledger](libeac-coverage-ledger.json), and [state graph](libeac-state-transition-graph.json).
