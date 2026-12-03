# Handler `0x1B33E0`: paired exits for four literal inputs

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. This is a conservative local exit analysis, not a proof of runtime reachability or complete handler effects.

IDA MCP decompilation shows a state write at `0x1B39F8` and a computed call after it. The four identified literal states are odd and occupy distinct ranges around `0x37521F2F2FFD7503`, `0x5A3E1528E00DAF8F`, and `0xAAD1150B1ABF5747`. These comparisons fix the masks entering `v49` and `v44`. The remaining `v47` is an encoded Boolean equality over saved context; `v51` is another Boolean conjunction, forced zero for the lowest state. Parsing the tail as 64-bit bitvectors and enumerating these Booleans gives:

| Literal state | Conservative `(next state, target)` set |
| --- | --- |
| `0xC492FF9D467921B3` | `(0xFFFFFFFFFFFFFF10, 0xC833C)` |
| `0x2F583486483636F9` | `(0x8C9D23987D79892B, 0xD1CE4)`, `(0xD2EE8, 0xCFEE4)` |
| `0x42C310B716B48CAD` | `(0x4F1F0, 0xD5000)`, `(0x4F1F0, 0xD0120)` |
| `0x8A49EE35DB056C1B` | `(0x4F1F0, 0xD5200)` |

The first pair in each row matches the six-seed synthetic corpus. The alternatives are conservative Boolean outcomes, not demonstrated Android-runtime paths. Independent direct modulo-2⁶⁴ arithmetic reproduced all six pairs. `0xC833C` is a restore-for-call continuation. Under `ctx+0x8=-0xB62`, the separate write `v0[99]` at `0x1B39D0` sets `ctx+0x318 = 0xD2E68`; other context and memory effects remain open.

Evidence: `libeac-proof-1b33e0-pairs.json`, matching config, IDA MCP decompilation at `0x1B33E0`, [coverage ledger](libeac-coverage-ledger.json), and [state graph](libeac-state-transition-graph.json).
