# Handler `0x13F9A8`: paired exits for four literal inputs

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. This proves conservative local exit sets under identified literal inputs, without claiming their Android-runtime reachability.

IDA MCP decompilation shows a state write to `ctx+0x310` at `0x14006C`, followed by a computed call. The four known state values are odd. Their positions relative to `0x6931596F58B5CDF5`, `0x8E5DBBB913A90BBD`, and `0xC6F11CBE9142D717` fix `v58` to `1,1,1,0`, `v60` to `0,1,1,0`, and `v18` to `0,0,1,0` in table order. For the first and fourth states, `v15` is forced false, so `v20=v61=v53=0`. For the second, `v61=v20` is a Boolean encoded-equality result and `v49=v61`. For the third, `v61=1`, while `v53` is a Boolean conjunction of encoded equalities; `v49` does not affect the tail state because `v18=1`. All calculations use `ctx+0x8=-0xB62` and 64-bit wraparound.

| Literal state | Conservative `(next state, target)` set |
| --- | --- |
| `0x848C9DD5FAA72851` | `(0x4F2DC, 0xCED9C)` |
| `0x9E437E302AD738C7` | `(0xF93C5D234FF4E352, 0xD54EC)`, `(0xEBA96305A6DBDEA3, 0xD36F8)` |
| `0xF3D2698F949A5619` | `(0xC0FC4C727318D37, 0xD36F8)`, `(0x1BF6965413C6D597, 0xCBA2C)` |
| `0x1BF6965413C6D597` | `(0xEBA96305A6DBDEA3, 0xD36F8)` |

The first pair in each row matches the six-seed synthetic trace. An independent direct modulo-2⁶⁴ implementation of the tail reproduced all six paired exits. The other pairs are Boolean alternatives, not observed runtime paths. The graph's ELF branch-chain decoder resolves `0xCBA2C` back to handler `0x13F9A8`; IDA MCP read bytes `DF CF 01 14` there, which decode as `B 0x13F9A8`. The `0xF3D2…` alternative writes another known literal input of this handler. This is a conservative self-edge, not a proven reachable loop: the encoded Boolean predicate may be unsatisfiable in a real context. Other context and memory effects remain open.

Evidence: `libeac-proof-13f9a8-pairs.json`, matching config, IDA MCP decompilation at `0x13F9A8`, [coverage ledger](libeac-coverage-ledger.json), and [state graph](libeac-state-transition-graph.json).
