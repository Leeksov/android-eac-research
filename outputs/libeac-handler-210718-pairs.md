# Handler `0x210718`: paired exits for three literal inputs

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. This is a local exit proof for identified literal states, not a full behavioral reverse.

IDA MCP decompilation shows a terminal computed call after a write to `ctx+0x310` (`v0[98]`) at `0x210BFC`. For the three known input states, the threshold `0xC8C230FCDE23CCF3` fixes `v17` to the state low bit above the threshold and zero below it. The threshold `0xEDECC13269CE5FCD` forces `v24=0` for the two lower inputs; the high input is odd, so the OR term fixes `v29=1`. Thus `v29` is `1,0,0` and `v17` is `1,1,0` in descending input order. `v27` and `v26` are Boolean conjunctions of encoded equalities; they are enumerated conservatively, without assuming the equalities can be satisfied. The target and next-state tail formulas are parsed as 64-bit bitvectors, with `ctx+0x8=-0xB62` from the saved-frame analysis.

| Literal state | Conservative `(next state, target)` set |
| --- | --- |
| `0xFDFB00DADFD68319` | `(0xCD4B8, 0xD51C4)`, `(0xDFED8068FDF665E5, 0xD51C4)` |
| `0xC96ED44D0054E575` | `(0xCD4B8, 0xCBEFC)`, `(0xDFED8068FDF665E5, 0xD808C)` |
| `0x3B66C067C88FFC2B` | `(0x4F82C, 0xCFD28)`, `(0xCB4AA70315FAFDD5, 0xD2414)` |

The first pair in each row was observed in the six-seed synthetic corpus; the second is an allowed Boolean alternative, not a demonstrated runtime path. The parser rejects unbound variables and checks all observed pairs are inside the derived sets. A separate direct 64-bit arithmetic implementation of the tail reproduced every pair without the expression parser. Other context writes (`ctx+0x1C0`, `+0x1D8`, `+0x2D0`) and downstream effects are not proven by this exit calculation.

Evidence: `libeac-proof-210718-pairs.json`, matching config, IDA MCP decompilation at `0x210718`, [coverage ledger](libeac-coverage-ledger.json), and [state graph](libeac-state-transition-graph.json).
