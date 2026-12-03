# Handler `0x7ECEC`: paired exits for four literal inputs

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero.

IDA decompiled the handler through its state write at `0x7F1DC` and terminal `BR X0`. Four known odd literal inputs enter it. Comparisons with `0x62B77DB2879EADA5`, `0x722845D00AAA97B3`, and `0xB8914D0CC9ED78D9` fix the tail selectors `v33`, `v40`, and `v41` for each input. Only the highest input leaves the Boolean hash predicate `v24` unresolved. With `ctx+0x8=-0xB62`, exact arithmetic gives these conservative paired sets:

| Literal input | Next state | Exit target |
| --- | --- | --- |
| `0x3C7153E9C99B2683` | `0xFFFFFFFFFFFFFF90` | `0xC833C` |
| `0xCDBC943FFEA3C6D9` | `0x4C460` or `0x88D8A6D2F9F5457F` | `0xD49FC` or `0xD77B0`, respectively |
| `0x841693F35493ED01` | `0x1481859229160224` | `0xC8C2C` |
| `0x70941905ABA2D3C1` | `0x4DFE4` | `0xCE890` |

All six-seed synthetic outcomes are inside these sets. `0xC833C` is the restore-for-call continuation; the other addresses are direct branches or `ADR X17` gateways in IDA's static image. The unsampled high-state alternative is permitted by the Boolean abstraction, not proven reachable from Android. Other context effects remain open. Evidence: `reports/libeac-proof-7ecec-pairs.json`, matching config, IDA pseudocode, six-seed traces, and the graph.
