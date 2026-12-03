# Handler `0x22B20C`: paired exits for four literal inputs

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero.

IDA decompiled the handler through its state write at `0x22BC9C` and terminal `BR X0`. Four known odd literal states enter it. Comparisons with `0x78FE79839A571E07`, `0xBE9053908BA48441`, and `0xCC44FA203E9C386D` fix state-bit selectors `v26`, `v112`, and `v60` for each input. The Boolean selector `v71` is kept correlated with its source conjunction `v67 && v69` throughout the target and next-state expressions. Other bounded predicates are `v81`, `v114`, and `v64`; the latter is zero below the third threshold. Inlining the tail expressions and exhaustively enumerating these Booleans gives:

| Literal input | Conservative next-state / target pairs | Six-seed observation |
| --- | --- | --- |
| `0x26D732F1BDEB1FF9` | `0x4C100` / `0xCFD5C`; or `0x50FF275D0C25069B` / `0xD070C` | First pair |
| `0xBEC3DF17F3C5BFE9` | `0x61EB0` / `0xD24E8` or `0xD3920` | `0xD24E8` |
| `0x9B35DB86B936480B` | `0x5FB54` / `0xCCC44`; or `0x7390800C1326049F` / `0xD3BF0` | First pair |
| `0xFF787859A5B47567` | `0x61EB8` / `0xC8D7C` or `0xD6428` | `0xC8D7C` |

All eight targets were checked against IDA bytes; they are direct branches or `ADR X17` gateways. The additional pairs are conservative Boolean alternatives, not proven Android-runtime paths. Other register/context effects remain unresolved. Evidence: `reports/libeac-proof-22b20c-pairs.json`, matching config, IDA pseudocode, six-seed traces, and the graph.
