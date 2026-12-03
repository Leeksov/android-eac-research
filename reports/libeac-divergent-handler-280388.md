# `libeac.so`: divergent handler `0x280388..0x280960`

Sample: Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero.

Three exact state-setting predecessors enter through a common direct branch. The handler writes `context+0x310` at `0x280958` and exits with `BR X0` at `0x280960`. Its exit expression has selector priority `w=(v32&v31)`, then `v44`, then `v43`. The same selectors govern the next-state expression. With `context+0x8=-0xB62`, Z3 proves the following conservative *paired* sets:

| Input state | Possible `(next state, target)` pairs |
| --- | --- |
| `0x12605EA5828093A9` | `(0x95470, 0xCF8EC)`; `(0x32763AA2CDED5B8D, 0xD4EBC)` |
| `0xC88884122910B0ED` | `(0xC9D83A77699935AC, 0xCF8EC)`; `(0x32763AA2CDED5B8D, 0xD4EBC)`; `(0xF8E0267493D46471, 0xCE090)`; `(0x4DEC8, 0xD4628)` |
| `0x49454110EF046F0D` | `(0x4924F574A38577CC, 0xCF8EC)`; `(0x32763AA2CDED5B8D, 0xD4EBC)`; `(0xF8E0267493D46471, 0xCE090)` |

Z3 returned `unsat` for any pair outside each row's set under the threshold-forced selector constraints. Two synthetic-context samples per input selected the first listed pair for row one, the third and fourth pairs for row two, and the third pair for row three. These observations do not prove which other pairs are reachable from real predecessors.

IDA marks `0xCE090` as code after recovery from an overlapping data item. A bounded trace selected it, and its instruction is `B 0x18E07C`. The handler's other memory/register effects remain unresolved.
