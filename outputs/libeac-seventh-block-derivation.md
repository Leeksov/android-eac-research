# `libeac.so`: protected block `0x21600C..0x2166D8`

Sample: Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero.

Four exact state-setting predecessors enter through `0xD216C`. The block writes context slot `+0x310` at `0x2166D4` and exits with `BR X0` at `0x2166D8`. Comparisons against `0x2CF3F2D01828889B`, `0x3CB267A1098CEA47`, and `0x68856B77CF1F617B` force the principal selectors for each odd input state. Z3 proves the following *paired* transition sets under `context+0x8=-0xB62`:

| Input state | Possible `(next state, target)` pairs | Unresolved selector |
| --- | --- | --- |
| `0x4798B9770268512F` | `(0x4DFE4, 0xCA7D0)`; `(0x125A59781306942B, 0xC99F0)` | `v32` |
| `0x29CCE08415A4F547` | `(0x4CCD8, 0xCB7D0)`; `(0x4CCD8, 0xD67F0)` | `v44` |
| `0x34428EC640AF8CBD` | `(0x4DEC0, 0xCFBCC)` | none for this pair |
| `0x9EAF7D24B449C2A5` | `(0x4C100, 0xCAE04)`; `(0x4C100, 0xD3E04)` | `v17` |

Z3 returned `unsat` for any pair outside each row's set. In 12 bounded executions per literal with randomized remaining context bytes, the first pair in each row was observed. These runs do not establish reachability of the alternative pairs from real predecessors.

IDA marks six of the seven target addresses as code. `0xC99F0` remains undefined in IDA but its bytes decode as `B 0xF5E80`; because that alternative has not been observed on an entry-derived trace, it has not been reclassified. The block's other memory/register effects remain unresolved.
