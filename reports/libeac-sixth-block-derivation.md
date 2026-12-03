# `libeac.so`: protected block `0x23FA04..0x23FFCC`

Sample: Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero.

Four exact state-setting predecessors enter through `0xD3728`. The block writes context slot `+0x310` at `0x23FFC8` and exits with `BR X0` at `0x23FFCC`.

The fixed odd input literals and comparisons with `0x47494BCDD3609A1D`, `0x5D6C7EAB1CBC0EE3`, and `0x90A72322BB6829F5` determine the main selectors. The second row retains Boolean `v37`; the first retains `v45`. Z3 proves the following *paired* transitions using `context+0x8=-0xB62`:

| Input state | Possible `(next state, target)` pairs | Unresolved selector |
| --- | --- | --- |
| `0x4C06A245A4B05F9F` | `(0xB4BC0, 0xCAC20)`; `(0xB4BC0, 0xD173C)` | `v45` |
| `0x90940429AFEE6883` | `(0xD1DA4, 0xC8CA8)`; `(0xEDC5404283464099, 0xCB5F0)` | `v37` |
| `0xC6793F042239B9A3` | `(0x4E1A0, 0xCAC20)` | none for this pair |
| `0x0C54A0CBF39EDE8B` | `(0x4031FE71AD28CACC, 0xD2510)` | none for this pair |

The last literal has a leading zero nibble and is below all three thresholds. Z3 returned `unsat` for any pair outside each row's set. In 12 bounded executions per literal with randomized remaining context bytes, the sampled pairs were `(0xB4BC0,0xD173C)`, `(0xD1DA4,0xC8CA8)`, `(0x4E1A0,0xCAC20)`, and `(0x4031FE71AD28CACC,0xD2510)` respectively. IDA confirms code at all five target addresses. Reachability of the alternative pairs and the block's other memory/register effects remain unresolved.
