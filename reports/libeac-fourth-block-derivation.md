# `libeac.so`: protected block `0x6178C..0x61DB0`

Sample: Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero.

Four exact state-setting predecessors enter through `0xC9AD0`. The block writes context slot `+0x310` at `0x61DAC` and exits with `BR X0` at `0x61DB0`.

For each fixed odd input state, comparisons with `0x66DA254D835CCB1D`, `0x855903F4C0BA09DB`, and `0x9B196FB775847F7F` force the selectors that control both the next-state expression and most of the exit expression. Z3 proves the following next states and conservative target sets using `context+0x8=-0xB62`:

| Input state | Next state | Proven target set | Sampled target |
| --- | --- | --- | --- |
| `0x56F1D47DEC4C944F` | `0x4C460` | `0xD3134`, `0xD6488` | `0xD3134` |
| `0x8824EBEBBECD297F` | `0xC893C` | `0xD0AD4` | `0xD0AD4` |
| `0xA126E141B92C953F` | `0x61290` | `0xD6488` | `0xD6488` |
| `0x8169C52E50F20601` | `0x61290` | `0xCC06C`, `0xD5AAC` | `0xCC06C` |

The first row retains Boolean selector `v37`; the last retains `v23`. Z3 returned `unsat` for any next-state mismatch or target outside the listed set under the corresponding literal. Bounded execution from the block with randomized remaining context bytes reproduced the sampled target in 12 runs per state and the listed next state. IDA confirms code at all five target addresses. Reachability of the alternative targets and the block's other memory/register effects remain unresolved.
