# `libeac.so`: paired transitions for handler `0x1CB868`

Sample: Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero.

One exact state-setting predecessor enters this handler with literal `0x4CF551EA40E53E8D`. It writes `context+0x310` at `0x1CCBF8` and exits with `BR X0` at `0x1CCC00`. The literal is below `0x539DC4CA41C5D1CF` and `0xB70D32C9A8D2157B`, forcing the relevant `v197`, `v242`, `v247`, and `v195` selectors to zero.

The exit and next-state expressions were parsed into 64-bit Z3; five unique locals were inlined for the exit and three for the next state. The remaining information is bit 0 of saved `v235` and Boolean predicate `v188`. Treating them independently yields a conservative *paired* set:

| Next state | Target | Observation |
| --- | --- | --- |
| `0x41788` | `0xD3FBC` | Seen in one synthetic-context run. |
| `0x939B055220A7F527` | `0xD57F8` | Seen in one synthetic-context run. |
| `0xC40E9DE62B0DEE51` | `0xD7998` | Not observed. |

The predicate `v188` depends on the full saved value whose low bit is also used, so some Boolean combinations may be correlated. The set includes every combination and does not claim all three pairs are runtime reachable.

IDA marks `0xD3FBC` as code. The sampled `0xD57F8` was recovered from an overlapping data item as `B 0x2888EC` after a bounded trace reached it. The unsampled `0xD7998` remains undefined in IDA, though its bytes decode as `B 0x2D3970`. Other memory/register effects and runtime policy remain unresolved.
