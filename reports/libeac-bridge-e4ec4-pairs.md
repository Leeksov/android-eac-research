# Bridge `0xE4EC4`: state and exit sets

Sample: Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero.

The continuous-context trace recorded 198 writes at `0xE6734: STR X9,[X20,#0x310]`. Three different states appeared at the **preceding handler exit**, but an entry-state audit found only two states at the actual bridge start: `0x23060D93A2F7E195` and `0xD3AFFEF6AC109C05`. The third, `0xE7E529AD94812DAD`, was rewritten before this bridge in those paths; it is retained below as a separately analyzed conditional input. IDA already defines the surrounding function `0xE4EC4..0xE6740`, and Hex-Rays covers its state write and terminal `BR X0`.

For `0x23060D93A2F7E195`, comparisons with `0x4DFB3ED657598A8B` and `0x80B2F976E25EC211` force `v298=v256=v249=v111=v168=v243=0`. The remaining `v169` and `v172` are Boolean. Inlining their tail calculations gives three conservative pairs:

| Next state | Exit target | Observed? |
| --- | --- | --- |
| `0x1D80B87926C54EAF` | `0xC9F54` | No |
| `0x4D2793F8277E51FB` | `0xC9A84` | Yes |
| `0x8454DB917E58E9CC` | `0xCBFAC` | No |

Both `0xE7E529AD94812DAD` and `0xD3AFFEF6AC109C05` are odd and above those thresholds, forcing `v298=v256=1`. After inlining the tail, the remaining Boolean variables cancel except `v243`; **each** of these two input states has this conservative paired set:

| Next state | Exit target | Observed? |
| --- | --- | --- |
| `0x3D99B385D75D91F7` | `0xD781C` | Yes |
| `0x7B046B8912B0DC67` | `0xD0AA0` | No |

IDA decodes `0xC9F54` as `B 0x105120` and `0xC9A84` as `B 0xF683C`. The other three target instructions were recovered from IDA data items: `0xCBFAC: B 0x14B810`, `0xD781C: B 0x2CEC14`, and `0xD0AA0: B 0x1DC588`. The unsampled alternatives are possible under the Boolean abstraction, not proven reachable from real app states.

These proofs cover both bridge-entry states observed in continuous traces and one additional tested state. They do not simplify the bridge's other context writes or establish runtime reachability. The distinction between preceding handler exit and actual bridge input is recorded in `reports/libeac-bridge-entry-state-audit.md`. Audit files: `reports/libeac-proof-bridge-e4ec4-low.json`, `reports/libeac-proof-bridge-e4ec4-high.json`, matching configs, the IDA pseudocode, and six standalone synthetic samples per input.
