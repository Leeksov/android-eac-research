# Bridge `0x1B3A08`: state and exit sets

Sample: Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero.

Six-seed continuous-context traces recorded 192 changed-input links through `0x1B4784: STR X9,[X20,#0x310]`. The surrounding IDA function `0x1B3A08..0x1B47C4` reads its input state from the same slot and exits through `BR X0`. Three states appeared at the **preceding handler exit**, but an entry-state audit found only `0x25704D6BA4BBFCC7` and `0x515D38E151BFAFA9` at the actual bridge start. The third, `0xCA27BAEE42910FFF`, was rewritten before this bridge in those paths; it is retained below as a separately analyzed conditional input.

I parsed the Hex-Rays state write and terminal target into 64-bit Z3. The tail uses Boolean selectors `v141`, `v166`, `v135`, `v114`, `v177`, `v118`, and `v124`; the relation `v135=v166&gate` is preserved in the enumeration. For the lower state `0x25704D6BA4BBFCC7`, comparison with `0x44D16C4599CB3D37` forces `v114=v177=v118=v124=0`, leaving four conservative pairs:

| Next state | Exit target | Observed? |
| --- | --- | --- |
| `0x286BA0D787C7B5FF` | `0xD4258` | No |
| `0x515D38E151BFAFA9` | `0xCF294` | No |
| `0xCA27BAEE42910FFF` | `0xD1E04` | No |
| `0xD6FB682DB2FF4D41` | `0xD0E00` | Yes |

For `0x515D38E151BFAFA9` and `0xCA27BAEE42910FFF`, the same comparison forces `v114=1`; each state has the same eight-pair conservative set:

| Next state | Exit target |
| --- | --- |
| `0x12043A3242D3DFD5` | `0xCC7C8` or `0xD69B8` |
| `0x286BA0D787C7B5FF` | `0xD69B8` |
| `0x407C125813E67D63` | `0xCA418` or `0xD69B8` |
| `0x515D38E151BFAFA9` | `0xD69B8` |
| `0xCA27BAEE42910FFF` | `0xD69B8` |
| `0xD6FB682DB2FF4D41` | `0xD69B8` |

Both higher-state **standalone** synthetic samples chose `(0x407C125813E67D63,0xCA418)`. IDA decodes `0xD69B8` as a restore gateway. Other target branches lead to recognized code, including `0xCF294: B 0x1B3A08` (a possible bridge loop) and `0xCA418: B 0x10F7C0`. The observed low-state target `0xD0E00` was recovered from an IDA data item as `B 0x1E33B8`.

These conservative paired sets cover both bridge-entry states observed in continuous traces and one additional tested state. The unsampled alternatives are not proven reachable, and the bridge's other context effects remain open. The distinction between preceding handler exit and actual bridge input is recorded in `reports/libeac-bridge-entry-state-audit.md`. Audit files: `reports/libeac-proof-bridge-1b3a08-pairs.json`, matching config, IDA pseudocode, and six standalone synthetic samples per input.
