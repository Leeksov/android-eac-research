# Bridge `0x216800`: target sets for four entry states

Sample: Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero.

A direct branch from `0xD229C` enters `0x216800`; IDA had no function over it. I defined `0x216800..0x2188A8` and decompiled the state write at `0x21889C: STR X8,[X7,#0x310]` and terminal `BR X0`. Six-seed continuous-context traces recorded 26 writes from four actual bridge-entry states; seventeen were final changes to the next recognized handler's input.

Comparisons with `0x8346137B00959D05`, `0xAF9358A6E4555A89`, and `0xC3B664A37F6C66B1` fix the state-bit selectors `v516`, `v509`, and `v519` separately for the four odd inputs. Inlining the tail target expression with `ctx+0x8=-0xB62` leaves two conservative addresses per input:

| Actual bridge-entry state | Proven target set | Sampled target | Sampled next state (not proven) |
| --- | --- | --- | --- |
| `0x236655B3971B938B` | `0xD3404`, `0xD6E74` | `0xD3404` | `0x10CCDD7A72B3859F` |
| `0x8B12325BBFD03D25` | `0xC9CCC`, `0xD5B48` | `0xC9CCC` | `0x3F2342B3A5D3F6C3` |
| `0xBC5259F60EDDD0F5` | `0xD548C`, `0xD5C8C` | `0xD5C8C` | `0xA8CA27E40B36215F` |
| `0xDF18804618089355` | `0xCE2A8`, `0xD7FF0` | `0xD7FF0` | `0xB4AA0` |

IDA decodes the target addresses as direct branches or restore-for-call gateways. It initially classified `0xD3404`, `0xD6E74`, and `0xC9CCC` as data; they were restored as `B 0x2372F0`, `B 0x2BDAB0`, and `B 0xFAFDC`. The state-write expression still contains context-derived values, so no complete paired state/target sets are claimed. Unsampled alternatives and other bridge effects remain open.

Audit files: `outputs/libeac-proof-bridge-216800-targets.json`, its config, IDA pseudocode, six standalone synthetic samples per input, and `outputs/libeac-bridge-entry-state-audit.json`.
