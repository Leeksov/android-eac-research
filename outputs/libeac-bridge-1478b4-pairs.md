# Bridge `0x1478B4`: paired exits through `BR X1`

Sample: Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero.

IDA defines `0x1478B4..0x1489D4`. Its state write is `0x1489C8: STR X8,[X3,#0x310]`; the terminal instruction is **`BR X1`** at `0x1489D0`. Six-seed continuous-context traces recorded twelve writes from two actual bridge-entry states; six were the final state changes before the next recognized handler.

Both odd input states are below `0xD0AC5A47E15BEC61`, forcing Hex-Rays selectors `v210=v184=0`. The lower `0x10C512B52A278AE9` is below `0x552888958F9DD23D`, forcing `v227=0`; the higher `0x94E4296284A4D207` forces `v227=1`. Inlining `v207` and enumerating remaining Boolean selectors in 64-bit Z3 gives:

| Actual bridge-entry state | Next state | `BR X1` target | Observed? |
| --- | --- | --- | --- |
| `0x10C512B52A278AE9` | `0xA570657BF72E7F9F` | `0xCF390` | Yes |
| `0x10C512B52A278AE9` | `0xA570657BF72E7F9F` | `0xD38A8` | No |
| `0x10C512B52A278AE9` | `0xA570657BF72E7F9F` | `0xD6EE8` | No |
| `0x94E4296284A4D207` | `0xA570657BF72E7F9F` | `0xD6EE8` | No |
| `0x94E4296284A4D207` | `0xA570657BF72E7F9F` | `0xD7390` | Yes |

The next state is fixed for both inputs despite unresolved target choices. IDA decodes `0xCF390` as `B 0x1B5BF0` and the other three targets as restore gateways. Unsampled alternatives are conservative and not proven reachable; other context effects remain open.

Audit files: `outputs/libeac-proof-bridge-1478b4-pairs.json`, matching config, IDA pseudocode, six standalone synthetic samples per input, and `outputs/libeac-bridge-entry-state-audit.json`.
