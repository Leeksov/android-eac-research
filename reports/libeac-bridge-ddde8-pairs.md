# Bridge `0xDDDE8`: state and exit sets

Sample: Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero.

Six-seed continuous-context traces recorded 264 executions of the state write at `0xDE84C`. Two incoming states were observed: `0xABC3D364782A73D7` wrote `0x2E6487CA86235DB9`, and `0xDDE3D44B110FAF07` wrote `0x7F8FB95A17990BCF`. In those traces the bridge continued through `0xCD7EC: B 0x182018`. These observations are synthetic.

IDA had no function over this bridge. I defined `0xDDDE8..0xDE858`, then restored two instructions at `0xDE62C` that IDA had treated as data. Hex-Rays now covers the state write and terminal indirect call. The input state is loaded from `ctx+0x310` at `0xDDE1C`, and the image delta is loaded from `ctx+0x8`.

For the lower odd state, the comparison with `0xD6B0F980566A4683` forces `v110=v113=v68=v56=0`. Enumerating the remaining Boolean `v74` and `v82` in the parsed 64-bit state and target expressions yields:

| Next state | Exit target | Observed? |
| --- | --- | --- |
| `0xB0AB0` | `0xD2F90` | No |
| `0x2E6487CA86235DB9` | `0xCD7EC` | Yes |
| `0x9F39DE9AD4DA12C3` | `0xCC9B0` | No |

For the higher odd state, the same comparison makes `v56=1`. `v110`, `v113`, `v68`, `v74`, and `v82` remain Boolean. Exhaustive enumeration gives seven conservative paired alternatives:

| Next state | Exit target | Observed? |
| --- | --- | --- |
| `0x29DFF92D69285760` | `0xD0590` | No |
| `0x2E6487CA86235DB9` | `0xD0590` | No |
| `0x7F8FB95A17990BCF` | `0xCD7EC` | Yes |
| `0x7F8FB95A17990BCF` | `0xD0590` | No |
| `0x9F39DE9AD4DA12C3` | `0xD0590` | No |
| `0xDDE3D44B110FAF07` | `0xC8EA8` | No |
| `0xDDE3D44B110FAF07` | `0xD0590` | No |

IDA decodes `0xD2F90` as a restore-for-call gateway, `0xCC9B0` as `B 0x15DF00`, and `0xD0590` as a restore gateway. `0xCD7EC` and `0xC8EA8` were recovered from IDA data items as `B 0x182018` and `B 0xDDDE8`, respectively. The latter is a possible loop back to this bridge under the Boolean abstraction. Its reachability and the bridge's other context effects remain open.

The paired sets are over-approximations for the two observed input states, not complete bridge semantics. They do not establish which opaque Boolean combinations occur in the Android app. Audit files: `reports/libeac-proof-bridge-ddde8-low.json`, `reports/libeac-proof-bridge-ddde8-high.json`, matching configs, the IDA pseudocode, and six standalone synthetic bridge samples.
