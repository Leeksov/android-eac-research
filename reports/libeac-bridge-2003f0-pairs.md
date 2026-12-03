# Bridge `0x2003F0`: paired exits

Sample: Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero.

IDA defines `0x2003F0..0x2012D8`, entered through `0xD1934: B 0x2003F0`. Its state write is `0x2012CC: STR X8,[X20,#0x310]`; the terminal branch is at `0x2012D4`. Six-seed continuous-context traces found two actual bridge-entry states and ten writes changing the next recognized handler's input.

The lower odd state `0x2DF977CE9F9308C9` is below `0xD00977A70A8A95F3`, forcing `v119=v177=v103=0`. The higher odd state `0xDF4D825A02828E89` forces `v119=v177=1`; `v103` remains Boolean. Inlining the tail target and next-state expressions into 64-bit Z3 gives these conservative paired sets:

| Actual bridge-entry state | Next state | Exit target | Observed in any synthetic context? |
| --- | --- | --- | --- |
| `0x2DF977CE9F9308C9` | `0x43B4790B1198EACD` | `0xC9198` | No |
| `0x2DF977CE9F9308C9` | `0x895B87787D553AA7` | `0xC9198` | Standalone sample |
| `0x2DF977CE9F9308C9` | `0x9F39DE9AD4DA12C3` | `0xCC9B0` | No |
| `0x2DF977CE9F9308C9` | `0xC9192AA776C6AFB3` | `0xD3818` | Continuous-context trace |
| `0x2DF977CE9F9308C9` | `0xF1314017EF931DFF` | `0xD0F48` | No |
| `0xDF4D825A02828E89` | `0x494BCFD4F9A5C08B` | `0xD3818` | Yes |
| `0xDF4D825A02828E89` | `0xB8FCF1AAC6E921AF` | `0xD1934` | No |

IDA decodes all listed targets as direct branches into protected code. `0xD1934` returns to this bridge, giving an unresolved loop alternative. The lower state's different standalone and continuous-context results both lie inside the derived paired set. Other memory/context effects and Android runtime reachability remain open.

Audit files: `reports/libeac-proof-bridge-2003f0-pairs.json`, matching config, IDA pseudocode, six standalone synthetic samples per input, and `reports/libeac-bridge-entry-state-audit.json`.
