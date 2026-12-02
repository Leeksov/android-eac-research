# `libeac.so`: paired exits for handler `0x2C463C`

Sample: Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero.

Two exact predecessor states lie on opposite sides of the comparison at `0x2C4B7C`, `v58 = (v72 | (unsigned int)state) & (state > 0x8BF8658F196CF837)`. For the high odd state, `v58=1`; for the low state, `v58=0`. The other exit selector is `v43 = (state > 0xC7C41F0BBBE2E395) && v21`, so it is Boolean for the high state and zero for the low. Inlining the unique `v66` and `v68` assignments in the parsed 64-bit exit/state expressions gives:

| Input state | Next state | Exit target | Observed in two-seed sample? |
| --- | --- | --- | --- |
| `0xEA6FDCE5F256D183` | `0x7E81C` | `0xD20E8` | Yes |
| `0xEA6FDCE5F256D183` | `0xA66CE65FFCC83C52` | `0xC833C` | No |
| `0x318DEF34BAEEE39B` | `0x7D0F198F45602A3A` | `0xCF37C` | Yes |

All three target addresses decode as code in IDA: `0xD20E8` is a restore-for-call gateway, `0xC833C` restores context, and `0xCF37C` is a restore gateway. The high-state alternative is conservative and not proven reachable. Other context/memory effects remain open.

Audit files: `outputs/libeac-proof-2c463c-pairs.json`, `outputs/libeac-proof-2c463c-config.json`, and `outputs/libeac-handler-2c463c-hexrays.c`.
