# `libeac.so`: mixed-depth exits for handler `0x201320`

Sample: Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero.

The two exact predecessor states lie on opposite sides of the comparison at `0x20139C`: `v9 = (state > 0x91AC097F395B07A5)`. `v78` at `0x201860` is Boolean, so `v98=v78&v9` is Boolean and `v106=v98|(state&v9)` controls the final branch.

| Input state | `v9` | Proven target | Next state |
| --- | --- | --- | --- |
| `0xFA8890938DD07949` | 1 | `0xD42DC` | Open: context-dependent term is multiplied by `v98` |
| `0x791E32325E560683` | 0 | `0xD383C` | `0x8295A29FCE8C9556` proven |

For the high odd state, `state&v9=1`; OR with Boolean `v98` fixes `v106=1`. For the low state, `v9=v98=v106=0`. Parser-driven 64-bit Z3 enumeration gives a singleton target for each state and the listed exact low-state next value. The high-state two-seed sample wrote `0x6B120`, but that value is not a universal proof. IDA decodes both targets as restore gateways.

Other context/memory effects and runtime reachability remain open. Audit files: `outputs/libeac-proof-201320-targets.json`, `outputs/libeac-proof-201320-low-pair.json`, and `outputs/libeac-handler-201320-hexrays.c`.
