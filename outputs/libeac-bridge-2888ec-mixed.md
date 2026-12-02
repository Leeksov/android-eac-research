# Bridge `0x2888EC`: mixed-depth exit sets

Sample: Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero.

Six-seed continuous-context traces recorded 146 writes at `0x289358: STR X8,[X20,#0x310]`; 100 changed the input state of the next recognized handler. IDA defines the surrounding function `0x2888EC..0x289364`. Four incoming state values were observed.

The odd state `0x06723834018E84B5` is below the comparisons at `0x1490008C0C70822D`, `0x43CE811210AC9F8D`, and `0xB540C9A703534F97`. This fixes `v109=v39=v74=v72=v79=0`. Parser-driven 64-bit Z3 enumeration gives a conservative **target-only** set `{0xCB0D8, 0xCEA4C, 0xD2768}`; the six standalone samples selected `0xCEA4C` and wrote `0xFD44280F7295D3E7`. A context-derived `v88` remains in the next-state expression for some selector combinations, so that sampled state is not promoted to a universal pair.

For the other three odd input states, `v109=1` cancels the context-derived term. The remaining threshold results and Boolean selectors give these conservative **paired** sets:

| Input state | Next state | Exit target | Observed? |
| --- | --- | --- | --- |
| `0x3731804523978299` | `0xAF070` | `0xCE7DC` | No |
| `0x3731804523978299` | `0xC21A5AE65BA04585` | `0xCB0D8` | Yes |
| `0x939B055220A7F527` | `0x58CFE59E468667FD` | `0xC9F54` | No |
| `0x939B055220A7F527` | `0xA6F7696D03E93C7F` | `0xCA204` | Yes |
| `0xCF98067B56E26AC5` | `0x5B78AD7E770A9A3D` | `0xD82C4` | Yes |
| `0xCF98067B56E26AC5` | `0x8FDDBA1FB4623A05` | `0xCF614` | No |

IDA decodes the target addresses as direct branches or restore-for-call gateways. It initially classified `0xD82C4` and `0xCF614` as data; they were restored as `B 0x2EDD30` and `B 0x1B8400`. The unsampled alternatives are not proven reachable. Other context/memory effects remain open.

Audit files: `outputs/libeac-proof-bridge-2888ec-targets.json`, `outputs/libeac-proof-bridge-2888ec-high-pairs.json`, matching configs, IDA pseudocode, and six standalone synthetic samples per input.
