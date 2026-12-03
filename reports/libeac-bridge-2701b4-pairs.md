# Bridge `0x2701B4`: paired exits

Sample: Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero.

IDA defines `0x2701B4..0x27114C`. Its state write is `0x271110: STR X9,[X20,#0x310]`; the terminal branch is at `0x271148`. Six-seed continuous-context traces recorded twelve writes for each of two actual bridge-entry states. Twelve of the 24 writes were the final state changes before the next recognized handler.

Both odd input states are below `0x78FEAEAF7352AC81`, forcing `v45=v72=v73=0`. The lower `0x31A28AB51D8AC565` is below `0x4BD00F8318ED1FC7`, forcing `v165=0`; the higher `0x5B7E7A1C46AE70FB` forces `v165=1`. The remaining tail selectors are Boolean. Inlining the target and state-write expressions into 64-bit Z3 gives these conservative paired sets:

| Actual bridge-entry state | Next state | Exit target | Observed? |
| --- | --- | --- | --- |
| `0x31A28AB51D8AC565` | `0xAF070` | `0xCDAB0` | No |
| `0x31A28AB51D8AC565` | `0x25ABF096C6E7EF6A` | `0xD2AA8` | No |
| `0x31A28AB51D8AC565` | `0x63761558528A3D56` | `0xCBFAC` | No |
| `0x31A28AB51D8AC565` | `0x93CA34D809A3ACE1` | `0xD85F0` | Yes |
| `0x5B7E7A1C46AE70FB` | `0x45AD0` | `0xD2AA8` | No |
| `0x5B7E7A1C46AE70FB` | `0x45AD0` | `0xD5FB8` | Yes |

IDA decodes `0xCDAB0`, `0xD2AA8`, and `0xD5FB8` as restore-for-call gateways and `0xCBFAC` as `B 0x14B810`. The observed lower-state target `0xD85F0` was recovered from an IDA data item as `B 0x2F64AC`. The higher input's next state is fixed despite its unresolved Boolean target choice. Unsampled alternatives are not proven reachable; other context effects remain open.

Audit files: `reports/libeac-proof-bridge-2701b4-pairs.json`, matching config, IDA pseudocode, six standalone synthetic samples per input, and `reports/libeac-bridge-entry-state-audit.json`.
