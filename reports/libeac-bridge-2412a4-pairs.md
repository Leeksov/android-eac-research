# Bridge `0x2412A4`: paired exits

Sample: Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero.

IDA defines `0x2412A4..0x2423E0`; it writes the context state at `0x2423D4: STR X8,[X20,#0x310]` and exits through `BR X0`. Six-seed continuous-context traces recorded 186 writes from two actual bridge-entry states. Only twelve were the final state changes before the next recognized handler; later bridge code rewrote the state in the other paths.

The lower odd state `0x9FDAA9F6131CCB9F` is below `0xA08878DAD3EBBB99`, forcing `v166=v152=0`; both input states are above `0x658C51BBEA7A60E5`, forcing `v100=1`. For the higher odd state `0xE7E529AD94812DAD`, `v166=1`. I inlined the tail selector ladder for both the target and the state assignment through the context-pointer alias `*(_QWORD *)(v0+784)`. Exhaustive 64-bit Z3 enumeration gives:

| Actual bridge-entry state | Next state | Exit target | Observed? |
| --- | --- | --- | --- |
| `0x9FDAA9F6131CCB9F` | `0x8D050225A09BF6CD` | `0xC9EAC` | No |
| `0x9FDAA9F6131CCB9F` | `0x9837805A83764A5E` | `0xD7A2C` | No |
| `0x9FDAA9F6131CCB9F` | `0xA50F065997B03C27` | `0xD0AF4` | No |
| `0x9FDAA9F6131CCB9F` | `0xD76A736A979B7C99` | `0xD13EC` | Yes |
| `0xE7E529AD94812DAD` | `0xAF070` | `0xCEC8C` | No |
| `0xE7E529AD94812DAD` | `0xAF070` | `0xD7A2C` | No |
| `0xE7E529AD94812DAD` | `0xD3AFFEF6AC109C05` | `0xC9084` | Yes |

IDA decodes the target addresses as direct branches or restore-for-call gateways. It initially classified three alternatives as data; they were restored as `0xD0AF4: B 0x1DD8AC`, `0xD13EC: B 0x1F09D8`, and `0xC9084: B 0xE4EC4`. The last observed target enters another bridge, explaining why the state may change again before a recognized handler.

These are conservative paired alternatives for the two actual observed bridge inputs. Unsampled alternatives are not proven reachable, and other memory/context effects remain open. Audit files: `reports/libeac-proof-bridge-2412a4-pairs.json`, matching config, IDA pseudocode, and six standalone synthetic samples per input.
