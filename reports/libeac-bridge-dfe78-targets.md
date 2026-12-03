# Bridge `0xDFE78`: target sets for two entry states

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero.

IDA decompiled `0xDFE78..0xE4EC4` (4,654 pseudocode lines). The bridge writes `ctx+0x310` at `0xE4EB4` and ends in `BR X0` at `0xE4EC0`. Continuous synthetic traces recorded 96 writes, six of which changed the next recognized handler's input. Six additional bridge entries were stopped before this write by the bounded instruction limit. Two actual entry states occur in the audit.

The state threshold at `0xDFF78` fixes `v1610=0` for `0x648FC7947108BEC1` and `v1610=1` for `0xF4FB47BDA3D75EFB`. Since both states are odd, `v1559 = state & v1610` is respectively zero and one. For the lower state, `v1594=0` and `v1604=0`; for the higher state, those two values remain Boolean. The remaining selectors `v1248`, `v1572`, `v1611` are Boolean by their source expressions. Inlining the tail expression and exhaustively enumerating the remaining Booleans with `ctx+0x8=-0xB62` gives these conservative targets:

| Actual bridge-entry state | Target set | Six-seed sampled target | Sampled next state (not proven) |
| --- | --- | --- | --- |
| `0x648FC7947108BEC1` | `0xD1BC0`, `0xD2AA8`, `0xD36AC`, `0xD5460` | `0xD1BC0` | `0xFBA833C536F3C24D` |
| `0xF4FB47BDA3D75EFB` | `0xC94D4`, `0xCF638`, `0xD2AA8`, `0xD84B4` | `0xCF638` | `0xFFC24FABD6D0DA09` |

IDA bytes decode five destinations as direct branches and two (`0xD2AA8`, `0xD84B4`) as `ADR X17` gateways. The sets are conservative: not every Boolean combination is proven reachable. No universal next-state or other-effect proof is claimed. Evidence: `reports/libeac-proof-bridge-dfe78-targets.json`, its config, IDA pseudocode, standalone samples, and the continuous bridge audit.
