# Handler `0xEEBA8`: mixed paired and target-only exits

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero.

IDA decompiled the handler through the state write at `0xEF544` and terminal `BR X0`. `v108` aliases the X20 context pointer. Three known odd literal inputs enter this handler. Comparisons with `0x7ACAD998948811D7` and `0x8D5928D45C47A41B` fix state-bit selectors `v20`, `v54`, and the gating of `v67`. The low state forces `v66=v67=v114=0`; the middle state forces `v67=0` while `v66` and `v114` remain Boolean. The high state allows `v67` and also contains context-dependent terms in its next-state expression. `v65`, `v66`, `v67`, and `v114` are bounded Boolean predicates; only the low bit of byte `v38` is used in the exit slice and is kept correlated with `v70`.

The terminal target expression gives these conservative sets:

| Literal input | Target set | Sampled targets |
| --- | --- | --- |
| `0xB29F7B2EC2B330F5` | `0xC88B4`, `0xC9538` | `0xC88B4` |
| `0x2F5A625631332077` | `0xD49FC`, `0xD727C`, `0xD85BC` | First two |
| `0x7C2FBC3459DF5B4F` | `0xC9ADC`, `0xD49FC`, `0xD77B0` | First two |

For the lower two inputs, the context-dependent `v107` term is zero and the next-state expression also reduces to finite pairs:

| Literal input | Conservative next-state / target pairs |
| --- | --- |
| `0x2F5A625631332077` | `0x4C460` / `0xD49FC`; `0x4F6BC` / `0xD727C` or `0xD85BC` |
| `0x7C2FBC3459DF5B4F` | `0x4C460` / `0xD49FC`; `0x4A122414ECCA1717` / `0xD77B0`; `0xB08DBA622820DBF4` or `0xCD53221D9828DD28` / `0xC9ADC` |

Six-seed synthetic samples are within these sets. All target addresses were checked in IDA's static image as direct branches or `ADR X17` gateways. The high-state next value, other effects, and Android runtime reachability remain unresolved. Evidence: `outputs/libeac-proof-eeba8-targets.json`, `outputs/libeac-proof-eeba8-low-mid-pairs.json`, matching configs, IDA pseudocode, six-seed traces, and the graph.
