# Bridge `0x218914`: conservative paired exits with two unresolved invalid targets

Sample: Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero.

IDA had no function over the branch from `0xD231C`. I defined `0x218914..0x2193F8` and decompiled the state write at `0x2193EC: STR X8,[X20,#0x310]` and terminal `BR X0`. Six-seed continuous-context traces recorded twelve writes, all from actual bridge-entry state `0x216AE1E042F2B129`, changing the next recognized handler's input to `0xD50A550BF7935C0F`.

This input is below `0x70CEC8D8B9D71A47` and `0xB38C400D0BF86E6D`, forcing `v95=v36=v44=v48=v60=0`. With `ctx+0x8=-0xB62`, inlining the tail state and target expressions leaves Boolean selectors `v32` and `v56`. Exhaustive 64-bit Z3 enumeration gives a conservative paired set:

| Next state | Target | Image status | Six-seed observation? |
| --- | --- | --- | --- |
| `0xAF070` | `0xCC680` | Restore-for-call gateway | No |
| `0xD50A550BF7935C0F` | `0xCE778` | `B 0x193C00` | Yes |
| `0xEB729546190FFBDD` | `0x50DA01BD` | Outside mapped ELF, unaligned | No |
| `0xEB729546190FFBDD` | `0x50DA22B5` | Outside mapped ELF, unaligned | No |

The two outside-image addresses arise when the abstract Boolean `v56=1`. This **suggests** the corresponding opaque condition may be infeasible on a valid execution path, but no proof of infeasibility is available. The safe over-approximation therefore retains them; it is not a complete list of valid executable successors. IDA initially classified the observed target `0xCE778` as data; its bytes were restored as `B 0x193C00`.

Other memory/context effects and Android runtime reachability remain open. Audit files: `reports/libeac-proof-bridge-218914-pairs.json`, matching config, IDA pseudocode, six standalone synthetic samples, and `reports/libeac-bridge-entry-state-audit.json`.
