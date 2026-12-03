# Bridge `0x11470C`: paired exits

Sample: Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero.

IDA defines `0x11470C..0x1169E8`. Its state write is `0x1169D8: STR X8,[X2,#0x310]`; the terminal branch is at `0x1169E4`. Six-seed continuous-context traces recorded six writes, all from actual bridge-entry state `0xC08C9F58111AFC73`, changing the next recognized handler's input to `0xCA1DF97017470257`.

This odd input exceeds `0x7E91C9CBDC49A49F`, forcing the state-bit selector `v320=1`. The repeated equality used in `v411` is the same conjunction assigned to Boolean `v410`; the proof preserves that correlation. Inlining the tail target and next-state expressions into 64-bit Z3 gives four conservative pairs:

| Next state | Exit target | IDA classification | Six-seed observation? |
| --- | --- | --- | --- |
| `0x2C1EC87F3B0F77FD` | `0xD295C` | `B 0x226244` | No |
| `0x78BEF2002B0E7981` | `0xCA5EC` | `B 0x11470C` (bridge loop) | No |
| `0xC85B59488898949B` | `0xCB5FC` | `B 0x136CD8` | No |
| `0xCA1DF97017470257` | `0xD20DC` | `B 0x213DD0` | Yes |

The unsampled loop and other alternatives are possible under the Boolean abstraction, not proven reachable from real app states. The bridge's other memory/context effects remain open. Audit files: `reports/libeac-proof-bridge-11470c-pairs.json`, matching config, IDA pseudocode, six standalone synthetic samples, and `reports/libeac-bridge-entry-state-audit.json`.
