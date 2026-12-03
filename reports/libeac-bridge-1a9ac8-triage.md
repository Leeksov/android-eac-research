# Bridge `0x1A9AC8`: entry-state triage

Sample: Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero.

The continuous-context trace reached state write `0x1ABABC` 84 times. I followed its branch chain to `0x1A9AC8`, defined that function in IDA through `0x1ABAD4`, and exported its 1,590-line Hex-Rays pseudocode. The state write uses an alias of the saved-context pointer (`*(_QWORD *)(v500+784)`), which is why a simple `v0[98]` text search missed it.

The previous recognized handler exited with three different states before this write: `0xEA332789123694C3`, `0xA3E86EBCB1E01FEA`, and `0x8AF57ACC31BEA2B7`. An entry-state replay found only **two actual states at `0x1A9AC8`**:

| Actual bridge-entry state | State written at `0x1ABABC` | Standalone synthetic exit target | IDA target |
| --- | --- | --- | --- |
| `0xEA332789123694C3` | `0xE556DFD8F734C969` | `0xCDE94` | `B 0x188A48` |
| `0x8AF57ACC31BEA2B7` | `0xB4A50` | `0xD55EC` | Restore-for-call gateway |

The preceding-handler value `0xA3E86EBCB1E01FEA` is rewritten before this bridge. In one synthetic path, writes at `0xDB5F0` and twice at `0x2575D8` change it through `0xC9961BCCD3F955C1` and `0x77A8A3F3CE3AF91B` to the actual bridge-entry state `0xEA332789123694C3`. Calling this bridge standalone with `0xA3E86EBCB1E01FEA` produced a different output; that comparison uses a different **input state** and does not isolate an effect of any other context field.

The entry-state distinction above remains necessary. A later parser-driven proof gives a conservative six-address **target-only** set for both actual entry states; see `reports/libeac-bridge-1a9ac8-targets.md`. The next-state set and other context effects remain open. The trace evidence is in `reports/libeac-bridge-entry-state-audit.json`; standalone samples and IDA pseudocode are retained separately.
