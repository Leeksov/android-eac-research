# Bridge `0x1A9AC8`: target set for actual entry states

Sample: Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero.

An entry-state audit found two states at the actual start of bridge `0x1A9AC8`: `0xEA332789123694C3` and `0x8AF57ACC31BEA2B7`. Its state write at `0x1ABABC` uses a context-pointer alias (`v500+784`), and its terminal target is `v507+876878` in Hex-Rays.

I inlined twelve uniquely assigned tail locals into that target expression. At the exit, `v548=ctx[0x8]=-0xB62`; `v535`, `v531`, `v528`, `v530`, `v460`, `v427`, and `v481` are Boolean. Exhaustive 64-bit Z3 enumeration gives the same conservative target set for **each** of the two actual entry states:

| Target | IDA classification | Standalone six-seed observation |
| --- | --- | --- |
| `0xC9ED8` | `B 0x102010` | No |
| `0xCDE94` | `B 0x188A48` | Yes for `0xEA332789123694C3` |
| `0xCF6CC` | Restore-for-call gateway | No |
| `0xD0718` | Restore-for-call gateway | No |
| `0xD55EC` | Restore-for-call gateway | Yes for `0x8AF57ACC31BEA2B7` |
| `0xD649C` | `B 0x2A8570` | No |

The next-state write remains context-dependent under some Boolean combinations, so no complete paired state/target set is claimed. The unsampled targets are conservative alternatives, not proven reachable. A third state seen at a preceding handler exit was rewritten **before** this bridge and is not included as an actual bridge-entry input; see `reports/libeac-bridge-entry-state-audit.md` and `reports/libeac-bridge-1a9ac8-triage.md`.

Audit files: `reports/libeac-proof-bridge-1a9ac8-targets.json`, its config, `reports/libeac-bridge-1a9ac8-hexrays.c`, and six standalone synthetic samples per tested state.
