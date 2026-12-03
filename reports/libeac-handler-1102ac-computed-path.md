# Handler `0x1102AC`: literal and computed-state exits

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero.

The bounded offline call of returned interface-table method `+0x10` reaches this handler after `0x1324AC`. Its IDA-decompiled tail writes `ctx+0x310` at `0x111330` and exits through `BR X0` at `0x11136C`. The target expression depends on `ctx+0x8` and Boolean selectors `v66`, `v142`, and `v140`. State comparisons fix `v142/v140` for the three inputs below; for the first two, the next-state expression also reduces to finite pairs.

| Input state | Proof depth | Conservative next-state / target set | Offline observation |
| --- | --- | --- | --- |
| `0x96D5E9B54CCDF4F9` (identified literal) | Paired | `0xE4F2CA5DD0B8BAAB` / `0xCA430` | Same |
| `0x602CDD361053F5DF` (computed) | Paired | `0x36128` / `0xD5F20`; or `0xE4F2CA5DD0B8BAAB` / `0xCA430` | Second pair |
| `0xE4F2CA5DD0B8BAAB` (computed) | Target only | `0xCAA70` | Same target; sampled next state `0` is not proven |

The last state's next-value expression retains a context-derived 128-bit load, so the target-only result is intentional. The two computed inputs are recorded separately from the 1,137 identified literal-thunk inputs; only the literal proof is included in the main coverage ledger. The alternatives are conservative Boolean outcomes, not proven Android/EOS runtime paths. IDA bytes were checked at all targets. Machine-readable evidence: `reports/libeac-proof-1102ac-literal-pair.json`, `reports/libeac-computed-1102ac-pair.json`, `reports/libeac-computed-1102ac-high-target.json`, their configs, and `reports/libeac-eos-table-method-10-synthetic-probe.json`.
