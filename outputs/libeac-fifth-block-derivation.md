# `libeac.so`: protected block `0x1EBC90..0x1EC10C`

Sample: Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero.

Four exact state-setting predecessors enter through `0xD10D4`. The block writes context slot `+0x310` at `0x1EC108` and exits with `BR X0` at `0x1EC10C`.

The fixed odd input literals and threshold comparisons determine the main selectors in IDA's decompilation. `v15` and `v35` remain Boolean where shown below. The constant terms `0x847F083E90F6CD0A` and `0x7B80F7C16F0932F6` cancel modulo `2^64`, allowing the next-state expression to be reduced together with the target expression. Z3 proves these *paired* transitions; a state and target from different pairs in the same row must not be combined.

| Input state | Possible `(next state, target)` pairs | Unresolved selector |
| --- | --- | --- |
| `0xBF9B29DBAFBA4383` | `(0xA50EDC7C1610E85, 0xC8728)`; `(0xEFCC20BC35905573, 0xD10D4)` | `v35` |
| `0x37FC016DB6AD46F7` | `(0x744B28FAC687227D, 0xCCB14)` | none for this pair |
| `0xEFCC20BC35905573` | `(0x4F5FC, 0xD7B5C)` | none for this pair |
| `0x676F91EE8BD5177B` | `(0x744B28FAC687227D, 0xCE550)`; `(0xEFCC20BC35905573, 0xD10D4)` | `v15` |

The `0xD10D4` target branches back to this same block. In 12 bounded executions per literal with randomized remaining context bytes, one pair from each row was observed: the first pair for rows one and four, and the sole pair for rows two and three. These runs do not establish whether the alternative pairs are reachable from real predecessors.

IDA confirms code at the target addresses. `0xC8728` was initially inside an IDA data item; the recovered instruction is `B 0x3C330`. The block's other memory and register effects still need semantic reduction.
