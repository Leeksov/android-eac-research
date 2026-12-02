# Handler `0x160F44`: paired exits for four literal inputs

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero.

IDA decompiled the handler through its state write `0x1618B8` and terminal `BR X0`. Four known literal states enter it. Comparisons with `0x30EAE6B9FD8A475B`, `0xBE0E5F4BC9718E7D`, and `0xD8BF742BA39A055B` fix state-bit selectors `v90`, `v91`, and `v52` for each input. `v22`, `v69`, `v66`, and `v75` are Boolean products/conjunctions, bounded as such. `v24=v22|v91` reduces to one for the two inputs above the second threshold and zero for the other two. Inlining the tail target and next-state expressions gives these conservative paired sets:

| Literal input | Conservative next-state / target pairs | Six-seed observation |
| --- | --- | --- |
| `0xF416BEBC6B797E3B` | `0xA6BB251323E1292B` / `0xD19D4` | Same |
| `0x1E7B4D738CDE80DB` | `0xF37CE7B377D22215` / `0xD05E0` or `0xD5918` | `0xD5918` |
| `0xC1FAF181BACBCC35` | `0x5DF1CA7784B08DE3` or `0xBDF4C2AEEB3E4033` / `0xD4EBC` | Second state |
| `0x665544511CB912C9` | `0xCF8D4` / `0xD70EC`; or `0xC1FAF181BACBCC35` / `0xCCB78` | First pair |

The unsampled `0x665544511CB912C9` alternative writes a state that is itself another identified literal input to this handler. It is permitted by the Boolean abstraction, not proven reachable from an Android run. IDA bytes at all six targets were inspected. The proof covers exit pairs for these four states, not all context/memory effects or runtime policy. Evidence: `outputs/libeac-proof-160f44-pairs.json`, matching config, IDA pseudocode, six-seed traces, and the state-transition graph.
