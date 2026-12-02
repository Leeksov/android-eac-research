# Handler `0x1324AC`: paired exits, including the interface-table path

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero.

The returned EAC interface table has a pointer at `+0x10` to `0x4B57C`. IDA bytes show `B 0xCD708`; the latter enters the common save gateway and continues to exact state thunk `0x60248`. That thunk sets `ctx+0x310=0x9B3EACD6A9077D3B` and branches through `0xCB4A0` to handler `0x1324AC`. This is a static path **if** the table method is called; no EOS runtime invocation is established.

IDA decompiled the handler through its state write at `0x133120` and terminal `BR X0`. For the three known odd literal inputs, state thresholds `0x647FA8F51D8E5759` and `0xB2BC1DCBADC64577` fix selectors `v90` and `v128`; `v84` remains Boolean only for the highest state. `v54` and `v126` are Boolean by their source expressions. Inlining the tail next-state expression into 64-bit bitvectors yields these conservative pairs:

| Literal input | Next state | Exit target |
| --- | --- | --- |
| `0xD902FADB698344E7` | `0x602CDD361053F5DF` or `0xE4F2CA5DD0B8BAAB` | `0xCA430` |
| **`0x9B3EACD6A9077D3B` (table `+0x10`)** | **`0xFFFFFFFFFFFFFFD0`** | **`0xC833C`** |
| `0x44380E1291E0ACAB` | `0x4C6F8` / `0xD0F08`; or `0x96D5E9B54CCDF4F9` or `0xE4F2CA5DD0B8BAAB` / `0xCA430` |

All six-seed standalone samples are inside these sets; the table-method input has a single pair even under the Boolean overapproximation. `0xC833C` is the restore-for-call continuation; the other targets were checked against IDA bytes. Effects on other context fields and subsequent caller behavior remain open. Evidence: `outputs/libeac-proof-1324ac-pairs.json`, matching config, IDA pseudocode, six-seed samples, and the transition graph.
