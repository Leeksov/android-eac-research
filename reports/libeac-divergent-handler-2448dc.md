# `libeac.so`: paired exits for handler `0x2448DC`

Sample: Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero.

Two exact state-setting predecessors enter this handler. Hex-Rays places its context state write at `0x24600C` and its indirect exit at `0x246014`. I parsed both expressions into 64-bit Z3, inlined uniquely assigned locals, and exhaustively enumerated the remaining Boolean selectors. Both input states are odd and above `0x39C184222E683C47`, forcing `v246=1`. The high state is above `0xCA361C879584C53F`, forcing `v272=1`; the low state is below it, forcing `v272=v159=0`. `v159`, `v167`, `v227`, `v236`, and `v245` are Boolean by their IDA assignments. The algebra removes `v245` from the final expressions.

| Input state | Next state | Exit target | Observed in two-seed sample? |
| --- | --- | --- | --- |
| `0xEAD1640853878D5F` | `0x26553CEC85DDC83B` | `0xCBF78` | Yes |
| `0xEAD1640853878D5F` | `0x4EF9CF490A9F6DF7` | `0xCBF78` | No |
| `0xEAD1640853878D5F` | `0x8B12325BBFD03D25` | `0xCBF78` | Yes |
| `0xEAD1640853878D5F` | `0x9605D8DA0B809731` | `0xCA40C` | No |
| `0x57F2363D68DB93E3` | `0x26553CEC85DDC83B` | `0xD396C` | Yes |
| `0x57F2363D68DB93E3` | `0x4EF9CF490A9F6DF7` | `0xCA968` | No |
| `0x57F2363D68DB93E3` | `0x8B12325BBFD03D25` | `0xD229C` | Yes |

These are conservative paired sets for the identified literal inputs. Some selectors may be correlated or impossible in a real execution; the unsampled pairs are *possible under the stated Boolean abstraction*, not proven reachable. The parser-based result is `reports/libeac-proof-2448dc-pairs.json`; its input config and IDA pseudocode are retained as `reports/libeac-proof-2448dc-config.json` and `reports/libeac-handler-2448dc-hexrays.c`. The local runner is `scripts/prove_parsed_handler.py`. Both sampled pairs for each input belong to the derived set. Other context writes, register effects, and runtime policy remain open.

IDA decodes all five distinct target addresses as code. `0xCBF78` starts an `ADR X17; B 0xC800C` context-restore gateway; `0xD396C` branches back to this handler. The other targets begin with direct branches. This verifies target classification, not runtime reachability.
