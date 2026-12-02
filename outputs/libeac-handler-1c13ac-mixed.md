# `libeac.so`: mixed-depth exits for handler `0x1C13AC`

Sample: Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero.

Hex-Rays originally stopped at `0x1C2338` with `JUMPOUT`: IDA had classified `STR X8,[SP,#0x200]` and `LDR X8,[SP,#0x210]` as data. Both instructions were restored through IDA MCP; the decompilation now reaches the state write at `0x1C2C48` and indirect call at `0x1C2C54`.

The two literal states are below `0xE12A1C9A1FA05243`, forcing `v297=v185=v234=0`. The lower state is also below `0xB105995D03F0FD2F`, forcing `v353=v277=0`. For the higher odd state, `v353=1` and `v277` is Boolean. `v235` is a Boolean conjunction and `v273` is a saved context value masked with one. Inlining the unique terminal locals into the 64-bit target expression gives:

| Input state | Proof depth | Next state | Target | Six-seed observation? |
| --- | --- | --- | --- | --- |
| `0x609DAA8EF3418F11` | Target-only | Open | `0xCF12C` | No |
| `0x609DAA8EF3418F11` | Target-only | Open | `0xD385C` | Yes, seeds 2–4 |
| `0x609DAA8EF3418F11` | Target-only | Open | `0xD701C` | Yes, seeds 0–1 |
| `0xDADE557AE053B24D` | Paired | `0x94AA31A2F27BD761` | `0xD830C` | No |
| `0xDADE557AE053B24D` | Paired | `0xF4328BED400581D3` | `0xD29DC` | Yes |

The low-state next-state expression retains a context-derived term for some selector combinations, so no complete paired set is claimed for that input. The six synthetic samples stay within the derived target/paired sets; unsampled alternatives are conservative and not proven reachable. IDA decodes `0xD385C` as a restore-for-call gateway and `0xD701C` as `B 0x2C18C8`. It initially marked the other three target addresses as data; they were restored as `0xCF12C: B 0x1ACBBC`, `0xD29DC: B 0x229214`, and `0xD830C: B 0x2EF284`.

Other memory/context writes and runtime reachability remain open. Audit files: `outputs/libeac-proof-1c13ac-targets.json`, `outputs/libeac-proof-1c13ac-high-pair.json`, their matching config files, and `outputs/libeac-handler-1c13ac-hexrays.c`.
