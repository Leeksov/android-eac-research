# Evidence-labelled transition graph for `libeac.so`

Sample: Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero.

`outputs/libeac-state-transition-graph.json` combines the 1,137 exact literal state-setting thunks with six-seed synthetic handler exits and the current machine-readable or transcribed proof results. It preserves three distinct evidence levels:

1. **Derived conservative pair sets:** next state and target are bound together by a parsed Hex-Rays expression under stated Boolean assumptions. These are over-approximations; an alternative may not be runtime reachable.
2. **Derived conservative target-only sets:** the target set is proved under those assumptions, while the paired next-state values remain open.
3. **Synthetic samples:** bounded offline Unicorn observations with artificial context bytes. These do not prove universal or runtime behavior.

The graph has 1,137 known literal input nodes. Machine-readable proof files and transcribed prior reports cover all 76 currently proven inputs: 55 with paired sets and 21 with target-only sets. The other 1,061 nodes have no exit proof in the coverage ledger. Across all nodes there are 161 derived alternatives and 1,209 distinct synthetic pairs from six seeds per input. The graph builder rejects any synthetic pair outside a derived pair set, any synthetic target outside a derived target set, and any mismatch with the coverage ledger's proven-input counts.

The ELF branch decoder classifies the 1,209 sampled targets as 529 restore-for-call gateways, 177 restore-context gateways, 71 restore-for-call continuations, 320 direct branch chains to a recognized handler start, and 112 other executable-code entries. IDA MCP cross-checks of representative targets include the restore gateway at `0xD20E8`, the TLS-register sequence at `0xC9EB8`, and the branch at `0xD1FE8`. `0xCF294` was recovered from an IDA data item as `B 0x1B3A08`.

None of the 320 sampled direct handler transitions had a next-state value among that successor's exact literal thunk inputs. This is a property of the **synthetic samples and current literal-thunk catalogue**, not proof that those runtime edges are impossible. Sixteen derived conservative alternatives do match a known successor literal input, but their reachability is unresolved. A full devirtualizer must propagate states through the larger computed blocks and gateway continuations; the exact-thunk catalogue alone cannot close the graph.

A later continuous-context trace confirms another missing step: 1,077 adjacent handler links changed the state *between* the prior handler's terminal instruction and the next handler's entry. All 1,077 changes were accompanied by an observed full write to `ctx+0x310` in bridge code. See `outputs/libeac-stateful-trace-inventory.md` and `outputs/libeac-bridge-state-index.json`. The graph here remains an evidence-labelled literal-input inventory, not a closed runtime state machine.

The target chain labels are decoded from the exact ELF with Capstone. They identify immediate branches and known gateway templates, not full semantic effects. The graph does not establish Java/EOS activation paths, reporter behavior, server decisions, or a bytecode interpreter.
