# Bridge `0x2225F8`: unresolved exit predicate

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero.

The bridge writes `ctx+0x310` at `0x224B98` and exits through a computed branch. The continuous synthetic audit saw ten changed-handler links from bridge-entry state `0x2EF4BCCB21A6C373`, all writing `0x9475DE17F68762C1`. This is an observation, not a universal transition proof.

Hex-Rays shows `v70 = (state > 0x4BF07D425A38091F)`. This is zero for the observed entry state, so `v662=0` and the three selectors `v511`, `v512`, `v591` are zero. With `ctx+0x8=-0xB62`, the target expression reduces to `0xCB14C + 0xD5C4*v431 + (int32)v491*(int32)v664` (64-bit arithmetic). `v431` is Boolean. `v664` is a conjunction of three large encoded equalities over `v166`, and `v491` comes from context-dependent arithmetic. If `v664=0`, the candidate targets are `0xCB14C` and `0xD8710`; six-seed standalone samples reached both. The audit's continuous write value differs from standalone samples, so context effects matter.

No proof that `v664` is always zero has been established. Consequently this is **not** a finite exhaustive target set, and the site remains without an exit proof. The full next-state expression also depends on context values. See `reports/libeac-bridge-2225f8-hexrays.c` and `reports/libeac-bridge-entry-state-audit.json`.

A local Z3 bitvector check of the three equalities defining `v664`, using logical shifts confirmed against IDA instructions, returned `unknown` after a 30-second timeout. This neither proves nor refutes the branch. The exact local check is in `scripts/check_bridge_2225f8_opaque.py`; result: `reports/libeac-bridge-2225f8-opaque-smt.json`.

A second run with the same three equalities and a 120-second timeout also returned `unknown`. IDA MCP disassembly at `0x222DE0..0x222E0C` confirms the relevant shifts are `LSR` before the odd-constant multiplications. The longer timeout adds no proof; result: `reports/libeac-bridge-2225f8-opaque-smt-120s.json`.
