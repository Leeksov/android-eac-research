# `libeac.so` control-flow proof pipeline

Sample: Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`.

1. IDA MCP supplies function boundaries and Hex-Rays output. All 52 exported handlers with divergent two-seed samples now have parseable terminal indirect-call expressions. One executed `MOVK` at `0x16D134` had to be reclassified from data before its full expression appeared.
2. The local parser converts each expression to 64-bit Z3 bitvectors. A per-handler configuration supplies the fixed input literal, `context+0x8` image delta, inlined single-assignment locals, and manually checked Boolean/threshold constraints.
3. The runner rejects unbound variables, exhaustively enumerates the remaining Boolean selectors, and checks that every sampled `(next state, target)` pair lies in the resulting conservative set. It reproduced independently derived results for `0x1CE788` (paired transitions) and `0x280388` (target sets).
4. Assignment inlining rejects ambiguous names. In handler `0xF8EA4`, Hex-Rays writes `v748` at `0xF9118` and again at `0xFAC54`; the use at `0xFAAB4` needs the earlier value. Blindly choosing the last write would invalidate a proof. A use-site-specific lookup can isolate the earlier write, but control-flow order still requires IDA review.

This pipeline reduces transcription and algebra errors. It **does not** infer selector constraints automatically, prove the reachability of every enumerated branch, recover all memory/register effects, or establish runtime/server policy. Current proof coverage is recorded in [the coverage ledger](<libeac-coverage-ledger.json>).
