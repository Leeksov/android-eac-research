# Bridge `0x2225F8`: paired exits for state site `0x224B98`

Sample: Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. The protected segment maps file offset `0xB8000` to VA `0xC8000`. Raw bytes in this note were read at VA − `0x10000`.

This note supersedes the open status in [the triage note](libeac-bridge-2225f8-triage.md). The bridge writes `ctx+0x310` at `0x224B98: STR X8,[X20,#0x310]` and leaves through `0x224BB0: BR X0`.

Evidence levels:
* **[static]** IDA/ELF bytes and Hex-Rays.
* **[z3]** exhaustive Boolean enumeration of the parsed Hex-Rays expressions.
* **[machine]** unmodified handler bytes run in Unicorn from synthetic contexts.

None of this is Android runtime evidence.

## Result

For the only bridge-entry state seen in the audit, `0x2EF4BCCB21A6C373`, the conservative paired exit set is **[z3]**:

| Next state | Exit target | `v664` | `v431` | `v372` | Observed? |
| --- | --- | --- | --- | --- | --- |
| `0x41B927CF83A89F2B` | `0xCB14C` | 0 | 0 | 0 | standalone samples, Unicorn |
| `0x20D0BFEA4A3859B5` | `0xCB14C` | 0 | 0 | 1 | no |
| `0x9B4EC8794DD15D0B` | `0xD8710` | 0 | 1 | any | standalone samples, Unicorn |
| `0x9475DE17F68762C1` | `0xD1038` | 1 | any | any | continuous-context audit (10/10 writes), Unicorn |

All three targets decode as direct branches **[static]**: `0xCB14C: B 0x12E164`, `0xD8710: B 0x2FAE78`, `0xD1038: B 0x1EAC84`.

Every write in the continuous audit is `0x9475DE17F68762C1`. That is exactly the `v664 = 1` row. So the "context effect" noted in the triage is the hash predicate being **true** in the continuous run. The audit records states only, so its target `0xD1038` is derived from the formula, not recorded.

## Why the hash predicate no longer blocks the proof

1. **Target misread fixed [static].** The triage treated `(int)v491` in the return expression as context-dependent. It is not. At `0x2249F0`, `SMADDL X28, W16, W14, X20` with `W14 = -0xD5C4` and `X20 = 0x5EEC` overwrites `x28`/`v491` (Hex-Rays: `LODWORD(v491) = -54724*v431 + 24300`) before the target arithmetic at `0x224A10` and the final `ADD`s at `0x224B9C`/`0x224BA4`. The 64-bit `v491` from `0x2246FC` only feeds stores. The target is therefore `0xCB14C + 0xD5C4·v431 + (0x5EEC − 0xD5C4·v431)·v664`, which takes only the values `{0xCB14C, 0xD8710, 0xD1038}`.
2. **`v664` is a Boolean selector [static].** `0x222EA4: AND X23, X23, X9` combines two `CSET` results, and `v664` is stored at `0x222EEC`. Because `prove_parsed_handler.py` enumerates it as a free Boolean together with `v431` and `v372`, the exit set holds **whether or not the hash predicate has solutions other than the one below**. The rest of the bindings follow the standard bridge proofs: `v649 = −0xB62`, and `v511 = v512 = v591 = 0` because `v662 = v70 = (state >u 0x4BF07D425A38091F) = 0`.
3. **The predicate is an encoded `v166 == 0`.** `v664` holds at `v166 = 0` (concrete). With `v166 = (v683 odd) ? ctx[90] : v660` and `v683 = 0x69ED85D3C36E9EDD·ctx[41]`, this is a loop-counter test. For small `v683`, `v660 = v683 >> 1` **[machine]**. No other solution exists in the bounded domains scanned exhaustively; see [the hash-predicate note](libeac-hashpred-family.md). Global uniqueness over 2^64 remains unproven, but the exit set above does not depend on it.

## Machine cross-check [machine]

`scripts/bridge224b98_machine.py` runs `0x2225F8..0x224BB0` unmodified. It reads `v166` after `0x222DA4` (`x8`), `v664` after `0x222EA4` (`x23`), and the written state and `x0` at `0x224BB0`. There were 300 seeds in each of five modes, 1,500 runs in all, with zero mismatches against both the proven pair set and `v664 == hashpred(v166)`:

| Mode | Pair(s) seen | `v664` |
| --- | --- | --- |
| random context | `0x41B9…`/`0xCB14C` ×164, `0x9B4E…`/`0xD8710` ×136 | 0 |
| `ctx[41]` odd, `ctx[90] = 0` (so `v166 = 0`) | `0x9475DE17F68762C1`/`0xD1038` ×300 | 1 |
| `ctx[41] = 0` (`v683 = 0`, `v660 = 0`) | `0x9475DE17F68762C1`/`0xD1038` ×300 | 1 |
| `v683 = 2` (`v166 = 1`) | `0x41B9…`/`0xCB14C` ×300 | 0 |
| `ctx[41]` odd, random `ctx[90]` | `0x9B4E…`/`0xD8710` ×300 | 0 |

The `v372 = 1` row was not exercised. `v372` is gated by two further 64-bit equalities on context values, so that row is kept on Hex-Rays evidence only.

## Not established

* Entry states above `0x4BF07D425A38091F`, where `v511`/`v512`/`v591` become live. None was observed, and no case was derived for them.
* Whether `v372 = 1` is reachable.
* Whether `v664` has solutions other than `v166 = 0`. This does not affect the set above.
* Side effects of the bridge's other stores, and Android runtime reachability.

## Files

* `scripts/bridge224b98_proof_config.json`: config for the unmodified `scripts/prove_parsed_handler.py`.
* `scripts/bridge224b98_proof_pairs.json`: raw proof output (including the sample cross-check).
* `scripts/bridge224b98_machine.py` / `scripts/bridge224b98_machine.json`: Unicorn cross-check.
* `reports/libeac-bridge-224b98-pairs.json`: combined result with binding justifications.
* `scripts/bridge224b98_sat_bg.py` / `scripts/bridge224b98_sat_bg.json`: background bit-blast attempt on `v664 ∧ v166 ≠ 0`.
* Hash-predicate analysis: `reports/libeac-hashpred-family.md`, `reports/libeac-hashpred-2225f8-v664.json`.

Suggested registry entry (not applied): `"0x224b98": {"bridge_start": "0x2225f8", "depth": "paired", "report": "libeac-bridge-224b98-pairs.md", "results": ["libeac-bridge-224b98-pairs.json"], "triage_report": "libeac-bridge-2225f8-triage.md"}`.
