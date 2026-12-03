# Hash-conjunction predicates: encoded equalities, not opaque predicates

Sample: Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero.

## Family

```
P(x) = AND_j ( h_{c_j}(x) ^ h_{c_0}(x) == K_j )          (three equalities in both known sites)
h_c(x) = c * f(c * (x ^ c)),   f(y) = y ^ ((y >> 32) >> (y >> 60))     mod 2^64, logical shifts
```

Known instances:

| Site | Input | `c_0` | Solution found |
| --- | --- | --- | --- |
| `0x2225F8` `v664` (`0x222DA4..0x222EA4`) | `v166` | `0xC8AFC2F5C5C3B65D` | `v166 = 0` |
| `0x1DEA88` `v674` (`0x1E0664`) | `v750 = 0x89BFE1D53611BDA1·ctx[0]` | `0xDDB645C3C3419785` | `v750 = 0x3F` |

## Structure

* `f` is an **involution**. The top 32 bits of `y` pass through unchanged, and the shift `32 + (y>>60)` reads only those bits, so `f(f(y)) = y`. This is z3-proven in each result file.
* Every multiplier is odd, so `h_c` is a bijection with `h_c⁻¹(w) = (c⁻¹·f(c⁻¹·w)) ^ c`. This is checked on random inputs.
* `P` is therefore the obfuscator's encoding of `x == C`, with `K_j = h_{c_j}(C) ^ h_{c_0}(C)`. The constant `C` does not appear in the code. Both instances encode small loop-counter boundaries (`0` and `0x3F`).

## Why global uniqueness is not decided here

Under a random-function model, the expected number of solutions besides `C` is 2^64·2^−192 = 2^−128. That is a heuristic, not a proof. An exact decision does not decompose:

* Multiplication by `c` and XOR are T-functions: low output bits depend only on low input bits. `f` breaks this, because it XORs bits `[32+r, 64)` of `y` into the low half.
* Low-first bit-slicing therefore has to guess the four shift nibbles `r_i` and roughly `max r_i` extra input bits before any equation bit can be checked.
* The high halves depend on the full low half through `hi32(cl·xl)`.
* Splitting `x` (or `h_0(x)`) into 32-bit halves still leaves an inner 32-bit search for each outer value. That is about 2^61–2^64 work.

Generic SAT fares worse still. With all but 16 low bits fixed to zero, z3 bit-blast + SAT already returned `unknown` after 30 s on the `0x1DEA88` instance, a case brute force settles in microseconds. Cube-scaling numbers are in the result files.

What *is* decidable, and what the helper decides exactly, is `P` over any bounded domain: an arithmetic progression of up to about 2^40–2^42 values, such as a loop counter's reachable values or `[−2^B, 2^B)`.

## Helper

`scripts/hashpred_solve.py SPEC.json OUT.json`, backed by `scripts/hashpred_scan.c`, a multithreaded exhaustive scanner. It runs:

1. the structural checks above;
2. a planted-constant search over structured candidates: `|x| < 2^16`, bit weight ≤ 3 and its complement, `v<<k` for `v < 256`, and spec constants with ±1 and `~`;
3. exhaustive scans of the spec's ranges, re-verifying each hit in Python;
4. optionally, a z3 global-uniqueness query and the cube-scaling experiment.

Specs: `scripts/hashpred_spec_2225f8_v664.json`, `scripts/hashpred_spec_1dea88_v674.json`.

## Results

Status as of this write-up. A scan listed as *running* is still going in the background. When it finishes, its full JSON lands at the path given, and nothing in this section needs to change unless a scan finds a solution.

### `0x2225F8` `v664` (input `v166`)

| Domain (exhaustive) | Solutions | Status |
| --- | --- | --- |
| structured candidates (227,819 values, see helper) | `0` | done |
| `[0, 2^40)` | `0` only | done (983 s) |
| `[−2^40, 0)` | none | done (7,638 s on a loaded machine) → `reports/libeac-hashpred-2225f8-v664.json` |
| SAT cube scaling (all bits above the low k fixed to 0, `x ≠ 0`) | k=8: unsat 0.7 s; k=12: unsat 66.5 s; k=16: unknown at 120 s | done: about 100× per 4 bits, so 64 bits is far out of reach |
| global, z3 bit-blast `v664 ∧ v166 ≠ 0`, 3600 s | — | running → `scripts/bridge224b98_sat_bg.json` (expected `unknown`) |

**The bridge exit set does not depend on this row.** `reports/libeac-bridge-224b98-pairs.md` enumerates `v664` as a free Boolean.

### `0x1DEA88` `v674` (input `v750`)

| Domain (exhaustive) | Solutions | Status |
| --- | --- | --- |
| structured candidates | `0x3F` | done |
| `[0, 2^32)` | `0x3F` only | done (`reports/libeac-hashpred-1dea88-v674-quick.json`) |
| `[−2^32, 0)` | none | done |
| natural loop domain `{0x30 + 32·i : 0 ≤ i < 16725}` = every `v750` from the entry value `0x82AB0` down to the exit value `0x30` | **none** | done |
| `[0, 2^40)` | `0x3F` only | done (352 s) |
| `[−2^40, 0)` | none | done (288 s) |
| SAT cube scaling (all bits above the low k fixed to 0, `x ≠ 0x3F`) | k=8: unsat 1.2 s; k=12: unsat 2.7 s; k=16: unsat 77.4 s | done: still exponential, so 64 bits is far out of reach → `reports/libeac-hashpred-1dea88-v674.json` |

Consequences for `0x1DEA88` **[exhaustive over the stated domain]**:

* On the natural synthetic path, `v674 = 0` at every loop entry. That path starts at `v750 = 0x82AB0`, decrements by 32 and exits at `0x30`. So `v682 = !(0x20 ≤ v750 ≤ 0x3F)` holds there without relying on uniqueness.
* The claimed solution `0x3F` (not ≡ `0x10` mod 32) is never reached on that path.
* Within `|v750| < 2^32` (and `[0, 2^40)` once the queued scan finishes), `0x3F` is the only solution.
* Global uniqueness over 2^64 remains **unproven**. Only the random-function heuristic (2^−128 expected extra solutions) supports it.

### SAT evidence

On the `0x1DEA88` instance, a cube with only 16 free low bits returned `unknown` after 30 s (scratch test). Neither the earlier 600 s nor the 30/120 s global runs could have succeeded. Exhaustive scanning (~2^32 values in 2–12 s on this loaded machine) is the only effective tool for this family.

