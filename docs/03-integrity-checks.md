# 03 · Integrity checks

[← index](../README.md)

`JNI_OnLoad` runs two code-integrity checks through the protected functions `sub_36134` and `sub_36548`. Each pass hashes the first RX segment `[0x35550, 0xB7FF0)` with an inlined loop, then continues the same lanes natively over the protected segment `[0xC8000, 0x304000)`.

```mermaid
flowchart TD
    subgraph P1["sub_36134 (pass 1)"]
      L1["loop 0x1DEA88<br/>hash RX [0x35550,0xB7FF0)"] --> N1["native 0x36BD8<br/>hash [0xC8000,0x304000)"]
      N1 --> F1["fold U = T(n0)^T(n1)<br/>V = T(n2)^T(n3)"]
      F1 --> C1{"0x15E750:<br/>U^V == mix(R@0x12978)<br/>and ctx+0x168 odd?"}
    end
    subgraph P2["sub_36548 (pass 2)"]
      L2["loop 0x295090"] --> N2["native 0x36C9C"]
      N2 --> C2{"0x1F9094:<br/>reference R@0x129D8"}
    end
    C1 -->|yes| P2
    C1 -. no .-> X["memset 0xB4A60 → … → exit_group 0xEAC"]
    C2 -->|yes| OK["init continues"]
    C2 -. no .-> X
```

## The hash

Each lane mixes one 8-byte word of the current block:

```
mix(a, w, K) = K · g(K · (a ^ w))        g(y) = y ^ ((y >> 32) >> (y >> 60))
```

with a different `K` per lane. The loop counter `v750 = 0x89BFE1D53611BDA1 · ctx[0]` decreases by 32 per iteration — exactly the number of bytes left in the range — so the "cycle" at `0x1DEA88` is a counted loop that terminates (16,725 iterations). Its selector reduces (z3-proven) to `v682 = !v674 ∧ !(0x20 ≤ v750 ≤ 0x3F)`. The exit folds the four lanes into `U`/`V`, and the dispatch at `0x15E750` passes iff `U ^ V == mix(R)` for a reference constant `R` in `.rodata` (`0x12978` for pass 1, `0x129D8` for pass 2) and the `ctx+0x168` flag bit records that the native hash was called from inside the protected range.

A pure-Python model reproduces the whole chain and agrees with Unicorn on 24/24 one-byte image probes. `T`, the fold and the flag rule are machine-fits, not static proofs. In the synthetic model a mismatch (a changed byte in either range, or a truncated pass) leads to `memset` and `SVC exit_group(0xEAC)`.

This is distinct from the **Integrity reporter** (see [05](05-reporters.md)): the `JNI_OnLoad` checksum reads the library's own bytes and exits locally on mismatch, while the reporter inventories module metadata for reporting.

## Reports

- [RX checksum loop](../reports/libeac-jni-text-checksum.md)
- [Checksum algorithm](../reports/libeac-checksum-algorithm.md)
- [Fold, flag, references](../reports/libeac-checksum2-results.md)
