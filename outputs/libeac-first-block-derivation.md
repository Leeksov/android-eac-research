# `libeac.so`: first protected block exit

Sample: Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`. IDA base is zero. This note covers only the `JNI_OnLoad` path through `0x1804B4..0x181178`.

## Verified entry context

`JNI_OnLoad` reaches the block through `0xD65BC -> 0xC816C -> 0xD65C4 -> 0x2ADD68 -> 0xCD734`. The shared entry at `0xC816C` saves a `0x340`-byte register context and sets `X20` to it. `0x2ADD68` sets context slot `+0x310` to `0x68DF3E0A9EBABA53`; the block loads this value at `0x180520`. Context slot `+0x8` is the relocation/base value `-0xB62` in this image and is loaded at `0x180B00`.

## Exit expression

IDA now recognizes the full straight-line block after `0x180F84` was reclassified from data to an executed `ORR` instruction. It contains 818 AArch64 instructions including the final `BR X0` at `0x181178`. Let `B = v148 - v150` and `C = B(1 - v142)` using the local names in the IDA decompilation. The final target expression algebraically reduces to:

```
target = v83 + 830834 - C
       + (C + 2080) * v118
       + (C - (C + 2080) * v118 + 40940) * v117
```

In 32 bounded executions starting at the real `JNI_OnLoad` entry with ABI-shaped `X0/X1` and randomized initial `X2..X29`, the observed values were `v83=-0xB62`, `v117=0`, `v118=0`, `v142=0`, `v148=0x1ED4`, and `v150=0`. Therefore `C=0x1ED4`, and the target evaluates to `0xC833C` in each tested run. The instruction at `0xC833C` begins a stack/context transition and ultimately branches to `0xD80A4` on this trace.

A separate 128-case bounded check varied the aligned synthetic `JavaVM*` address over 64 offsets and the reserved argument over two values, with randomized other initial registers. Every case again reached `0x181178` with target `0xC833C`.

A Z3 bitvector check returned `unsat` for `original != reduced` over arbitrary 64-bit values of the six local variables, confirming the algebraic rewrite modulo `2^64`.

## Entry-derived proof of the successor

The literal in context slot `+0x310` is below `0x9802FD4C48BCA371` and `0x792E7B9A28B53DC3`, and above `0x61D4375458E511F1`. In the decompiled block these fixed comparisons force `v117=v118=v142=v167=0` and `v108=1`. The literal is odd, so `v133=(v116 | low32(literal)) & v108` is `1` for any `v116`. The code sets `low32(v137)=-7892-41296*v128`, hence `v148=-41296*v128-(int32)v137*v133=7892` for either Boolean value of `v128`. Since `v167=0`, `v150=0`.

The preceding save trampoline fixes `v83=-0xB62`; no instruction between the literal write and block entry changes these two context slots. Substitution gives `target=-0xB62+830834-7892=0xC833C`. Z3 checks for the `v133` and `v148` identities were unsatisfiable when negated. Thus **the successor is fixed for this `JNI_OnLoad` entry under the stated, instruction-backed preconditions**, beyond the differential sample set.

## Other state literals reaching this handler

The structural state-thunk inventory finds two additional literal predecessors to `0x1804B4`. Applying the same exit expression with their fixed threshold outcomes gives these safe successor sets; Z3 returned `unsat` for any target outside each set.

| State thunk | Context `+0x310` | Possible exits | Remaining selector |
| --- | --- | --- | --- |
| `0x35AFC` | `0x7E40F9176C9A60AB` | `0xCA210`, `0xCAB4C` | `v142` |
| `0x2ADD68` | `0x68DF3E0A9EBABA53` | `0xC833C` | none for exit target |
| `0x2F6294` | `0x434C94AB251826B1` | `0xCA210`, `0xD4360` | `v128` |

In 32 bounded executions per literal with randomized remaining context bytes, the observed targets were `0xCAB4C`, `0xC833C`, and `0xCA210`, respectively. These executions do not prove that the other listed targets are reachable; the sets are conservative. IDA confirms instructions at all four target addresses.

## Evidence limit

The proof covers the fixed exit of the `JNI_OnLoad` state and conservative exit sets for the two other identified state literals. It does not prove which opaque selector outcomes are reachable from their real predecessors. The block's memory writes and other register effects also need independent simplification and equivalence checks before calling the entire block devirtualized.
