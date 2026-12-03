# `libeac.so` protection: VM or flattened native code?

Sample: Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`, IDA base 0. Stream "vm". Evidence levels are written in brackets: **[static]** = decoded ELF bytes (capstone/pyelftools), **[z3]** = member of a published derived conservative set, **[replay]** = Unicorn on the exact ELF with fixed/known inputs, **[synthetic]** = Unicorn with artificial JNI/libc/context model. Nothing here is Android runtime evidence.

## Verdict

The protector is **not a bytecode interpreter**. It is per-function **register-context virtualization plus control-flow flattening of native ARM64 code**:

- Each protected original function keeps a tiny native stub at its original address. The stub enters a shared save template and jumps to a literal state thunk. The template stores the CPU registers in a 0x340-byte context (`X20`).
- The original basic blocks become straight-line native "handlers". They read and write virtual registers in permuted context slots. Up to four original blocks are merged into one handler and selected by the state word.
- Every instruction that cannot run "inside" the context is outlined to a gateway: calls, indirect calls, `SVC`, `RET`, stack-pointer changes, `MRS TPIDR_EL0/CNTVCT_EL0` and acquire/release atomics.
- `ctx+0x310` is not an opcode. It is a polymorphic **inter-block argument**. Its meaning is fixed by the kind of `BR` target the handler chooses: an encoded block key, a native callee address, a signed SP delta, or a continuation address.

No opcode fetch, no dispatch table and no operand stream were found, either statically or in replay. The details follow.

## 1. Gateway semantics [static]

All 2,208 `ADR X17,#cont; B core` sites were decoded (`scripts/vm_classify_gateways.py`, `reports/libeac-vm-gateway-semantics.json`):

| Site kind | Count | Behaviour of the continuation | Meaning of `ctx+0x310` |
| --- | ---: | --- | --- |
| `call_state_target` (core `0xC83B8`) | 796 | `LDUR X17,[SP,#0x78]; ADD SP,#0x340; BLR X16`, with `X16 = ctx+0x310` | **callee address** |
| `tailjump_state_target` (core `0xC83B8`) | 51 | `... BR X16` | tail-call target |
| `call_x8` (core `0xC800C`) | 178 | `... BLR X8`, with `X8 = ctx+0x2D0` (virtual X8) | ignored (indirect call: JNI vtable, GOT pointer) |
| `syscall_x8` (core `0xC800C`) | 43 | `... SVC #0`, with `X8` = syscall number | ignored |
| `return_to_native_caller` (core `0xC800C`) | 60 | `... RET`, with `X0 = ctx+0x1D8` | ignored |
| `save_then_branch` (core `0xC816C`) | 1,080 | `B <thunk>` | set by the thunk |

All 1,017 call/indirect-call/syscall sites are followed **immediately** by `ADR X17; B 0xC816C; B <return thunk>`. These are exactly the 1,017 "post-call resave" sites. The remaining 63 save sites are function entries. **The continuation after a native call is therefore not saved in the context.** It is encoded by position: each call instruction of the original function gets its own gateway copy, and that copy hard-codes its return thunk. 943 return thunks are recognized literal-state thunks. The other 74 are non-literal thunks: a vector `STR Q0,[X20,#0x310]` plus `STR X9,[X20,#0x320]`, a 128-to-192-bit state, an image-relative callee, or a short native block (replayed in `scripts/vm_unrecognised_thunks.json`). The callee's result comes back through the re-save template as virtual `X0` (`ctx+0x1D8`). The return thunk then overwrites `ctx+0x310` with the literal key of the next block.

Gateways that run *inside* the context (no restore) [static]:

- `0xC833C`: `delta = (int64)ctx+0x310`, `cont = ctx+0x318`. It moves the 0x310-byte register frame by `delta`, sets `X20 = SP` and branches to `cont`. This is the original function's `SUB/ADD SP,#N`. `0xCAA70` is the same with `0x320/0x328`.
- 72 `LDR X30,[SP,#0x310]; MRS X0,TPIDR_EL0; STR X0,[SP,#slot]; MOV X20,SP; BR X30` copies. The slot is the original destination register (`0x2D0`=X8, `0x2C0`=X9, `0x2B8`=X20, `0x248`=X21, `0x120`=X22, `0x1E8`=X24, ...). Others: one `CNTVCT_EL0`, six `LDAR/LDARB` (result written to `ctx+0x310`), one `STLR`. Here the state word is the **continuation address**.

The 451 handler spans contain 472,936 instructions [static]. They hold 450 `BR`, one `CBZ`, **zero** `ADR/ADRP`, **zero** literal-pool loads, zero calls, zero `SVC`, and four `MRS/MSR NZCV` pairs. All image addresses are formed from `ctx+0x8`, the image delta `-0xB62` written by the save template.

## 2. State-value classes [z3 / synthetic]

1,705 unique `(handler, input_state, next_state, target)` tuples were classified (`scripts/vm_state_classes.py`). Sources: published derived pairs, isolated six-seed samples, continuous-context runs and JNI natural-trace windows.

| Target kind | Next-state class (all sources) | z3-derived members only |
| --- | --- | --- |
| pad → handler | encoded64: 508 | encoded64: 60 |
| `call_state_target` | code in `.text`: 537, PLT: 67, encoded64: 2 | `.text` 51, PLT 3, encoded64 2 |
| `tailjump_state_target` | `.text`: 58, PLT: 2 | `.text` 16, PLT 2 |
| `0xC833C` stack adjust | small constant: 92, encoded64: 2, `.text`: 1 | small 11, encoded64 2, `.text` 1 |
| intrinsic / bridge pads | protected-code continuation: 77, encoded64 (bridge keys): 87, small: 9 | — |
| `call_x8`, `syscall_x8`, `return` | arbitrary leftover (state ignored) | — |

- All 1,137 literal thunk states are pseudo-random 64-bit values (mean popcount 32.7). None is a code address [static].
- Every `.text` callee seen at a `call_state_target` site is either an `.eh_frame` FDE function start (528 tuples) or one of the 63 protected stubs (67 tuples) [synthetic]. The four PLT addresses 0xB4A60 `memset`, 0xB4A70 `time`, 0xB4BD0 `__memset_chk` and so on are ordinary imports. The earlier "memset hook" label was simply the PLT stub.
- The only non-conforming tuples are five z3 derived-set members: two "calls" to encoded values and three non-aligned or huge SP deltas (`0x280388`, `0x2C463C`, `0x11A28C`, `0x1CE788`). Gateway semantics mark them as **pruning candidates** in the conservative sets. That is a plausibility argument, not a proof.

## 3. Is anything fetched by state? [static + replay]

1. **Static taint** (`scripts/vm_state_taint.py`): the state words `0x310/0x318/0x320` were traced through register and context-slot dataflow in all 451 spans. The state feeds 1,149 comparisons, the next-state store and the terminal `BR` register. 250 memory operands in 126 handlers have a state-tainted address component.
2. **Replay of those sinks** (`scripts/vm_sink_probe.py`): each such handler was run with one fixed context, once per valid input state (literal plus computed, up to four) and once per random state. Of 250 sinks, 40 have an address invariant over all valid states (opaque keyed zero). 210 vary. In 175 of the 210, one alternative is a **scratch slot just below the context** (`ctx-0x18..ctx-0x8`). The rest pick between two scratch slots or two fields of one object. This is predication of merged blocks: when the state selects the other original block, its stores and loads are redirected to a dummy local (`ADD X8,SP,#8; CSEL`). Static example: the thunk body at `0x3ACA0`. No sink addresses a data blob indexed by state.
3. **Replay image reads** during the JNI_OnLoad run (`scripts/vm_read_analysis.py`, section 6): see the table there.
4. Each handler has 1–4 input states. Histogram over 451 handlers: 25×1, 88×2, 148×3, 190×4, for 1,405 virtual blocks in total. The "selector ladder" thresholds pick among these at most four merged blocks. That is a comparison-tree dispatcher inlined in each handler, not a table.

## 4. Native-call-out / return model

```
native caller --BL--> stub F (orig. address, e.g. 0x355B0: B 0xD65BC)
  0xD65BC: ADR X17,+8; B save(0xC816C)    ; regs -> ctx, X20 = ctx
           B thunk T0                     ; T0: STR #K0,[X20,#0x310]; BR pad
  pad: B handler H0 ... H_i --BR--> pad --> H_j      (state = encoded key)
  H_k: STR callee,[X20,#0x310]; BR G     ; G = per-call-site gateway
  G:  ADR X17,+8; B restore_for_call      ; X16 = callee
      LDUR X17; ADD SP,#0x340; BLR X16    ; *** native call ***
      ADR X17,+8; B save                  ; result -> ctx+0x1D8 (virtual X0)
      B thunk Tr                          ; Tr: STR #Kr,[X20,#0x310] -> handler
  ...
  H_n --BR--> R: ADR X17; B restore; LDUR X17; ADD SP,#0x340; RET   ; return X0 = ctx+0x1D8
```

The return site of each call is static [static]. Only the *choice* of gateway and the callee/key values are computed by the obfuscated handler bodies.

## 5. Entry → handler mapping

See `reports/libeac-vm-function-map.json` (`scripts/vm_entries.py`, `scripts/vm_function_map.py`).

- **63 protected functions** [static]: exactly 63 non-post-call save sites, each reached by one `B` stub in `.text`. No stub has an FDE: the protected bodies' `.eh_frame` records were dropped. There are two exports (`JNI_OnLoad` 0x355B0 and `EOS_AntiCheatClient_GetInterface` 0x35DE0). Of the 63 stubs, 15 are called by `BL` from native code, 21 are referenced by `R_AARCH64_RELATIVE` data pointers (vtables/callbacks) and 2 by plain `B`. 26 have no static reference at all; they are reached only through `call_state_target` gateways (callee = state word) from other protected code.
- Handlers are linked by union-find over same-function links: entry thunk; call site → static return thunk; pad and intrinsic continuations; consecutive transitions of synthetic runs. Of 451 handlers, **444** are assigned to exactly one entry. **No component contains two entries**, so no handler was observed to be shared between functions. Seven handlers in three components have no linked entry: `{0x1ADC68, 0x1E59A4, 0x253224}`, `{0x1360DC, 0x23FA04, 0x248D2C}` and `{0x201320}`.
- 13 of the 63 entries begin with a non-literal thunk: an SP-adjust prologue (`state = -0x10..-0x140`, continuation in `ctx+0x318`) or a 3-word vector state. They lead into "bridge" handlers outside the 451-inventory. Four still have no resolved first handler.
- Link evidence counts: static 58 entries (49 literal-thunk, 9 replayed non-literal thunks); synthetic call-site returns 5,433, pads 5,174, bridge pads 1,513, consecutive 5,778; z3 call-site 75, pads 59.

## 6. JNI_OnLoad replay: image reads and lifted skeleton [synthetic]

`scripts/vm_jni_replay.py` repeats the unpatched natural JNI_OnLoad replay (same model, seed 0, 516 s). It reproduces 33,631 transitions and the same stop at PC 0 after the call to `native_52810`. In addition it records gateway events (99 `call_state_target`, 15 `call_x8`, 1 `syscall_x8`, 23 stack adjusts, 14 intrinsics, 15 protected entries, 12 returns) and every read of image memory.

- **Attribution check:** for all 33,631 transitions, the shadow-stack function (entry-save/return gateways) equals the function assigned by the union-find map of §5.
- **Image reads by handler code** (`scripts/vm_read_analysis.py`): 70 handler PCs read the image.
  - Eight PCs are the two RX-checksum loops (`0x1DEA88`, `0x295090`), which walk `[0x35550,0xB8000)` sequentially.
  - Most of the rest read **encrypted string bytes** in `.rodata` 0x123E0.. one byte at a time, at fixed addresses per PC. A handler hosting two merged blocks reads two addresses. The decrypted text appears in later JNI arguments, e.g. `FindClass("android/app/ActivityThread")` after `memset(buf,0,0x1b)`.
  - The remaining reads are single loads of the ELF header field at 0x28 (`e_shoff`), `.got`/`.data.rel.ro` and `.bss` globals.
  - No PC fetches from a state-indexed or advancing data stream. **There is no bytecode fetch.**
- **Protected-segment self-hash:** unprotected native routines `0x36BD8` and `0x36C9C` are called as `(buf, 0xC8000, 0x23C000, 0x100)` from `sub_36134` and `sub_36548`. Each reads the whole protected segment: 73,216 iterations × 32 bytes = 0x23C000.
- **Correction to earlier notes:** the counted RX-checksum loops belong to protected callees. `0x1DEA88` is in `sub_36134` (called last by JNI_OnLoad); `0x295090` is in `sub_36548` (called by `sub_36134`). They are not in JNI_OnLoad's own handler set.
- **Lifted output:** `reports/libeac-vm-jni-onload-lifted.md/.json` lifts 11 protected functions (JNI_OnLoad plus callees) and the call tree. JNI_OnLoad has 33 virtual blocks. Its first block exit is `state=-0xC0 → 0xC833C`, the frame allocation. The previously proven target `0xC833C` [z3] thus gets its meaning: the paired state is the SP delta. Block-exit evidence across the lifted functions: 6 `z3_pair_member`, 5 `z3_target_member`, 121 `synthetic_only`. Unobserved z3 alternatives are listed per block with a gateway-semantics plausibility check.

## Open questions

- Function membership for seven orphan handlers and the first block of four entries (`sub_53744`, `sub_53848`, `sub_5bab0`, `sub_64994`, `sub_7ece0`) needs state propagation through bridge handlers.
- The five semantically implausible z3 alternatives should be re-checked with selector constraints, to see whether they are infeasible.
- Handler bodies (virtual-register effects) are still unlifted. A real devirtualizer would translate `LDR/STR [X20,#slot]` back to registers using the slot map in `libeac-vm-gateway-semantics.json`, apply the selector-ladder rule per input state, and remove dummy-slot predication.
- Whether the permuted slot map and thunk keys differ between builds was not tested (single sample).
