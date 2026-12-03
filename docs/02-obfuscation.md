# 02 · Obfuscation — control-flow flattening, not a bytecode VM

[← index](../README.md)

The protection is **control-flow flattening** of ordinary native functions, not an interpreter. 63 protected functions are cut into straight-line blocks ("handlers"). Registers live in a `0x340`-byte context (base pointer `X20`), and the state word `ctx+0x310` selects which block runs next.

```mermaid
flowchart LR
    ENT["entry stub"] --> PRO["prologue 0xC816C<br/>registers → ctx(0x340)"]
    PRO --> H["handler block<br/>up to 4 merged original blocks"]
    H --> ST["writes ctx+0x310 = state"]
    ST --> GW{"gateway"}
    GW -->|"B to next"| H
    GW -->|"BLR X16 (native call)"| CALL["call; result in ctx+0x1D8"]
    GW -->|"SVC"| SYS["syscall"]
    GW -->|"RET (X0 from ctx+0x1D8)"| EPI["epilogue 0xC800C"]
    CALL --> H
    SYS --> H
```

## The state word has no single meaning

Depending on the gateway it reaches, `ctx+0x310` holds one of:

| When the gateway is… | The state word is… |
| --- | --- |
| a `B` into another handler | an encrypted key for the next block |
| a call gateway (`X16` = state) | the address of the function being called |
| a tail-jump gateway | the jump target |
| `0xC833C` / `0xCAA70` | a signed SP delta (the original `SUB/ADD SP`) |
| an indirect-call / SVC / return gateway | ignored |

All 1,137 literal state values are random 64-bit constants; none is a code address. A handler merges up to 4 original basic blocks, chosen by a comparison chain on the input state; the inactive blocks' memory operations are redirected to a dummy scratch slot just below the context.

## Gateway kinds (static)

796 direct calls · 178 indirect calls (virtual `X8`) · 43 SVC · 60 returns · 51 tail jumps · 1,080 save sites. Native calls use a per-site gateway: restore registers → `BLR X16` → save again → branch to a fixed return thunk; the result returns as virtual `X0` in `ctx+0x1D8`.

444 / 451 handlers map to exactly one of the 63 original functions. A lifter prototype (`scripts/lift_handlers.py`, [`libeac-lift-effects.json`](../reports/libeac-lift-effects.json)) reconstructs the control-flow skeleton and per-block context-slot effects; turning block bodies into readable pseudo-C is an open item (see [ROADMAP](../ROADMAP.md)).

## Reports

- [Architecture](../reports/libeac-vm-architecture.md)
- [Gateway semantics](../reports/libeac-vm-gateway-semantics.json) · [function map](../reports/libeac-vm-function-map.json)
- [Context slots](../reports/libeac-context-slot-semantics.md)
- [Lifted JNI_OnLoad](../reports/libeac-vm-jni-onload-lifted.md)
