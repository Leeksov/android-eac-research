# Exact short-block semantics in `libeac.so`

Sample: Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. Both blocks were defined as functions and decompiled through IDA MCP. The result below assumes the save-context gateway's established `ctx[0x8] = -0xB62` image-delta invariant.

## `0x1CCC70..0x1CCC88`

The seven AArch64 instructions read only `ctx+0x8`, write `ctx+0x310 = ctx[0x8]+0x4BABA = 0x4AF58`, and branch to `ctx[0x8]+0xD831E = 0xD77BC`. No other context or memory field is accessed in this block. Its one identified literal predecessor sets input state `0x5D88CFC62DBE3F79`; the block does not read that state. Both bounded synthetic runs agree. IDA decodes `0xD77BC` as `ADR X17; B 0xC83B8`, a restore-for-call gateway.

## `0x4F1FC..0x4F23C`

The 17 AArch64 instructions perform these context writes, where `old = ctx[0x1D8]` (saved X0), `sum = old + 0x1A78` modulo 2⁶⁴, and `carry = 1` if `((sum >> 3) & 0x3FFFFFFFF) < 0x34F`, otherwise zero:

```text
ctx[0x2D0] = 0x1A78                         // saved X8
ctx[0x310] = ctx[0x8] + 0x533CA = 0x52868 // next state
ctx[0x1D8] = (sum & 0x1FFFFFFFFF)
              | (((old >> 37) + carry) << 37) // saved X0, modulo 2^64
branch = ctx[0x8] + 0xD0E8A = 0xD0328
```

The one identified literal predecessor sets input state `0xF548EA0AE909186B`; this block does not read `ctx+0x310` before overwriting it. Both bounded synthetic runs agree. IDA decodes `0xD0328` as `ADR X17; B 0xC83B8`, another restore-for-call gateway.

These are complete *local* block effects under the image-delta invariant. Effects after the successor gateways, runtime reachability of the predecessor paths, and eventual app/server behavior are separate open questions. IDA pseudocode for both blocks is retained in `reports/libeac-short-handlers-hexrays.c`. The transcribed formulas also matched 128 bounded synthetic contexts per block, including saved X0/X8 writes; see `reports/libeac-short-handlers-verification.json`.
