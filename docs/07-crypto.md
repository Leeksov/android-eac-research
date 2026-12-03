# 07 · Cryptography

[← index](../README.md)

Two separate crypto paths: a standard AEAD for game messages, and a custom keystream for reporter record fields.

## Protect / UnprotectMessage — AES-256-GCM (mbed TLS)

Confirmed by RTTI names (`cAES_GCM_mbedtls`, `IAES_GCM`, `cResourcePool<mbedtls_gcm_context, 8>`), by the start/update/finish call shape at `0x53310` / `0x53638`, and by a machine match: feeding `H = AES-256-ECB(key, 0)` through the native GHASH table-builder reproduces mbed TLS `gcm_gen_table(H)` exactly (all 35 context words). A synthetic Protect output decrypts and tag-verifies under Python's AES-GCM.

- Default key (embedded, used when no server session key is installed): 32 bytes at VA `0x1758B` / protector `0xC2AC0+0xED8` — the full value is in [`libeac-crypto-findings.md`](../reports/libeac-crypto-findings.md) and [`libeac-eos2-findings.md`](../reports/libeac-eos2-findings.md).
- `H = 8154ce166547d6aa9eceb866d910264c`.
- Output overhead is 22 bytes: 4-byte counter, format byte (1), session-key flag byte, 16-byte tag.
- IV uses 12 of 16 nonce bytes: `u32 counter || 00000000 || 01000000`.

## Reporter record ciphers (two stages)

```mermaid
flowchart LR
    P["record field plaintext"] --> S1["stage 1: keystream XOR<br/>Weyl counter + nonlinear state"]
    S1 --> S2["stage 2: RC4+ keyed by 32-byte nonce<br/>(at-rest only)"]
    S2 --> Q["queued record"]
    Q -. reversed at flush .-> S1
```

- **Stage 2 (RC4+)** keyed by the record's 32-byte trailer nonce (sent in clear); reproduced byte-for-byte, and reversed at flush so it never reaches the wire.
- **Stage 1 (keystream)**: a 64-bit Weyl counter `X' = (X + 0x206B2E6C99E77DAF) mod 2^64` and a 32-bit nonlinear chained state `S` (multiplier `0x12FD3B7B`, additive `0x86E664E0`, computed in 10-bit limbs). Keystream law proven (z3, 151/151): `K[pos] = byte(pos mod 4) of S[pos]`, `c = p ^ K`. The state is proven non-affine in every form tried, which is why earlier closed-form searches failed; the exact one-line `MIX` reduction is not yet derived (the state is register-carried across the loop and needs a full symbolic trace).
- **Scope:** this stage-1 state XOR is used only for the **memory** record's module-path field (positions 38–64). It decrypts to e.g. `/data/local/tmp/sample.so`. Record header bytes 0–37 and the root/hardware/integrity bodies come from other inlined payload builders and are not decryptable from this tap.

All byte values (default key, `H`, HL/HH tables, trailers, plaintext/ciphertext pairs) are given in full in the reports below.

## Reports

- [Crypto findings](../reports/libeac-crypto-findings.md) · [primitive](../reports/libeac-crypto-primitive.json) · [stage-1](../reports/libeac-crypto-stage1.json)
- [EOS transport (GCM check, key)](../reports/libeac-eos2-findings.md)
