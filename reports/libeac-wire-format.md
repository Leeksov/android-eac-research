# Wire format & handshake

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. The transport/protocol framing of anti-cheat messages, enough to parse a capture. From [serversim](libeac-serversim-findings.md), [reporters2](libeac-reporters2-findings.md)/[fields](libeac-reporters3-fields.md), [EOS transport](libeac-eos2-findings.md). Synthetic unless marked; not device-observed. Byte order little-endian.

## Layering (outside → inside)

```
transport_packet            = transport_hdr(24) || protocol_payload || CRC-32C over packet
protocol_payload (encrypted with 16-byte session key)
      = record_envelope(18) || record_body   (one or more records)
record_body (plaintext as built; on-wire it is protocol-encrypted)
      = header(37) || TLV fields || NUL pad to 64-byte multiple
```

`libeac` opens no socket: the encrypted packet is handed to the game's `AddNotifyMessageToServer` callback (via EOS `MessageToServer` sink `0x9B3554`), and the game sends it. Inbound server bytes come back via EOS `ReceiveMessageFromServer` → libeac raw slot `+0x30` (`0x4B768`) → `sub_4E7E4`.

## Transport header (24 bytes)

| Off | Size | Field |
| ---: | ---: | --- |
| 0 | 2 | version = `2` |
| 2 | 2 | flags |
| 4 | 8 | connection id |
| 12 | 8 | sequence |
| 20 | 4 | CRC-32C (Castagnoli) over the packet |

Inbound frames: `length || word || CRC-32C || body`.

## Handshake (synthetic; artificial server packets)

The v2 transport handshake completes offline: `connect 0x8` → client `0x13` + nonce → `accept 0x20` → client `0x47` → data → `ack 0x07`; `queue+0x98 = 1`. The **protocol** connection (container at `hydra+0x1620`) does **not** come up offline, so no report packet is emitted without a real exchange. Recognised inbound server message types: `9` (version query), `10` (byte flag), `12`/`15`/`20` (`NoConnectionResetV2{B,D,E}` resets). `sub_4E7E4` is the universal inbound DATA handler; the type is the `u32` at body+4.

## Session key

Installed by libeac via `0x4BBB4` (from protected `sub_4E7E4`), cleared on transport reset (`0x4C294`). It is a **2048-bit MODP Diffie-Hellman** shared secret (RFC 3526 group 14, prime at `0x12E3C`) computed in the VM; the server message carries a public value, not the key, so the exchange cannot be completed by a forged offline server. This key is distinct from the Protect/UnprotectMessage AES-256-GCM key.

## Record envelope (18 bytes, builder 0xCA7E0)

| Off | Size | Field |
| ---: | ---: | --- |
| 0 | 4 | `0x00000004` |
| 4 | 4 | `0x00000007` |
| 8 | 4 | `0x00000000` |
| 12 | 2 | record sequence |
| 14 | 4 | record type (see below) |

Followed by the record body (post stage-1; stage-2 RC4+ is reversed at flush and is not on the wire).

## Record body

Header 37 bytes (template, with body length/count at 12–15 and a content digest at 28–31), then TLV fields `{ u8 len; u8 value[len]; }` (empty optional field = a single `0x00`), NUL-padded to a 64-byte multiple. Type tags: Hardware `0x3FE8E969`, Root `0x9591F867`, Memory `0xA6BB9CB5`, Sandbox `0x6023FF3E`, Integrity `0xB906C148`. Per-reporter field order: [`libeac-reporters3-fields.json`](libeac-reporters3-fields.json).

## Protect / UnprotectMessage (separate, for game messages)

AES-256-GCM (mbed TLS). Output = ciphertext + 22 bytes overhead: 4-byte counter, format byte (`1`), session-key flag byte, 16-byte tag. IV = 12 of 16 nonce bytes: `u32 counter || 00000000 || 01000000`. Default embedded key at VA `0x1758B` (full bytes in [`libeac-crypto-findings.md`](libeac-crypto-findings.md)).

## Open (needs a real server)

Protocol connect that populates `hydra+0x1620`; the DH key-exchange message body layout; the session state that lets the flush (`0xCDBEC`) actually encrypt and queue a packet.
