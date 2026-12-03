# 06 · Transport & EOS

[← index](../README.md)

Reports leave the library through the game's own connection, not a socket libeac opens. The EOS SDK hosts the client and carries the bytes.

```mermaid
flowchart TD
    Q["pending queue 0xC2A30"] -->|flush, mode 2| PROTO["protocol v5/v6<br/>encrypt with session key"]
    PROTO --> TR["transport: 24-byte header + CRC-32C"]
    TR --> MTS["EOS MessageToServer (sub_9B3554)"]
    MTS --> GAME["game callback<br/>AddNotifyMessageToServer"]
    GAME --> SRV["server"]
    SRV -.->|ReceiveMessageFromServer| RAW["raw slot +0x30 → sub_4E7E4"]
```

## On-the-wire layering (outside → inside)

```mermaid
flowchart LR
    subgraph T["transport: hdr(ver 2, flags, conn-id, seq) + CRC-32C"]
      subgraph PR["protocol-encrypted (session key)"]
        subgraph EV["per record"]
          HDR["18-byte envelope"] --- BODY["body (after record stage-1)"]
        end
      end
    end
```

The 18-byte envelope is `u32 0x04 | u32 0x07 | u32 0x00 | u16 record_seq | u32 record_type | body`. The record's at-rest stage-2 cipher (RC4+) is **reversed at flush**, so it is not on the wire; the protocol layer then encrypts the envelope with the 16-byte session key at `v6-object+0x1d0`, and the transport wraps it with the 24-byte header and CRC-32C.

## EOS boundary (byte-verified, 32 checks)

| Direction | Path |
| --- | --- |
| **BeginSession** | options `{ApiVersion=3, LocalUserId, Mode}` (Mode 1 client-server, 2 p2p); internal 0x58-byte arg carries the outbound sink `sub_9B3554` at +0x08 and the service object at +0x28 |
| **Outbound** | `EOS_Platform_Tick` → libeac poll slot `+0x08` → `sub_9B3554` → game callbacks; the SDK copies and frames nothing |
| **Inbound** | public method puts `{ApiVersion=1, len, Data}` into libeac raw slot `+0x30` (`0x4B768`) → `sub_4E7E4` |

## Session key

The protocol connection never comes up offline and the session key is never installed: it is a **2048-bit MODP Diffie-Hellman** shared secret (RFC 3526 group 14, prime at `0x12e3c`) derived inside the VM, gated behind a real server exchange. libeac installs it via `0x4BBB4` (from protected `sub_4E7E4`) and clears it on transport reset (`0x4C294`). It is distinct from the Protect/UnprotectMessage key (see [07](07-crypto.md)).

## Reports

- [Wire format & handshake](../reports/libeac-wire-format.md) — parseable packet/record spec
- [EOS transport ABI](../reports/libeac-eos2-findings.md)
- [Synthetic server exchange](../reports/libeac-serversim-findings.md)
- [EOS method status](../reports/libeac-eos-public-method-status.md) · [raw adapter](../reports/libeac-eos-raw-adapter-map.md)
