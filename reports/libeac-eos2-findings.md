# EOS SDK ⇄ `libeac` message boundary (stream eos2)

This note covers Fortnite Android 43.11 ARM64. `libEOSSDK.so` has SHA-256 `fe03b51d…dad0` and `libeac.so` has SHA-256 `a49bcdf4…4191`. Both use IDA base 0.

It documents interfaces and data flow only. Nothing here was observed on a device or against a real server.

Evidence levels:
- **[static]**: IDA MCP on the libEOSSDK database (read-only). The sites are re-checked from raw bytes by `scripts/eos2_static.py`, which runs 32 capstone/ELF checks; all pass.
- **[synthetic]**: unmodified code in Unicorn with artificial inputs.
  - `scripts/eos2_synthetic.py` runs libeac in the existing relocated model, starting from the reporters2 snapshots.
  - `scripts/eos2_sdk_invoker.py` runs a real libEOSSDK leaf function.

Machine-readable output:
- `reports/libeac-eos2-findings.json`: static checks, layouts and the synthetic summary.
- `reports/libeac-eos2-synthetic.json`: raw synthetic results.
- `reports/libeac-eos2-gcm-check.json`: AES-GCM verification of a libeac Protect output (`scripts/eos2_gcm_check.py`).

Result codes are numeric. Their names follow the public `eos_result.h` numbering and are an interpretation:
- 3 InvalidUser
- 4 InvalidAuth
- 10 InvalidParameters
- 11 InvalidRequest
- 13 IncompatibleVersion
- 14 NotConfigured
- 15 AlreadyConfigured
- 12001 AntiCheat_InvalidMode
- 12004 ProtectMessageSessionKeyRequired
- 12005 ProtectMessageValidationFailed
- 12006 ProtectMessageInitializationFailed
- 0x7FFFFFFF UnexpectedError

## 1. BeginSession: public options and the internal second argument

**Public options [static]**, from `eos_ac_impl_BeginSession` at `0x9989F0`:

| Offset | Field | Checked |
| --- | --- | --- |
| +0x00 | `i32 ApiVersion` | Must be 3. Otherwise it logs "Incompatible %s version…" and returns 13. |
| +0x08 | `EOS_ProductUserId LocalUserId` | `sub_A4EDD4` checks it. It returns 3 for an invalid or unknown handle and 4 if the user is not logged in. |
| +0x10 | `i32 Mode` | Must be 1 (ClientServer) or 2 (PeerToPeer). Otherwise it logs "…Mode … must not be EOS_ACCM_Invalid" and returns 10. |

**SDK-side preconditions [static].** Each condition below has its own log string:

| Mode | Condition | Log message | Return |
| --- | --- | --- | --- |
| 1 | At least one `AddNotifyMessageToServer` handler is registered (count at `service+0x1C8`) | "No handler has been bound with AddNotifyMessageToServer." | 14 |
| 2 | `MessageToPeer`, `PeerActionRequired` and `PeerAuthStatusChanged` handlers are all registered (P2P subsystem `*(service+0x300)` counts at +0x20, +0x30 and +0x40) | one message per missing handler | 14 |
| any | The session object at `*(service+0x2F0)` is not already active (its `+0` must be 0) | "A session is already active." | 15 |

**Internal options, 0x58 bytes, built on the stack at `0x999970..0x999A18` [static].** The call is `service->vtable[0x1C0]` (bridge `0x9A3F78`) with arguments `(service, public, &internal)`. When the null-client pointer at `service+0x2E0` is NULL, the bridge forwards to raw `libeac` slot `+0x10` as `0x4B57C(public, internal)`.

| Offset | Value written by the SDK | Meaning / libeac use (reporters2 [synthetic]) |
| --- | --- | --- |
| +0x00 | `u32 3`, `u32 0` | internal struct version |
| +0x08 | `sub_9B3554` (always) | MessageToServer sink; libeac stores it at `0xC2A80` |
| +0x10..+0x27 | 24 zero bytes: `000000000000000000000000000000000000000000000000` | The SDK zeroes them (`STP Q0,Q0` at `0x999984`/`0x99999C`, `STP XZR,XZR` at `0x9999A0`, `STP XZR,X20` at `0x9999AC`) and never writes them again, so they are zero on every BeginSession in this build [static]. libeac copies +0x10 to `0xC2A88`. Their intended purpose (possibly platform-user or token fields) is a hypothesis only. |
| +0x28 | `service` (this) | ClientData; libeac stores it at `0xC2AB8` and passes it back unchanged |
| +0x30 | `char*` | ProductUserId string (platform `vtable+0x2B8`/`+0x218` ToString of LocalUserId, converted from UTF-16 to UTF-8 by `sub_9C6BC4`/`sub_9C6DD8`) |
| +0x38 | `i32` length | UTF-8 byte count, without the NUL; +0x3C is 0 |
| +0x40 | `Mode==2 ? sub_99A1A0 : NULL` | P2P outgoing-message sink; libeac stores it at `0xC2AA0` |
| +0x48 | `Mode==2 ? sub_99A3EC : NULL` | Second P2P sink; libeac stores it at `0xC2AA8` |
| +0x50 | `u64` | `CLOCK_MONOTONIC` in microseconds (`sec*1e6 + nsec/1000`) |

**What the game normally passes [static inference].** Fortnite uses dedicated servers, so the normal values are `{3, <logged-in PUID>, Mode 1}`. Mode 2 additionally arms P2P timers (1 s, 1 s and 60 s) and `sub_99B59C`.

The verbose logs are:
- `[BeginSession-%03i] Mode: %i`
- `[BeginSession-%03i] PlatformUserId: %s AccessToken: %s`, where the token is printed as `<Redacted>`.

**After a return code of 0 [static]:**
- `service+0x4D0` holds the timestamp.
- `service+0x310` holds LocalUserId.
- `sub_99A424` sets session object `+0` to 1 and `+4` to Mode.

Interface-version negotiation is a related step [static]. `0x9A331C` calls `GetInterface` with `{2, 6, size 240, cb sub_9A2DF0, 6 strings}`. On result 21 it retries with the interface version lowered by one and size `208 + 8*(v-3)`. The six strings come from platform vtable `+0x258`, `+0x260`, `+0x270`, `+0x278`, `+0x268` and `+0x238`.

If `libeac.so` or its export is missing, the loader returns 12000. The service then logs "Anti-cheat client not available, using null client" and installs an 800-byte null client (`sub_9A5FF0`) at `service+0x2E0`. From then on every bridge calls that object instead of libeac.

## 2. Outbound: MessageToServer

**Call path [static; scope string "Epic::OnlineServices::FAntiCheatClient::Tick"]:**

1. `EOS_Platform_Tick` reaches service `vtable+0x28` at `0x9A133C`.
2. That calls `vtable+0x1B8` at `0x9A3EAC`. With a null `service+0x2E0`, it calls `*(service+0x1F8)`, which is raw `+0x08`, the libeac poll at `0x4B3B8`.
3. In mode 1, libeac loops `0x4C928` ("next outgoing transport packet"). For each packet it calls the sink at `0xC2A80` with a stack struct `{ClientData, data, u32 len}` [static + synthetic].
4. In mode 2, the same queue goes to `0xC2AA0`. The `0x4E2CC` buffer goes to `0xC2AA8` as `{ClientData, ptr, end-ptr}` and is then freed.
5. `sub_9B3554(info)` loads `ldp x8,x1,[x0]` and `ldr w2,[x0,#0x10]`, so `x8` is the service, `x1` the data and `w2` the length. It then uses the registry at `service+0x1C0` (`{entries*, i32 count @+8, i32 cap @+0xC}`).
6. It **snapshot-copies** every 80-byte entry, each holding `{u64 NotificationId; std::function-like callable}`. Entries are kept sorted by ascending NotificationId by `0x9D6460`.
7. It invokes each copied entry, destroys the copies and frees the snapshot.
8. Each entry's invoker is `sub_9D6654`, installed by `AddNotifyMessageToServer` (functor vtable `0x234A040`, capture `{ClientData, NotificationFn}`). It builds `EOS_AntiCheatClient_OnMessageToServerCallbackInfo {+0 ClientData (the game's), +8 MessageData, +0x10 u32 MessageDataSizeBytes, +0x14 0}` on its own stack and calls `NotificationFn(&info)`.
   - **[synthetic]** Running the real `sub_9D6654` bytes on the 24-byte connect reply produced by libeac, the game stub received `ClientData` = the capture value, `MessageData` = the caller's buffer (no copy) and size 24.

**SDK framing and limits [static]:**
- The SDK adds no framing, copy, queue, size check or encryption.
- The game receives libeac's own transport packet, whose layout is in reporters2: a 24-byte header with version 2, CRC-32C and at most 0x200 bytes per packet.
- The pointer is valid only during the callback.
- Delivery is synchronous on the thread that calls `EOS_Platform_Tick`.
- Several packets can be delivered in one tick.
- Handlers added or removed inside a callback do not affect the dispatch already in progress.
- Sending the bytes to the game server is the game's responsibility; there is no network code on this path.

**P2P aside [static, not traced further].** In mode 2, sink `sub_99A1A0` passes libeac's messages to an EOS-side parser, `sub_9A7458`. That parser recognises the same message framing as libeac `0x4CDF0`:
- `u32 len` of at most 1 MiB
- a CRC at +8 (table `0x44F0AC`)
- type at +0x10; type 13 is special-cased by flag bits

So in P2P mode the EOS SDK consumes part of the libeac protocol itself.

## 3. Inbound: ReceiveMessageFromServer

**Public method [static]:**
- `EOS_AntiCheatClient_ReceiveMessageFromServer(Handle, const Options*)` at `0xF04A28` returns 10 if either pointer is NULL.
- The service implementation `0x99EFF8` requires `ApiVersion == 1`; otherwise it returns 13. It logs `[ReceiveMessageFromServer] Size: %i` at verbosity 6 and calls `vtable+0x1E0`, bridge `0x9A4014`.
- The bridge passes the **caller's options pointer unchanged** to raw `+0x30`, `0x4B768`.

| Options | Offset | Type |
| --- | --- | --- |
| ApiVersion | +0x00 | `i32`, 1. Only the SDK checks it; libeac never reads it. |
| DataLengthBytes | +0x04 | `u32` |
| Data | +0x08 | `const void*` |

**libeac `0x4B768` [static + synthetic]:**
- It returns 10 for a NULL options pointer, NULL Data or zero length.
- It returns 12001 unless the session mode at `0xC2AB0` is 1 or 2.
- Otherwise it tail-calls `0x4CDF0(cEAC→0x4961C(), Data, Len)`.

Synthetic results:

| Input | Result |
| --- | --- |
| Mode 1, artificial connect packet | 0 |
| The same packet with ApiVersion 99 | also 0, because libeac does not read the field |
| Bad CRC | 11, and no reply |
| No session (mode 0) | 12001 |
| Mode 2 | accepted (0) |

The receive call itself made no protected-VM transitions; transport handling is native. Per reporters2, message bodies are handled later by protected worker tasks.

**For an emulator:**
1. Write `{1, len, ptr}` to an options buffer.
2. Call raw table `+0x30` with `X0` pointing at it, passing the server bytes exactly as received; these are transport packets.
3. Call raw `+0x08` to collect the replies through the stored sink.

The SDK does nothing else on this path.

## 4. Protect/Unprotect and session keys

**SDK side [static]:**
- `GetProtectMessageOutputLength` (`0x99F2E0`), `ProtectMessage` (`0x99F340`) and `UnprotectMessage` (`0x99F400`) only check `ApiVersion == 1`; otherwise they return 13.
- They forward `X1..X3` (options, out buffer, out length) unchanged through bridges `0x9A4038`/`0x9A4060`/`0x9A408C` to raw `+0x38`/`+0x40`/`+0x48`.
- Failures are logged as "…ProtectMessage: Failed with %u".
- The SDK holds, derives and forwards **no key material**.

**libeac side [static + synthetic]:**
- Options layout: `{i32 ApiVersion; u32 DataLengthBytes @+4; const void* Data @+8; u32 OutBufferSizeBytes @+0x10}`.
- All three methods require **mode 1**. In mode 0 and mode 2 they returned 12001.
- `+0x38` writes `DataLengthBytes + 22`. The synthetic run returned 122 for 100 and 23 for 1.
- `+0x40`/`+0x48` first set `*OutBytesWritten = OutBufferSizeBytes`, an in/out field. They then operate on a lazily constructed global protector at `0xC2AC0` (`ctor 0x62914(obj, 1)`).
- Output format: `ciphertext || u32 counter || u8 format=1 || u8 session_key_flag || 16-byte tag`.
- The counter starts from a PRNG value and increments by one per message (synthetic: …700, …701).
- Error codes from protect and unprotect:

| Internal code | Condition | Returned code |
| --- | --- | --- |
| 3 | session key expired | 12005 |
| 4 | flag set but no session key | 12004 |
| 5 | format byte > 1 | 13 |
| 6 | no default key context | 12006 |
| 2 | bad sizes | 10 |
| other | tag mismatch | 0x7FFFFFFF |

- Synthetic results agree:
  - A round trip recovered the plaintext.
  - A flipped tag or ciphertext bit returned 0x7FFFFFFF.
  - A key flag without a session key returned 12004.
  - Format byte 2 returned 13.
  - An output buffer one byte too small returned 10.
- Without a session key, messages are protected with an embedded default key and flag 0.
  - **Default protector key, used when no session key is installed** (context `0xC2AC0+0xED8`, read from libeac `0x1758B`, 32 bytes):
    `70748db6439e4e4c36ef91d43d3745734a5142b7b93bebe10ba367a1eac7353a`
  - The constructor `0x62914` passes these bytes unchanged to the key setter: `0x52FC0(ctx+0xED8, key, 0x20)` [static; also synthetic, by hooking the setter].
- **Cipher: AES-256-GCM via mbed TLS** [static + synthetic].
  - A sibling analysis reported AES-256-GCM via mbed TLS. My checks agree with that, independently.
  - Static evidence:
    - `0x53310` calls `0x7DD50(ctx, 1, iv, 12, NULL, 0)`, then `0x7E248(ctx, len, in, out)`, then `0x7E554(ctx, tag, 16)`. That is the mbed TLS 2.x `gcm_starts`/`update`/`finish` sequence, with no AAD.
    - libeac's RTTI includes `cAES_GCM_mbedtls`, `Epic::OnlineServices::anticheat::IAES_GCM` and `cResourcePool<mbedtls_gcm_context, 8>`, a pool of 8 GCM contexts.
  - IV: only 12 of the 16 nonce bytes are used, which gives `u32 counter LE || 00000000 || 01000000`.
  - Synthetic evidence (`scripts/eos2_gcm_check.py`, `reports/libeac-eos2-gcm-check.json`): libeac's Protect output for 100 artificial bytes decrypted and passed tag verification with python `cryptography` AES-GCM, using the key above and IV `943abb430000000001000000`. The 16-byte nonce candidates failed.
  - The session-key context at `+0x40` goes through the same `0x53310`/`0x53638` wrapper [static]. It was not exercised, because no session key was installed offline.
- The **session key** context is at `+0x40`. It is set only inside libeac, through `0x4BBB4(key, len)` → `0x62AA0`, which accepts 16..32 bytes and expands 16-byte keys via `0x51C88`.
  - `0x4BBB4` is reached from the protected inbound function `sub_4E7E4` through `call_state_target` [synthetic, VM function map].
  - It is cleared with `(NULL, 0)` at `0x4C294` inside the transport reset function `0x4C120` [static].
- The protector is a separate global, distinct from the hydra v5/v6 protocol objects at `hydra+0x10`. The data flow suggests the session key arrives in a server message handled by protected code (hypothesis). No such message was produced offline.

## Open questions

1. What the null client (`sub_9A5FF0`, 800 bytes) does for each bridge. This only matters when libeac is absent.
2. Which server message type makes `sub_4E7E4` install the Protect session key, and whether that key relates to v5/v6 protocol keys. This needs a real server exchange.
3. The intended purpose of internal-options +0x10..+0x27. Their bytes are known: always 24 zero bytes in this build.
4. Full semantics of the mode-2 sinks `sub_99A1A0`/`sub_99A3EC` and the EOS-side parser `sub_9A7458`.
5. Resolved: `0x53310`/`0x53638` are AES-256-GCM (mbed TLS) with a 12-byte IV and no AAD. What remains open is an unprotect check under a session key.
6. Android runtime confirmation of all of the above.
