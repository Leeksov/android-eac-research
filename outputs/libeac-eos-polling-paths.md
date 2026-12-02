# EOS `PollStatus` and raw `libeac` polling are separate paths

Fortnite Android 43.11 ARM64 `libEOSSDK.so`, SHA-256 `fe03b51d3d3f04f5d0da04f6719a32101409e9f48039d16ba6dac73ec280dad0`; IDA base zero. This is static code evidence, not an observed game session.

The public wrapper `EOS_AntiCheatClient_PollStatus` (`0xF046CC`) dispatches to service implementation `0x99CCF0`. Its pseudocode reads an EOS SDK status queue through `service+0x328` (808), copies a queued record of `0x208` bytes, checks the caller's buffer length, then copies a status code and string to the caller. The examined direct implementation contains no call to the raw `libeac` interface table. Depending on the local branch, it returns numeric `0`, `11`, `13`, `18`, or `22`; those values alone do not establish the public meaning of every status.

Separately, service vtable `0x23468F8+0x1B8` points to bridge `0x9A3EAC`. This bridge checks the inner object pointer at `service+0x2E0` (736). If nonnull, it calls inner-object helper `0x9A6A48` and may invoke callbacks from inner-object fields `+0x1C0` or `+0x1C8` (448/456). If null, it calls `*(service+0x1F8)`, which is raw `libeac` table slot `+0x8` and resolves to `0x4B3B8` in the bounded table extraction. Thus raw polling is conditionally available through the service bridge, but a caller of this service vtable method has not yet been linked to the public `PollStatus` wrapper.

IDA cross-references to `0x9A3EAC` include its vtable entry at `0x2346AB0` and a decompiler-inferred call at the end of `0x9A331C`. The latter follows an exceptional cleanup branch and is not sufficient to classify a normal poll caller. Follow-up work should identify service vtable `+0x1B8` call sites and trace how raw callbacks populate the EOS queue at `service+0x328`.

Sources: IDA MCP decompilation of `0x99CCF0`, `0x9A3EAC`; IDA MCP xrefs to `0x9A3EAC`; [raw adapter map](libeac-eos-raw-adapter-map.md), [public method status](libeac-eos-public-method-status.md).
