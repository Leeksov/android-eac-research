# EOS SDK boundary and concrete `libeac` adapter

Fortnite Android 43.11 ARM64 `libEOSSDK.so`, SHA-256 `fe03b51d3d3f04f5d0da04f6719a32101409e9f48039d16ba6dac73ec280dad0`; IDA base zero. The related `libeac.so` sample is SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`. This report separates IDA-backed object relationships from bounded offline calls; it does not prove a live EOS session or server enforcement.

## Platform handle to anti-cheat service

`EOS_Platform_Create` (`0xBE10EC`) calls factory `0xBE0EAC`, which allocates a 1,488-byte internal object. Its subobject at internal `+0x10` is constructed by `0xBBE078` with vtable `0x23601A0`; the public platform handle wraps that subobject pointer.

`EOS_Platform_GetAntiCheatClientInterface` (`0xF279E4`) dispatches platform vtable `+0xE8` (232). IDA bytes at `0x23601A0+0xE8=0x2360288` point to `0xBDD3DC`. This method returns the address of platform subobject field `+0x250` (592) only when that field contains a nonnull service pointer.

The platform initializer `0xBBEC48`, called via platform vtable `+0x208` (520), passes that same field as output to factory `0xBCB6B0` at `0xBC19C0`. `0xBCB6B0` invokes method `+0x20` on the factory object held at platform `+0xA8`. That object has vtable `0x23B0990` and its `+0x20` entry is `0xB0991C`. `0xB0991C` allocates a 1,264-byte service object, calls `0x996148` to set the service subobject vtable to `0x23468F8`, then writes the subobject pointer into the platform `+0x250` output field. This identifies the concrete object reached by the public anti-cheat handle.

## Service vtable to raw `libeac` table

All 27 public `EOS_AntiCheatClient_*` exports dispatch through the service vtable at contiguous offsets `0xB8…0x188` (184…392). Their exact concrete implementation addresses are in [the service map](libeac-eos-concrete-adapter-map.md).

Service initializer `0x9A09F4` calls service vtable `+0x1B0` (432) with output pointer `service+0x1F0` (496). That vtable entry points to `0x9A331C`, which calls `dlopen("libeac.so",2)`, `dlsym("EOS_AntiCheatClient_GetInterface")`, and the resolved export. The 240-byte raw table is therefore written into the service object's `+0x1F0` field. The raw table itself is described in [the ABI report](libeac-eos-getinterface-abi.md).

The service has an inner-object pointer at `+0x2E0` (736). Its bridge methods dispatch to that inner object when nonnull. On the null-inner-object branch, ten mapped public methods call a pointer from the raw table. The confirmed fallback chain includes:

| Public call | Service implementation | Bridge | Raw `libeac` slot |
| --- | --- | --- | --- |
| `BeginSession` | `0x9989F0` | `0x9A3F78` | `+0x10` → `0x4B57C` |
| `EndSession` | `0x99C790` | `0x9A3FA0` | `+0x18` → `0x4B684` |
| `ReceiveMessageFromServer` | `0x99EFF8` | `0x9A4014` | `+0x30` → `0x4B768` |
| `ProtectMessage` | `0x99F340` | `0x9A4060` | `+0x40` → `0x4B810` |
| `UnprotectMessage` | `0x99F400` | `0x9A408C` | `+0x48` → `0x4B980` |

Five more direct fallback mappings and all sixteen identified bridge slot references are in [the raw adapter map](libeac-eos-raw-adapter-map.md). `Reserved02` is special: its bridge checks presence of raw slot `+0xD8` and queues work; it does not call that raw function directly. The remaining public methods and nonnull inner-object routes still need analysis. This is a **conditional** mapping, not a claim that every runtime call reaches the raw `libeac` function.

Missed IDA function boundaries in the EOS SDK object and bridge code were defined through IDA MCP. The local analysis workspace preserves the annotated IDA database (`libEOSSDK-annotated-latest.i64`) and pseudocode archive (`libeac-eos-sdk-decompiled.tar.gz`); these large generated artifacts are not included in this repository.

The other sixteen public methods now have a direct-implementation classification in [the complete public method status](libeac-eos-public-method-status.md): ten register/remove callbacks in EOS SDK containers, two setting methods return a fixed numeric status for API version 1, and four process status or peer-subsystem state. This does not resolve nested helper calls or later delivery to `libeac`.
