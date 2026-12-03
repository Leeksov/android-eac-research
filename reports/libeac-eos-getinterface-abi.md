# `EOS_AntiCheatClient_GetInterface`: modeled ABI and output table

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. This is bounded offline execution of the exported entry `0x35DE0`, not an Android/EOS session trace.

The previously exported IDA pseudocode for `libEOSSDK.so` at `0x9A3B48` calls this function with an options structure and output buffer. The caller sets the 64-bit version pair to `0x00000006_00000002`, a size field to `240` (`0xF0`), a callback pointer at options `+0x10`, and a six-string-array pointer at `+0x18`. The offline model supplies artificial strings, callback, libc results, time values, and an output buffer.

With those baseline inputs, three deterministic seeds each reached the caller return after 29 protected handler exits, returned `0` in `X0`, and wrote a 240-byte table: first word `6`, **28 nonzero code pointers**, and a zero slot at `+0xC0`. No call to the synthetic callback was observed on these three paths. The table contents were identical across seeds. The output buffer was cleared via a modeled `memset` call at `0xD23C8` and then filled by a 240-byte `memcpy` at `0xC9584` from a stack table. The captured source bytes exactly match the final output in all three runs. [Machine-readable trace](libeac-eos-getinterface-synthetic-table.json).

Differential options tests produced these local results:

| Changed field | Tested values | Result in the offline model |
| --- | --- | --- |
| Low 32 bits of version pair | `0…6` with high word `6` | Only `2` returned `0`; others returned numeric `13` and left the table empty. |
| High 32 bits | `0…8` with low word `2` | `2…6` returned `0`; `0,1,7,8` returned numeric `21`. The first output word equals the accepted high word. |
| Size at `+0x8` | `0,1,16,128,239,240,241,256,512` | Values below `240` returned numeric `21`; tested values `240` and above returned `0`. |
| Six pointed-to strings | empty strings, varied strings | Both returned `0` with the same function-pointer table. |
| Callback at `+0x10` | null | Returned `0` with the same table in the tested case. |

The 28 function pointers were identical for all successful tested versions; only the first output word changed. These observations describe the tested input range and synthetic environment. The numeric return codes are not assigned public EOS result names here. [ABI matrix](libeac-eos-getinterface-abi-matrix.json).

IDA recognizes nine substantive native functions, eight constant-`16` status stubs, and ten single-`RET` stubs in the table. One entry at `+0x10` branches from `0x4B57C` through the save gateway `0xCD708` and state thunk `0x60248` (state `0x9B3EACD6A9077D3B`) to protected handler `0x1324AC`. Its table address `0x4B57C` and a missed function at `0x4B684` were defined in IDA. This is a static path if that table entry is called, not evidence that EOS invokes it at runtime. Per-slot behavior is in the [interface inventory](libeac-eos-interface-inventory.md), with 28 pseudocode exports in `reports/libeac-eos-interface-decompiled.tar.gz`. The mapping from these slots to public `EOS_AntiCheatClient_*` calls, actual runtime reachability, and later session behavior remain open.

The table `+0x10` path has a separate paired-exit proof at its first protected handler: for state `0x9B3EACD6A9077D3B`, `0x1324AC` writes `0xFFFFFFFFFFFFFFD0` and exits to `0xC833C`. See `reports/libeac-handler-1324ac-pairs.md`. This does not resolve the entire table method or prove that EOS calls it.

A bounded **post-return** probe invokes table method `+0x10` in the same synthetic state after successful GetInterface. Three seeds each returned numeric `10` for null X0 and `12001` for two nonnull artificial pointers; this does not identify the corresponding public EOS API or establish valid caller arguments. The method traverses protected handlers `0x1324AC` and `0x1102AC`. See `reports/libeac-eos-table-method-10-synthetic-probe.json` and `reports/libeac-handler-1102ac-computed-path.md`.

A separate local probe of table `+0x10` shows a 32-bit argument field at `+0x10` controls writes of mode 1/2 to global `0xC2AB0`; subsequent behavior requires a valid virtual object absent from the model. The table `+0x18` method statically resets this mode. See `reports/libeac-eos-session-mode.md`.

The public EOS SDK wrapper layer has now been mapped separately: 27 `EOS_AntiCheatClient_*` exports dispatch through an implementation-object vtable, and `EOS_Platform_GetAntiCheatClientInterface` exposes a platform field holding that implementation. See `reports/libeac-eos-sdk-boundary.md`. The service object now has a traced raw-table storage field at `+0x1F0` and ten public methods have conditional direct fallback mappings; see `reports/libeac-eos-raw-adapter-map.md`. Remaining public methods and nonnull inner-object routes remain open.
