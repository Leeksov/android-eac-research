# Interface method `+0x10`: local mode-field behavior

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero. The returned 240-byte interface table points at `0x4B57C` in slot `+0x10`. This routine enters protected code through `0xCD708 -> 0x60248 -> 0x1324AC`, then reaches `0x1102AC`.

A bounded offline probe first obtained the interface with synthetic EOS SDK options, then called slot `+0x10` in the same emulator. Its second-stage argument is an **artificial** pointer to reused options memory, not a validated EOS session structure. IDA shows a 32-bit read from `arg+0x10` at `0x110424`. Hex-Rays then carries that loaded value through `v18 -> v21 -> v54` to the global 32-bit write at `0x110A8C`; no arithmetic transform appears in that value chain. Three seeds per case produced:

| Artificial argument | Local outcome |
| --- | --- |
| Null pointer | Returns numeric `10`. |
| Nonnull, field `+0x10` = `0` or `3` | Returns numeric `12001`; no write to global mode. |
| Nonnull, field `+0x10` = `1` | Writes `1` to global `0xC2AB0` at `0x110A8C`, then, with permissive automatic page mapping, reaches an unresolved virtual call at `0x6C628`. |
| Nonnull, field `+0x10` = `2` | Writes `2` to global `0xC2AB0` at the same site, then reaches the same unresolved call under permissive mapping. |

With strict memory mapping, all six field-1/2 runs stop earlier at `0x6C5E8`: a recursive tree routine dereferences an unmapped child pointer derived from the artificial argument. Permissive mapping masks that first fault and eventually reaches the virtual call at `0x6C628` with invalid target `0x100B70003`. The global mode write occurs before either fault. Therefore **no final success or failure result is claimed** for field values 1/2. IDA pseudocode for table slot `+0x18` (`0x4B684`) requires mode 1/2, calls cleanup, resets `0xC2AB0` to zero, clears callback pointers, and returns zero; otherwise it returns numeric `12001`. Slot `+0x8` (`0x4B3B8`) dispatches queued callback records according to mode 1/2. Together these are strong evidence of session-like mode setup, polling, and teardown, but they do not prove a direct mapping to public EOS API names.

Machine-readable results: `outputs/libeac-eos-session-mode-synthetic-matrix.json`. Related local exit proofs: `outputs/libeac-handler-1324ac-pairs.md` and `outputs/libeac-handler-1102ac-computed-path.md`. Android runtime reachability, valid argument layout, and thread/callback behavior remain open.

## Local mode relationships in the returned table

| Global `0xC2AB0` | Table `+0x8` (`0x4B3B8`) | Table `+0x18` (`0x4B684`) |
| --- | --- | --- |
| `1` | Iterates one pending-record queue and calls `off_C2A80` when nonnull. | Calls cleanup, then clears mode and callback globals if cleanup returns. |
| `2` | Iterates a queue for `off_C2AA0` and may call `off_C2AA8` for another record. | Same cleanup/reset path. |
| Other values | No mode-specific callback path shown in F5. | Returns numeric `12001` without the reset path. |

These relationships come from IDA pseudocode for the local table functions. The mode-1/2 setter path is supported by the bounded synthetic value-chain experiment above. Neither table function has yet been mapped conclusively to a named public EOS API.
