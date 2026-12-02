# `libeac` interface table inventory

Baseline synthetic GetInterface options return a 240-byte table. This lists each slot and its IDA-verified local behavior; public EOS API mapping and runtime reachability remain open.

| Offset | Value | IDA name | Static behavior |
| --- | --- | --- | --- |
| `0x0` | `0x6` | `—` | requested interface version (6 in baseline) |
| `0x8` | `0x4b3b8` | `sub_4B3B8` | iterates pending records and invokes registered callbacks when global mode is 1/2 |
| `0x10` | `0x4b57c` | `sub_4B57C` | protected mode-setup path via 0xCD708/0x60248/0x1324AC; tested arg+0x10 values 1/2 write global mode 1/2 |
| `0x18` | `0x4b684` | `sub_4B684` | when global mode is 1/2, runs cleanup, resets mode/callback globals, returns 0; otherwise returns 12001 |
| `0x20` | `0x4b6dc` | `sub_4B6DC` | validates three arguments; delegates with a local record |
| `0x28` | `0x4b760` | `sub_4B760` | returns constant 16 |
| `0x30` | `0x4b768` | `sub_4B768` | validates buffer arguments and mode; delegates to sub_4CDF0 |
| `0x38` | `0x4b7d4` | `sub_4B7D4` | queries a mode-dependent integer result |
| `0x40` | `0x4b810` | `sub_4B810` | validates arguments; delegates to sub_62C48 and maps result codes |
| `0x48` | `0x4b980` | `sub_4B980` | validates arguments; delegates to sub_62E44 and maps result codes |
| `0x50` | `0x4baf0` | `sub_4BAF0` | returns constant 16 |
| `0x58` | `0x4baf8` | `sub_4BAF8` | returns constant 16 |
| `0x60` | `0x4bb00` | `sub_4BB00` | returns constant 16 |
| `0x68` | `0x4bb08` | `sub_4BB08` | returns constant 16 |
| `0x70` | `0x4bb10` | `sub_4BB10` | returns constant 16 |
| `0x78` | `0x4bb18` | `nullsub_33` | single RET instruction |
| `0x80` | `0x4bb1c` | `nullsub_34` | single RET instruction |
| `0x88` | `0x4bb20` | `nullsub_35` | single RET instruction |
| `0x90` | `0x4bb24` | `nullsub_36` | single RET instruction |
| `0x98` | `0x4bb28` | `nullsub_37` | single RET instruction |
| `0xa0` | `0x4bb2c` | `nullsub_38` | single RET instruction |
| `0xa8` | `0x4bb30` | `nullsub_39` | single RET instruction |
| `0xb0` | `0x4bb34` | `nullsub_40` | single RET instruction |
| `0xb8` | `0x4bb38` | `nullsub_41` | single RET instruction |
| `0xc0` | `0x0` | `—` | null table entry |
| `0xc8` | `0x4bb3c` | `nullsub_42` | single RET instruction |
| `0xd0` | `0x4bb40` | `sub_4BB40` | returns constant 16 |
| `0xd8` | `0x4bb48` | `sub_4BB48` | returns constant 16 |
| `0xe0` | `0x4bb50` | `sub_4BB50` | writes -1 to an output integer on valid args, then returns 0 |
| `0xe8` | `0x4bb70` | `sub_4BB70` | checks whether one bit is set in an input field; returns 16 or 10 |

Ten public EOS methods have a proven **conditional** direct-call route to these raw slots through the EOS service adapter; `Reserved02` checks slot presence without a direct call. See `outputs/libeac-eos-raw-adapter-map.md`. Other public methods and nonnull inner-object routes remain open.
