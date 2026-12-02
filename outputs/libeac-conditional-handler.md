# `libeac.so`: conditional handler `0x19B2C4`

Sample: Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero.

Two exact state-setting predecessors enter this handler: `0xB028B733D68792EB` and `0xF8C68CC0F9EC393F`. Unlike the other 450 candidate handlers, the first control-flow instruction is an internal `CBZ X0` at `0x19B598`. Both arms continue through a later state write at `0x19C4E4` and `BR X0` at `0x19C4EC`.

IDA initially marked the executed instruction at `0x19B438` as data. A bounded trace from both literal inputs reached it, and its bytes decode to `EOR X9,X8,X9`; after reclassifying it, Hex-Rays covered the full handler.

| Input state | Pair observed in 16 synthetic-context runs | Gateway after exit |
| --- | --- | --- |
| `0xB028B733D68792EB` | `(next state 0x52488, target 0xC88F4)` | Restores context, then `BR X16`. |
| `0xF8C68CC0F9EC393F` | `(next state 0x6E340, target 0xCBBBC)` | Restores context, then `BLR X16`. |

These are reproducible differential observations, **not** proven complete transition sets. The real caller's context, the `CBZ` zero arm, the indirect `X16` targets, and the handler's other effects remain to be established.
