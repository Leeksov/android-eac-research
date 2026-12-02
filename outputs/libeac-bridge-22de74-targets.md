# Bridge `0x22DE74`: target sets for two actual entry states

Sample: Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero.

IDA defines `0x22DE74..0x22F298`. It reads the context state, writes a new value at `0x22F28C: STR X8,[X20,#0x310]`, and exits through `BR X0`. The six-seed continuous-context audit found two actual bridge-entry states: `0x5A87F9A9592C30BD` (18 writes changing the next handler's input) and `0xE1D3E5725BE39289` (six writes).

The comparison `state > 0xB16D9FCD02E555B5` fixes `v215=0` and `v218=0` for the lower state; for the higher odd state it fixes `v215=1` while `v218` remains Boolean. Inlining nine tail locals into the Hex-Rays terminal expression and exhaustively enumerating the remaining Boolean selectors in 64-bit Z3 gives these conservative **target-only** sets:

| Actual bridge-entry state | Possible exit targets |
| --- | --- |
| `0x5A87F9A9592C30BD` | `0xCF940`, `0xCFDAC`, `0xD0B40`, `0xD167C`, `0xD33A8`, `0xD701C` |
| `0xE1D3E5725BE39289` | `0xD0B40`, `0xD167C`, `0xD701C`, `0xD830C` |

Six standalone synthetic calls per state selected `0xD701C` and wrote `0xE0EDC2442CF19E55`. A continuous-context trace entering with the higher state instead wrote `0x72980` and exited through `0xD0B40`, which is still inside the derived target set. This shows that the same state can produce different bridge outcomes when other saved-context fields differ. The next-state expression retains context-derived values, so no complete paired set is claimed.

IDA decodes the target addresses as direct branches or restore-for-call gateways. `0xCFDAC` was recovered from an IDA data item as `B 0x1C56A0`. Alternative targets are not proven reachable from real app states, and other bridge effects remain open. Audit files: `outputs/libeac-proof-bridge-22de74-targets.json`, its config, IDA pseudocode, and standalone synthetic samples.
