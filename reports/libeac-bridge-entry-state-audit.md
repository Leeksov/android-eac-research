# Bridge entry-state audit

Sample: Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero.

The earlier bridge index used the **previous recognized handler's exit state** as a proxy for a bridge's input. I replayed all 6,822 continuous-context synthetic paths, captured `ctx+0x310` at all eighteen state-changing bridge function entries, and matched entries to state writes by event order within each handler interval. Every replay reproduced the saved handler sequence. All 1,870 writes at these sites paired with entries; twelve additional function entries stopped before their write. The context pointer remained stable on the previously measured changed-handler links.

| State-write site | Bridge start | Entry/write events | Prior exit differs from bridge entry | Actual entry states |
| --- | --- | ---: | ---: | --- |
| `0xDE84C` | `0xDDDE8` | 264 | 0 | `0xABC3D364782A73D7`, `0xDDE3D44B110FAF07` |
| `0xE6734` | `0xE4EC4` | 198 | 174 | `0x23060D93A2F7E195`, `0xD3AFFEF6AC109C05` |
| `0x1B4784` | `0x1B3A08` | 192 | 168 | `0x25704D6BA4BBFCC7`, `0x515D38E151BFAFA9` |
| `0x289358` | `0x2888EC` | 146 | 0 | Four states listed in `reports/libeac-bridge-2888ec-mixed.md` |
| `0x18F8E0` | `0x18E8AC` | 90 | 0 | `0xBFA93D5F433B8977` |
| `0x1ABABC` | `0x1A9AC8` | 84 | 72 | `0x8AF57ACC31BEA2B7`, `0xEA332789123694C3` |
| `0x2EF194` | `0x2EDD30` | 484 | 46 | `0x5B78AD7E770A9A3D` |
| `0x22F28C` | `0x22DE74` | 24 | 0 | `0x5A87F9A9592C30BD`, `0xE1D3E5725BE39289` |
| `0x2423D4` | `0x2412A4` | 186 | 0 | `0x9FDAA9F6131CCB9F`, `0xE7E529AD94812DAD` |
| `0x271110` | `0x2701B4` | 24 | 0 | `0x31A28AB51D8AC565`, `0x5B7E7A1C46AE70FB` |
| `0xE4EB4` | `0xDFE78` | 96 | 90 | `0x648FC7947108BEC1`, `0xF4FB47BDA3D75EFB` |
| `0x1489C8` | `0x1478B4` | 12 | 0 | `0x10C512B52A278AE9`, `0x94E4296284A4D207` |
| `0x21889C` | `0x216800` | 26 | 0 | Four states in `reports/libeac-bridge-state-index.json` |
| `0x2193EC` | `0x218914` | 12 | 6 | `0x216AE1E042F2B129` |
| `0x2012CC` | `0x2003F0` | 10 | 0 | `0x2DF977CE9F9308C9`, `0xDF4D825A02828E89` |
| `0x224B98` | `0x2225F8` | 10 | 0 | `0x2EF4BCCB21A6C373` |
| `0xDFE6C` | `0xDE858` | 6 | 0 | `0x987C4EB11B69B72F` |
| `0x1169D8` | `0x11470C` | 6 | 0 | `0xC08C9F58111AFC73` |

Thus **556 of 1,870** audited bridge writes followed a preceding recognized handler exit with a different state. Multiple bridge routines may run before the audited bridge. In one continuous synthetic path, `0x188A48` exits with `0xA3E86EBCB1E01FEA`; writes at `0xDB5F0` and twice at `0x2575D8` change the state to `0xEA332789123694C3` before entry to `0x1A9AC8`, which then writes `0xE556DFD8F734C969` at `0x1ABABC`. IDA confirms all three addresses are `STR` instructions to the context state slot.

Seventeen of the eighteen audited bridges have exit proofs covering **every state actually seen at their function entries**. Two proof reports also analyze an additional state taken from a preceding handler exit that was rewritten before the bridge in these paths. No audited write falls outside a paired next-state set for its actual entry state. At `0x2EF194`, repeated self-loops can execute the same state write over 70 times per run; the audit records every entry rather than truncating at the earlier 32-entry observation cap. Six entries at that site and six at `0xE4EB4` were stopped before their state write by the bounded execution limit; there were no writes without a matched entry.

This corrects the interpretation of earlier synthetic evidence; it does not establish Android runtime reachability or complete bridge behavior. Machine-readable replay results are in `reports/libeac-bridge-entry-state-audit.json`. The bridge index now lists actual entry states separately from preceding handler exit states for these six sites.
