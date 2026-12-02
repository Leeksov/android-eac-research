# Six-seed differential check of exact thunk inputs

Sample: Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero.

I ran four additional bounded synthetic contexts (seeds 2–5) for each of the 1,137 exact literal-state inputs, preserving the original two-seed data separately. All 4,548 additional runs reached their expected terminal instruction. Four inputs produced pairs absent from seeds 0–1:

| Handler | Input state | New observation |
| --- | --- | --- |
| `0x2361D4` | `0xAFA928C3477FB7EF` | Next state `0xD46F16FE3E672D0F`, target `0xD33A8` (previously `0xDE771642A69096E7`, `0xCF12C`) |
| `0x1C13AC` | `0x609DAA8EF3418F11` | Next state `0x72720`, target `0xD385C` (previously `0xE0EDC2442CF19E55`, `0xD701C`) |
| `0x2C397C` | `0xB423158CC3FB41B` | Four additional next-state values with the same target `0xD38A8` |
| `0x16CED4` | `0x6540126163A266CD` | Four additional next-state values with the same target `0xD16D4` |

The first two rows were stable under seeds 0–1 and are now divergent. The last two were already divergent because their next states differed across those seeds. No additional run fell outside any of the currently derived paired or target-only sets, including the later proof for `0x1C13AC`. This is a consistency check against more artificial contexts; it does not prove that the sets are exhaustive or that any observed path occurs in the Android app.

The full per-seed result is `outputs/libeac-expanded-samples-2-5.json`. The evidence-labelled graph now includes all six seeds per input and records the contributing seed numbers for each distinct pair.

Subsequent Z3 analysis of `0x2361D4` includes its newly observed loop pair in a three-pair conservative set; see `outputs/libeac-handler-2361d4-pairs.md`.
