# `libeac.so`: paired exits for handler `0x2361D4`

Sample: Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero.

Its one exact literal predecessor supplies `ctx[0x310]=0xAFA928C3477FB7EF`. This odd state is below both `0xBC2E328BF768B8FB` and `0xE26C101262ABABC5`. The assignments in Hex-Rays therefore force `v249=v254=v255=v259=v210=0`; their dependent terms `v223`, `v225`, `v228`, `v231`, and `v233` also vanish. The remaining `v81=ctx[0x2B8]&1` and `v219` are Boolean. Inlining the unique `v220` and `v229` assignments and enumerating these two selectors in the parsed 64-bit exit/state expressions gives:

| Next state | Exit target | Six-seed observation? |
| --- | --- | --- |
| `0xD46F16FE3E672D0F` | `0xD33A8` | Yes, seeds 2–4 |
| `0xD46F16FE3E672D0F` | `0xD47A0` | No |
| `0xDE771642A69096E7` | `0xCF12C` | Yes, seeds 0–1 |

These are conservative pairs under the Boolean abstraction. IDA decodes `0xD33A8` as `B 0x2361D4`, a loop back to the same handler with a new state, `0xD47A0` as a restore gateway, and `0xCF12C` as `B 0x1ACBBC`. The loop was missed by the first two synthetic seeds; its runtime reachability is not established by the artificial contexts. Other memory/context effects remain open.

Audit files: `reports/libeac-proof-2361d4-pairs.json`, `reports/libeac-proof-2361d4-config.json`, and `reports/libeac-handler-2361d4-hexrays.c`.
