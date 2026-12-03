# `libeac.so`: target set for handler `0x133158`

Sample: Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero.

One exact state-setting predecessor enters this handler with literal `0x5D4AE59B61AB2E59`. The indirect exit is at `0x1343A0`. Its Hex-Rays exit expression was parsed into 64-bit Z3, and thirteen uniquely assigned locals in the straight-line tail were inlined in dependency order. IDA shows the seven remaining inputs `v121`, `v133`, `v162`, `v201`, `v218`, `v231`, and `v242` are one-bit values or Boolean expressions.

Exhaustive enumeration of their 128 combinations gives the conservative target set:

`0xC9A84`, `0xCC680`, `0xCD378`, `0xCE728`, `0xD09E8`, `0xD1A6C`, `0xD6464`, `0xD73EC`.

Two bounded synthetic-context runs selected `0xC9A84` and `0xD1A6C`, both within the set. IDA marks the sampled targets as code. The unsampled `0xD09E8` and `0xD6464` remain undefined in IDA; their bytes decode as direct branches, but they have not been reclassified without an entry-derived trace.

This is a **target-only** proof under the stated Boolean bounds. Reachability of each alternative, the write to `context+0x310`, and other memory/register effects remain unresolved.
