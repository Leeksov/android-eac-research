# Handler `0x162A00`: paired exits for four literal inputs

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero.

IDA decompiled the handler through its state write at `0x163040` and terminal `BR X0`. Four known odd literal inputs enter it. Comparisons with `0xAC137C6A095E8445`, `0xB94C8256346F5FB5`, and `0xBC977734110BF045` fix the tail selectors `v37`, `v27`, and `v40`. The remaining `v36` is a Boolean conjunction of encoded equalities gated by the first threshold. Inlining the tail target and next-state expressions with `ctx+0x8=-0xB62` gives these conservative paired sets:

| Literal input | Next state | Exit target |
| --- | --- | --- |
| `0xFD5027D55A8D7BDB` | `0x6B120` | `0xCA84C` |
| `0x9C5BCD98A4597B5F` | `0x6014C` | `0xC8A3C` |
| `0xAE8FA88E9005FD59` | `0xD4D70` or `0x4B53416DBA79D131` | `0xC913C` or `0xD24A0`, respectively |
| `0xBAD3769341ABA6A9` | `0xFFFFFFFFFFFFFF60` | `0xC833C` |

All six-seed synthetic outcomes are inside these sets. `0xC833C` is the restore-for-call continuation; the other targets are code or `ADR X17` gateways in IDA's static image. The unsampled alternative is permitted by the Boolean abstraction, not proven Android-runtime behavior. Other context effects remain open. Evidence: `outputs/libeac-proof-162a00-pairs.json`, matching config, IDA pseudocode, six-seed traces, and the graph.
