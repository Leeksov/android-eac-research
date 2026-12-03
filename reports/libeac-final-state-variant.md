# `libeac.so`: non-template ending at `0x2AC08C`

Sample: Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero.

IDA decompiles the executed span `0x2AC040..0x2AC090` as a tail of `sub_D64C8`. Let `p=*(ctx+0xE8)` and `v=*(uint64_t *)(p-48)`, where `ctx` is held in `X20`. The block makes these context writes:

| Offset | Written value |
| --- | --- |
| `+0x000` | `16` |
| `+0x0A0` | `p-32` |
| `+0x1D8` | `v` |
| `+0x2D0` | `v` |
| `+0x1C0` | `v+376` |
| `+0x258` | `v+360` |
| `+0x310` | `image_delta+522306 = 0x7ECE0` |

It then branches to `image_delta+872622 = 0xD454C`, using the established `image_delta=-0xB62` in this image. IDA shows code at `0xD454C`. Thirty-two bounded synthetic-context runs produced the same state and target while the other writes depended on `p` and `v`.

This resolves the control transfer and local write formulas for this span. Its caller, validity of `p`, and runtime reachability remain open.
