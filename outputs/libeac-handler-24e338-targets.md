# `libeac.so`: target sets for handler `0x24E338`

Sample: Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero.

Two exact state-setting predecessors enter this handler. Its indirect exit is at `0x24F338`. The Hex-Rays exit expression was parsed into 64-bit Z3; eight single-assignment locals were inlined in dependency order. The comparison with `0x94C2EE1E2C7F928D` forces `v126=1` for the first odd literal and `v126=v124=0` for the second. IDA shows that remaining `v86`, `v74`, `v122`, `v199`, and (where applicable) `v124` are Boolean.

Exhaustive enumeration under these constraints gives conservative target sets:

| Input state | Possible target addresses | Sampled targets |
| --- | --- | --- |
| `0xC2E0212D9EA55FBB` | `0xCC448`, `0xD7810` | `0xCC448` |
| `0x69051BCF01F593AD` | `0xCCE30`, `0xCD2D0`, `0xD4230`, `0xD7810`, `0xD859C` | `0xCCE30`, `0xCD2D0` |

The sampled addresses lie within the sets. IDA marks the sampled targets as code. The unsampled alternative `0xD7810` remains undefined in IDA; its bytes decode as `B 0x2CDE30`, so it is retained as a candidate without reclassification.

## Partial next-state proof

For the high input literal `0xC2E0212D9EA55FBB`, the write to `context+0x310` was also parsed and eight additional uniquely assigned locals were inlined. The same Boolean constraints prove two *paired* transitions:

| Next state | Target |
| --- | --- |
| `0x4C100` | `0xCC448` |
| `0xEC3A5C26FBE0547F` | `0xD7810` |

The synthetic sample selected the first pair. For the low literal `0x69051BCF01F593AD`, the next-state expression still depends on `v149`, `v146`, and `v145` on some selector combinations; their values are not bounded by the current proof. Thus this handler has a paired proof for **one** input and a target-only proof for the other. Reachability of alternatives and other memory/register effects remain unresolved.
