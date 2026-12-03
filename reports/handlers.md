# Handler exit-set proofs

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero.

Conservative local exit sets for the identified literal inputs of each protected handler. **Method** (same for every row): the whole Hex-Rays body is executed symbolically with 64-bit bit-vectors, `ctx+0x310` = the literal input state and `ctx+0x8` = `-0xB62`; any comparison still depending on non-literal context/memory/registers becomes a free Boolean selector, so the sets are supersets of the reachable exits, enumerated with Z3 AllSAT (cap 32). Each set was cross-checked against the six-seed synthetic corpus and extra Unicorn runs on the real bytes. This is **not** a proof of runtime reachability or of complete memory/register effects. See [04 - Handler coverage](../docs/04-handler-coverage.md).

The exact `(next state, target)` sets per literal input are in [`libeac-handler-exit-sets.json`](libeac-handler-exit-sets.json) (one entry per handler). A few handlers have dedicated narrative write-ups, linked below.

**Coverage: 448/451 handlers, 1131/1137 literal inputs.**

| Handler | Inputs | Paired | Verdict | Write-up |
| --- | ---: | ---: | --- | --- |
| `0x36554` | 3 | 3 | pairs |  |
| `0x37b14` | 2 | 2 | pairs | [libeac-third-block-derivation.md](libeac-third-block-derivation.md) |
| `0x38a7c` | 3 | 3 | pairs |  |
| `0x39a18` | 2 | 2 | pairs |  |
| `0x3a57c` | 4 | 4 | pairs | [libeac-handler-3a57c-pairs.md](libeac-handler-3a57c-pairs.md) |
| `0x3b2f4` | 4 | 4 | pairs |  |
| `0x3c330` | 2 | 2 | pairs | [libeac-divergent-handler-3c330.md](libeac-divergent-handler-3c330.md) |
| `0x3d760` | 4 | 4 | pairs |  |
| `0x3e3b8` | 2 | 2 | pairs |  |
| `0x3f3c8` | 4 | 4 | pairs | [libeac-handler-3f3c8-pairs.md](libeac-handler-3f3c8-pairs.md) |
| `0x499fc` | 2 | 2 | pairs |  |
| `0x4dc38` | 2 | 2 | pairs | [libeac-handler-4dc38-exact.md](libeac-handler-4dc38-exact.md) |
| `0x4e7f0` | 2 | 2 | pairs |  |
| `0x4f1fc` | 1 | 1 | pairs | [libeac-short-handlers-1ccc70-4f1fc.md](libeac-short-handlers-1ccc70-4f1fc.md) |
| `0x607b8` | 1 | 1 | pairs | [libeac-handler-607b8-pairs.md](libeac-handler-607b8-pairs.md) |
| `0x6178c` | 4 | 4 | pairs | [libeac-fourth-block-derivation.md](libeac-fourth-block-derivation.md) |
| `0x7298c` | 4 | 3 | mixed |  |
| `0x73530` | 3 | 3 | pairs |  |
| `0x74164` | 3 | 3 | pairs |  |
| `0x7ecec` | 4 | 4 | pairs | [libeac-handler-7ecec-pairs.md](libeac-handler-7ecec-pairs.md) |
| `0xd9ad8` | 3 | 3 | pairs |  |
| `0xdb5fc` | 2 | 2 | pairs |  |
| `0xdc4d8` | 3 | 3 | pairs |  |
| `0xdd25c` | 4 | 4 | pairs |  |
| `0xe6740` | 1 | 1 | pairs |  |
| `0xe7448` | 4 | 4 | pairs |  |
| `0xe7e8c` | 3 | 3 | pairs |  |
| `0xe8b18` | 2 | 0 | target-only |  |
| `0xe9dc8` | 2 | 2 | pairs |  |
| `0xeeba8` | 3 | 2 | mixed | [libeac-handler-eeba8-mixed.md](libeac-handler-eeba8-mixed.md) |
| `0xef550` | 3 | 3 | pairs |  |
| `0xf00ac` | 3 | 3 | pairs |  |
| `0xf11a0` | 4 | 4 | pairs |  |
| `0xf1bc8` | 4 | 4 | pairs |  |
| `0xf2460` | 1 | 1 | pairs |  |
| `0xf408c` | 4 | 4 | pairs |  |
| `0xf48a4` | 3 | 0 | target-only |  |
| `0xf5e80` | 2 | 2 | pairs |  |
| `0xf683c` | 1 | 1 | pairs |  |
| `0xf766c` | 1 | 1 | pairs |  |
| `0xf8ea4` | 2 | 0 | target-only |  |
| `0xfafdc` | 1 | 1 | pairs |  |
| `0xfd288` | 2 | 2 | pairs | [libeac-handler-fd288-pairs.md](libeac-handler-fd288-pairs.md) |
| `0xfde8c` | 2 | 2 | pairs |  |
| `0xfeecc` | 3 | 3 | pairs |  |
| `0xff9b0` | 1 | 1 | pairs |  |
| `0x100a7c` | 1 | 1 | pairs |  |
| `0x102010` | 2 | 1 | mixed |  |
| `0x103f88` | 2 | 1 | mixed |  |
| `0x105120` | 1 | 1 | pairs |  |
| `0x105f68` | 2 | 0 | target-only |  |
| `0x107554` | 1 | 1 | pairs |  |
| `0x108798` | 2 | 0 | target-only |  |
| `0x109f60` | 3 | 3 | pairs |  |
| `0x10ac18` | 2 | 2 | pairs |  |
| `0x10b400` | 3 | 3 | pairs |  |
| `0x10c3a8` | 2 | 2 | pairs |  |
| `0x10dbe8` | 1 | 1 | pairs |  |
| `0x10ed04` | 2 | 2 | pairs |  |
| `0x10f7c0` | 2 | 2 | pairs |  |
| `0x1102ac` | 1 | 1 | pairs | [libeac-handler-1102ac-computed-path.md](libeac-handler-1102ac-computed-path.md) |
| `0x111370` | 3 | 3 | pairs |  |
| `0x112068` | 3 | 2 | mixed |  |
| `0x112a7c` | 4 | 4 | pairs |  |
| `0x113770` | 1 | 1 | pairs |  |
| `0x1169e8` | 3 | 3 | pairs |  |
| `0x1172cc` | 4 | 4 | pairs |  |
| `0x1182e0` | 4 | 4 | pairs |  |
| `0x118a90` | 4 | 4 | pairs |  |
| `0x1199b4` | 4 | 4 | pairs |  |
| `0x11a28c` | 4 | 4 | pairs | [libeac-handler-11a28c-pairs.md](libeac-handler-11a28c-pairs.md) |
| `0x11ac34` | 4 | 4 | pairs |  |
| `0x11bbac` | 1 | 1 | pairs |  |
| `0x11cff4` | 1 | 1 | pairs |  |
| `0x11df90` | 1 | 1 | pairs |  |
| `0x11ea94` | 2 | 2 | pairs |  |
| `0x11f7cc` | 1 | 1 | pairs |  |
| `0x120768` | 2 | 2 | pairs |  |
| `0x1218a8` | 2 | 1 | mixed |  |
| `0x1227d8` | 1 | 0 | target-only |  |
| `0x124120` | 4 | 4 | pairs |  |
| `0x124c1c` | 1 | 1 | pairs |  |
| `0x126414` | 1 | 1 | pairs |  |
| `0x12775c` | 4 | 4 | pairs |  |
| `0x128100` | 2 | 2 | pairs |  |
| `0x128968` | 2 | 2 | pairs |  |
| `0x129650` | 4 | 4 | pairs |  |
| `0x12a184` | 4 | 4 | pairs |  |
| `0x12a9d8` | 1 | 1 | pairs |  |
| `0x12d450` | 1 | 0 | target-only | [libeac-handler-12d450-targets.md](libeac-handler-12d450-targets.md) |
| `0x12e164` | 2 | 2 | pairs |  |
| `0x1324ac` | 3 | 3 | pairs | [libeac-handler-1324ac-pairs.md](libeac-handler-1324ac-pairs.md) |
| `0x133158` | 1 | 0 | target-only | [libeac-handler-133158-targets.md](libeac-handler-133158-targets.md) |
| `0x1343a4` | 4 | 4 | pairs |  |
| `0x134d9c` | 2 | 2 | pairs |  |
| `0x1360dc` | 3 | 2 | mixed |  |
| `0x138eac` | 2 | 1 | mixed |  |
| `0x139ba8` | 3 | 3 | pairs |  |
| `0x13a528` | 3 | 2 | mixed |  |
| `0x13aab4` | 4 | 4 | pairs |  |
| `0x13b3a0` | 1 | 0 | target-only |  |
| `0x13cfe0` | 3 | 0 | target-only |  |
| `0x13e09c` | 3 | 3 | pairs |  |
| `0x13e8a8` | 2 | 2 | pairs |  |
| `0x13f9a8` | 4 | 4 | pairs | [libeac-handler-13f9a8-pairs.md](libeac-handler-13f9a8-pairs.md) |
| `0x140078` | 3 | 3 | pairs |  |
| `0x1410fc` | 2 | 0 | target-only |  |
| `0x142e08` | 2 | 2 | pairs |  |
| `0x143b98` | 1 | 1 | pairs |  |
| `0x144694` | 4 | 4 | pairs |  |
| `0x1451a4` | 4 | 4 | pairs |  |
| `0x1459b4` | 1 | 0 | target-only |  |
| `0x1489d4` | 4 | 4 | pairs |  |
| `0x149450` | 4 | 4 | pairs |  |
| `0x149e4c` | 2 | 2 | pairs |  |
| `0x14afdc` | 4 | 4 | pairs |  |
| `0x14c958` | 3 | 2 | mixed |  |
| `0x14d818` | 1 | 0 | target-only |  |
| `0x14f26c` | 1 | 0 | target-only |  |
| `0x154630` | 4 | 4 | pairs |  |
| `0x154fc4` | 4 | 4 | pairs |  |
| `0x155744` | 3 | 3 | pairs |  |
| `0x15605c` | 4 | 4 | pairs |  |
| `0x156a8c` | 2 | 2 | pairs |  |
| `0x157cd0` | 3 | 3 | pairs |  |
| `0x158494` | 1 | 1 | pairs |  |
| `0x158d94` | 3 | 3 | pairs |  |
| `0x1596bc` | 2 | 2 | pairs |  |
| `0x15a114` | 1 | 0 | target-only |  |
| `0x15ba10` | 2 | 0 | target-only |  |
| `0x15df00` | 3 | 3 | pairs |  |
| `0x1605a0` | 4 | 4 | pairs |  |
| `0x160f44` | 4 | 4 | pairs | [libeac-handler-160f44-pairs.md](libeac-handler-160f44-pairs.md) |
| `0x162a00` | 4 | 4 | pairs | [libeac-handler-162a00-pairs.md](libeac-handler-162a00-pairs.md) |
| `0x163054` | 1 | 1 | pairs |  |
| `0x164308` | 1 | 1 | pairs |  |
| `0x168c78` | 4 | 3 | mixed |  |
| `0x169e34` | 4 | 0 | target-only | [libeac-second-block-derivation.md](libeac-second-block-derivation.md) |
| `0x16a5b0` | 1 | 0 | target-only |  |
| `0x16b89c` | 4 | 4 | pairs |  |
| `0x16c0d8` | 1 | 1 | pairs |  |
| `0x16ced4` | 3 | 0 | target-only | [libeac-handler-16ced4-targets.md](libeac-handler-16ced4-targets.md) |
| `0x16f25c` | 1 | 1 | pairs |  |
| `0x172888` | 4 | 4 | pairs |  |
| `0x1730c8` | 1 | 1 | pairs | [libeac-divergent-handler-1730c8.md](libeac-divergent-handler-1730c8.md) |
| `0x173de0` | 2 | 2 | pairs |  |
| `0x1756f8` | 3 | 3 | pairs |  |
| `0x176b74` | 4 | 4 | pairs |  |
| `0x1772ec` | 3 | 3 | pairs |  |
| `0x1784e0` | 1 | 1 | pairs |  |
| `0x17a4c4` | 4 | 4 | pairs |  |
| `0x17b03c` | 1 | 1 | pairs |  |
| `0x1804b4` | 3 | 0 | target-only | [libeac-first-block-derivation.md](libeac-first-block-derivation.md) |
| `0x18117c` | 3 | 2 | mixed |  |
| `0x182018` | 1 | 1 | pairs |  |
| `0x182c74` | 2 | 2 | pairs |  |
| `0x183e8c` | 2 | 1 | mixed |  |
| `0x184eb4` | 3 | 3 | pairs |  |
| `0x185770` | 1 | 0 | target-only |  |
| `0x1870b8` | 2 | 0 | target-only |  |
| `0x188a48` | 1 | 1 | pairs |  |
| `0x18a168` | 1 | 0 | target-only |  |
| `0x18b200` | 1 | 0 | target-only |  |
| `0x18cbc0` | 3 | 3 | pairs |  |
| `0x18d6d0` | 4 | 4 | pairs |  |
| `0x18e07c` | 1 | 1 | pairs |  |
| `0x18f8ec` | 2 | 2 | pairs |  |
| `0x1912e0` | 2 | 2 | pairs |  |
| `0x19245c` | 2 | 1 | mixed |  |
| `0x19335c` | 3 | 3 | pairs |  |
| `0x193c00` | 1 | 1 | pairs |  |
| `0x194d00` | 2 | 2 | pairs |  |
| `0x195fd4` | 3 | 0 | target-only |  |
| `0x1974c0` | 3 | 3 | pairs |  |
| `0x197d9c` | 2 | 0 | unproven |  |
| `0x1990b8` | 3 | 3 | pairs |  |
| `0x19a554` | 3 | 3 | pairs |  |
| `0x19b2c4` | 2 | 2 | pairs |  |
| `0x19c4f0` | 2 | 2 | pairs |  |
| `0x19fc54` | 2 | 2 | pairs |  |
| `0x1a0c5c` | 4 | 4 | pairs |  |
| `0x1a1410` | 3 | 3 | pairs |  |
| `0x1a1fe4` | 2 | 2 | pairs |  |
| `0x1a2aa8` | 1 | 1 | pairs |  |
| `0x1a8c44` | 3 | 3 | pairs |  |
| `0x1abad4` | 4 | 4 | pairs |  |
| `0x1acbbc` | 2 | 2 | pairs |  |
| `0x1adc68` | 3 | 3 | pairs |  |
| `0x1ae95c` | 2 | 2 | pairs |  |
| `0x1b33e0` | 4 | 4 | pairs | [libeac-handler-1b33e0-pairs.md](libeac-handler-1b33e0-pairs.md) |
| `0x1b47c4` | 1 | 1 | pairs |  |
| `0x1b506c` | 3 | 3 | pairs |  |
| `0x1b5bf0` | 2 | 2 | pairs |  |
| `0x1b6c60` | 2 | 2 | pairs |  |
| `0x1b8400` | 1 | 1 | pairs |  |
| `0x1ba56c` | 3 | 3 | pairs |  |
| `0x1bb068` | 3 | 3 | pairs |  |
| `0x1bbb18` | 4 | 4 | pairs |  |
| `0x1bce04` | 2 | 1 | mixed |  |
| `0x1bdffc` | 4 | 4 | pairs |  |
| `0x1be7dc` | 3 | 2 | mixed |  |
| `0x1bf970` | 4 | 4 | pairs |  |
| `0x1c03f0` | 1 | 1 | pairs |  |
| `0x1c13ac` | 2 | 1 | mixed | [libeac-handler-1c13ac-mixed.md](libeac-handler-1c13ac-mixed.md) |
| `0x1c2c58` | 3 | 3 | pairs |  |
| `0x1c36c8` | 2 | 2 | pairs |  |
| `0x1c4a44` | 2 | 2 | pairs |  |
| `0x1c56a0` | 2 | 2 | pairs |  |
| `0x1c65f0` | 2 | 2 | pairs |  |
| `0x1c7328` | 3 | 3 | pairs |  |
| `0x1c86fc` | 2 | 2 | pairs |  |
| `0x1c9924` | 3 | 3 | pairs |  |
| `0x1caa04` | 1 | 1 | pairs |  |
| `0x1cb868` | 1 | 1 | pairs | [libeac-divergent-handler-1cb868.md](libeac-divergent-handler-1cb868.md) |
| `0x1ccc70` | 1 | 1 | pairs | [libeac-short-handlers-1ccc70-4f1fc.md](libeac-short-handlers-1ccc70-4f1fc.md) |
| `0x1ccc8c` | 3 | 3 | pairs |  |
| `0x1cd708` | 3 | 3 | pairs |  |
| `0x1ce788` | 4 | 4 | pairs | [libeac-divergent-handler-1ce788.md](libeac-divergent-handler-1ce788.md) |
| `0x1d14ac` | 4 | 4 | pairs |  |
| `0x1d2758` | 4 | 4 | pairs |  |
| `0x1d2eac` | 1 | 1 | pairs |  |
| `0x1d5788` | 4 | 4 | pairs |  |
| `0x1d6278` | 3 | 3 | pairs |  |
| `0x1d6a5c` | 4 | 4 | pairs |  |
| `0x1d7538` | 2 | 2 | pairs |  |
| `0x1d8e68` | 2 | 2 | pairs |  |
| `0x1d9bc4` | 3 | 3 | pairs | [libeac-divergent-handler-1d9bc4.md](libeac-divergent-handler-1d9bc4.md) |
| `0x1da2b4` | 2 | 2 | pairs |  |
| `0x1db2a8` | 3 | 3 | pairs |  |
| `0x1dbb2c` | 4 | 4 | pairs |  |
| `0x1dc588` | 1 | 1 | pairs |  |
| `0x1dd8ac` | 1 | 1 | pairs |  |
| `0x1dea88` | 3 | 3 | pairs |  |
| `0x1e0e64` | 4 | 4 | pairs |  |
| `0x1e1990` | 4 | 4 | pairs |  |
| `0x1e23a4` | 2 | 2 | pairs |  |
| `0x1e33b8` | 1 | 0 | target-only |  |
| `0x1e4288` | 2 | 1 | mixed |  |
| `0x1e59a4` | 4 | 4 | pairs |  |
| `0x1e68bc` | 1 | 0 | target-only |  |
| `0x1e8080` | 2 | 2 | pairs |  |
| `0x1e912c` | 3 | 3 | pairs |  |
| `0x1e9b70` | 3 | 3 | pairs |  |
| `0x1eac84` | 3 | 3 | pairs |  |
| `0x1ebc90` | 4 | 4 | pairs | [libeac-fifth-block-derivation.md](libeac-fifth-block-derivation.md) |
| `0x1ec1e4` | 3 | 3 | pairs |  |
| `0x1ee990` | 3 | 3 | pairs |  |
| `0x1ef71c` | 3 | 2 | mixed |  |
| `0x1f09d8` | 1 | 1 | pairs |  |
| `0x1f15f0` | 3 | 3 | pairs |  |
| `0x1f203c` | 2 | 1 | mixed |  |
| `0x1f391c` | 2 | 1 | mixed |  |
| `0x1f4b0c` | 3 | 2 | mixed |  |
| `0x1f585c` | 2 | 2 | pairs |  |
| `0x1f6c9c` | 3 | 3 | pairs |  |
| `0x1f74e8` | 4 | 4 | pairs |  |
| `0x1f7fd4` | 3 | 3 | pairs |  |
| `0x1f9094` | 1 | 1 | pairs |  |
| `0x201320` | 2 | 1 | mixed | [libeac-handler-201320-mixed.md](libeac-handler-201320-mixed.md) |
| `0x201a54` | 2 | 1 | mixed |  |
| `0x20309c` | 3 | 3 | pairs | [libeac-handler-20309c-pairs.md](libeac-handler-20309c-pairs.md) |
| `0x2036a4` | 2 | 2 | pairs |  |
| `0x204480` | 3 | 3 | pairs |  |
| `0x204c5c` | 4 | 4 | pairs |  |
| `0x2056d0` | 2 | 2 | pairs |  |
| `0x207024` | 4 | 4 | pairs |  |
| `0x207c14` | 3 | 3 | pairs |  |
| `0x208944` | 4 | 4 | pairs |  |
| `0x20914c` | 1 | 0 | target-only |  |
| `0x20d8a8` | 2 | 2 | pairs |  |
| `0x210718` | 3 | 3 | pairs | [libeac-handler-210718-pairs.md](libeac-handler-210718-pairs.md) |
| `0x2135bc` | 2 | 2 | pairs |  |
| `0x213dd0` | 1 | 1 | pairs |  |
| `0x21600c` | 4 | 4 | pairs | [libeac-seventh-block-derivation.md](libeac-seventh-block-derivation.md) |
| `0x219464` | 3 | 2 | mixed |  |
| `0x21a028` | 1 | 1 | pairs |  |
| `0x21e850` | 2 | 2 | pairs |  |
| `0x21ed18` | 4 | 4 | pairs |  |
| `0x21f7f0` | 3 | 3 | pairs |  |
| `0x220580` | 3 | 3 | pairs |  |
| `0x2210f8` | 3 | 3 | pairs |  |
| `0x224bb4` | 2 | 1 | mixed |  |
| `0x226244` | 1 | 1 | pairs |  |
| `0x2276a8` | 1 | 0 | target-only |  |
| `0x228850` | 4 | 4 | pairs |  |
| `0x229214` | 1 | 1 | pairs |  |
| `0x229d88` | 1 | 1 | pairs |  |
| `0x22b20c` | 4 | 4 | pairs | [libeac-handler-22b20c-pairs.md](libeac-handler-22b20c-pairs.md) |
| `0x22bd80` | 2 | 1 | mixed |  |
| `0x22cd84` | 3 | 3 | pairs |  |
| `0x22f4d8` | 2 | 2 | pairs |  |
| `0x230170` | 4 | 4 | pairs |  |
| `0x230d4c` | 4 | 4 | pairs |  |
| `0x2317d0` | 2 | 2 | pairs |  |
| `0x232644` | 3 | 3 | pairs |  |
| `0x232d60` | 1 | 1 | pairs |  |
| `0x234518` | 1 | 1 | pairs |  |
| `0x235810` | 2 | 2 | pairs |  |
| `0x2361d4` | 1 | 1 | pairs | [libeac-handler-2361d4-pairs.md](libeac-handler-2361d4-pairs.md) |
| `0x2372f0` | 2 | 2 | pairs |  |
| `0x239244` | 2 | 2 | pairs |  |
| `0x239894` | 2 | 2 | pairs |  |
| `0x23e900` | 1 | 1 | pairs |  |
| `0x23f2a4` | 4 | 4 | pairs |  |
| `0x23fa04` | 4 | 4 | pairs | [libeac-sixth-block-derivation.md](libeac-sixth-block-derivation.md) |
| `0x240060` | 1 | 1 | pairs |  |
| `0x242470` | 2 | 2 | pairs |  |
| `0x243a38` | 4 | 4 | pairs |  |
| `0x2448dc` | 2 | 2 | pairs | [libeac-divergent-handler-2448dc.md](libeac-divergent-handler-2448dc.md) |
| `0x246084` | 2 | 2 | pairs |  |
| `0x246c28` | 2 | 2 | pairs |  |
| `0x2479f8` | 4 | 4 | pairs |  |
| `0x248334` | 1 | 1 | pairs |  |
| `0x248d2c` | 3 | 3 | pairs |  |
| `0x24964c` | 3 | 2 | mixed |  |
| `0x24a2f8` | 2 | 2 | pairs |  |
| `0x24e338` | 2 | 1 | mixed | [libeac-handler-24e338-targets.md](libeac-handler-24e338-targets.md) |
| `0x24f33c` | 2 | 0 | unproven |  |
| `0x251064` | 3 | 3 | pairs |  |
| `0x2519fc` | 2 | 2 | pairs |  |
| `0x253224` | 3 | 3 | pairs |  |
| `0x253e90` | 2 | 2 | pairs |  |
| `0x25536c` | 1 | 1 | pairs |  |
| `0x255d80` | 1 | 1 | pairs | [libeac-handler-255d80-pairs.md](libeac-handler-255d80-pairs.md) |
| `0x257608` | 3 | 3 | pairs |  |
| `0x257e64` | 2 | 2 | pairs |  |
| `0x258f64` | 4 | 4 | pairs |  |
| `0x25a174` | 3 | 3 | pairs |  |
| `0x25c058` | 2 | 2 | pairs |  |
| `0x25edd0` | 1 | 1 | pairs |  |
| `0x25fbc8` | 2 | 2 | pairs |  |
| `0x260c18` | 1 | 0 | target-only |  |
| `0x262970` | 4 | 4 | pairs |  |
| `0x2631c0` | 2 | 2 | pairs |  |
| `0x264200` | 4 | 4 | pairs | [libeac-handler-264200-pairs.md](libeac-handler-264200-pairs.md) |
| `0x264794` | 4 | 4 | pairs |  |
| `0x265204` | 3 | 3 | pairs |  |
| `0x266344` | 1 | 1 | pairs |  |
| `0x2711b8` | 3 | 3 | pairs |  |
| `0x271c10` | 4 | 4 | pairs |  |
| `0x2724f8` | 2 | 2 | pairs |  |
| `0x272ec0` | 1 | 1 | pairs |  |
| `0x2754ac` | 3 | 3 | pairs |  |
| `0x2769b8` | 3 | 3 | pairs |  |
| `0x27771c` | 1 | 1 | pairs |  |
| `0x27ca80` | 2 | 2 | pairs |  |
| `0x27d25c` | 3 | 3 | pairs |  |
| `0x27db90` | 1 | 1 | pairs |  |
| `0x27f958` | 3 | 3 | pairs |  |
| `0x27ff04` | 2 | 2 | pairs | [libeac-handler-27ff04-pairs.md](libeac-handler-27ff04-pairs.md) |
| `0x280388` | 3 | 3 | pairs | [libeac-divergent-handler-280388.md](libeac-divergent-handler-280388.md) |
| `0x280964` | 1 | 1 | pairs |  |
| `0x283298` | 1 | 1 | pairs |  |
| `0x283fa0` | 4 | 4 | pairs |  |
| `0x284e0c` | 4 | 4 | pairs |  |
| `0x285550` | 2 | 2 | pairs |  |
| `0x286de4` | 2 | 1 | mixed |  |
| `0x287ddc` | 4 | 4 | pairs |  |
| `0x2893f4` | 4 | 4 | pairs |  |
| `0x289eb4` | 4 | 4 | pairs |  |
| `0x28a8dc` | 4 | 4 | pairs |  |
| `0x28b330` | 4 | 4 | pairs |  |
| `0x28be84` | 4 | 4 | pairs |  |
| `0x28d3c8` | 2 | 2 | pairs |  |
| `0x28e548` | 2 | 2 | pairs |  |
| `0x28f900` | 1 | 1 | pairs |  |
| `0x290f50` | 2 | 2 | pairs |  |
| `0x291e4c` | 3 | 2 | mixed |  |
| `0x292ee4` | 3 | 3 | pairs |  |
| `0x293d7c` | 1 | 1 | pairs |  |
| `0x295090` | 3 | 3 | pairs |  |
| `0x296e94` | 3 | 3 | pairs |  |
| `0x29760c` | 2 | 1 | mixed |  |
| `0x2982f0` | 2 | 2 | pairs |  |
| `0x298d20` | 2 | 2 | pairs |  |
| `0x29a084` | 2 | 2 | pairs |  |
| `0x29b46c` | 2 | 2 | pairs |  |
| `0x29c540` | 3 | 2 | mixed |  |
| `0x29d614` | 4 | 3 | mixed |  |
| `0x29e068` | 4 | 4 | pairs |  |
| `0x29ebc8` | 2 | 2 | pairs |  |
| `0x2a8570` | 1 | 0 | target-only |  |
| `0x2ac094` | 2 | 1 | mixed |  |
| `0x2acfac` | 2 | 2 | pairs |  |
| `0x2addb0` | 2 | 2 | pairs |  |
| `0x2aeb3c` | 3 | 3 | pairs |  |
| `0x2afdac` | 2 | 2 | pairs | [libeac-divergent-handler-2afdac.md](libeac-divergent-handler-2afdac.md) |
| `0x2b0e04` | 3 | 3 | pairs |  |
| `0x2b18b8` | 4 | 4 | pairs |  |
| `0x2b2774` | 2 | 2 | pairs |  |
| `0x2b3048` | 4 | 4 | pairs |  |
| `0x2b3a3c` | 4 | 4 | pairs |  |
| `0x2b45b0` | 3 | 3 | pairs |  |
| `0x2b52b8` | 3 | 3 | pairs |  |
| `0x2b60cc` | 3 | 3 | pairs |  |
| `0x2bd6d0` | 2 | 2 | pairs | [libeac-handler-2bd6d0-pairs.md](libeac-handler-2bd6d0-pairs.md) |
| `0x2bdab0` | 3 | 2 | mixed |  |
| `0x2be674` | 1 | 1 | pairs |  |
| `0x2bf558` | 4 | 4 | pairs |  |
| `0x2c18c8` | 1 | 1 | pairs |  |
| `0x2c397c` | 3 | 0 | target-only | [libeac-handler-2c397c-targets.md](libeac-handler-2c397c-targets.md) |
| `0x2c463c` | 2 | 2 | pairs | [libeac-handler-2c463c-pairs.md](libeac-handler-2c463c-pairs.md) |
| `0x2c4d10` | 3 | 3 | pairs |  |
| `0x2c5a40` | 3 | 3 | pairs |  |
| `0x2c6638` | 3 | 3 | pairs |  |
| `0x2c7598` | 3 | 3 | pairs |  |
| `0x2c8404` | 1 | 1 | pairs |  |
| `0x2ca214` | 4 | 4 | pairs |  |
| `0x2caed0` | 2 | 1 | mixed |  |
| `0x2ccf58` | 4 | 4 | pairs |  |
| `0x2cde30` | 2 | 2 | pairs |  |
| `0x2cec14` | 1 | 1 | pairs |  |
| `0x2d0714` | 3 | 3 | pairs |  |
| `0x2d3970` | 2 | 2 | pairs |  |
| `0x2d4490` | 4 | 4 | pairs |  |
| `0x2d4f90` | 4 | 4 | pairs |  |
| `0x2d5a58` | 2 | 2 | pairs |  |
| `0x2d734c` | 4 | 4 | pairs |  |
| `0x2dc1d8` | 4 | 4 | pairs |  |
| `0x2dcd04` | 4 | 4 | pairs |  |
| `0x2dd79c` | 4 | 4 | pairs |  |
| `0x2de04c` | 2 | 2 | pairs |  |
| `0x2dec64` | 2 | 0 | target-only |  |
| `0x2dffac` | 4 | 4 | pairs |  |
| `0x2e0d58` | 2 | 1 | mixed |  |
| `0x2e1f0c` | 4 | 4 | pairs |  |
| `0x2e26f8` | 2 | 2 | pairs |  |
| `0x2e3934` | 3 | 1 | mixed |  |
| `0x2e6390` | 3 | 3 | pairs |  |
| `0x2ea1f4` | 4 | 4 | pairs |  |
| `0x2ead38` | 2 | 1 | mixed |  |
| `0x2ebf44` | 3 | 3 | pairs |  |
| `0x2ecddc` | 2 | 1 | mixed |  |
| `0x2ef284` | 1 | 1 | pairs |  |
| `0x2f0774` | 2 | 2 | pairs |  |
| `0x2f3420` | 3 | 3 | pairs |  |
| `0x2f3da0` | 4 | 4 | pairs |  |
| `0x2f4a94` | 2 | 2 | pairs |  |
| `0x2f568c` | 2 | 0 | unproven |  |
| `0x2f64ac` | 1 | 1 | pairs |  |
| `0x2f7b38` | 4 | 4 | pairs |  |
| `0x2f87ec` | 3 | 0 | target-only | [libeac-handler-2f87ec-targets.md](libeac-handler-2f87ec-targets.md) |
| `0x2f9554` | 2 | 2 | pairs |  |
| `0x2fa520` | 2 | 2 | pairs |  |
| `0x2fae78` | 1 | 1 | pairs |  |
| `0x2fc03c` | 2 | 2 | pairs |  |
| `0x2fcd18` | 2 | 2 | pairs |  |
| `0x2fdf84` | 4 | 4 | pairs |  |
| `0x2feb40` | 4 | 4 | pairs |  |
| `0x2ff3d0` | 3 | 3 | pairs |  |
| `0x2ffbc8` | 1 | 0 | target-only |  |
