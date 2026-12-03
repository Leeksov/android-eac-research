# EOS anti-cheat notification registries

The ten public AddNotify/RemoveNotify implementations below manipulate EOS SDK local containers. This identifies registration storage, not later callback delivery or raw `libeac` calls.

| Notification | Add implementation | Remove implementation | Local container |
| --- | --- | --- | --- |
| `MessageToServer` | `0x996938` | `0x996d74` | `service+0x1C0` |
| `MessageToPeer` | `0x99707c` | `0x9974bc` | `*(service+0x300)+0x18` |
| `PeerActionRequired` | `0x99768c` | `0x997acc` | `*(service+0x300)+0x28` |
| `PeerAuthStatusChanged` | `0x997c9c` | `0x9980dc` | `*(service+0x300)+0x38` |
| `ClientIntegrityViolated` | `0x9982ac` | `0x9986e8` | `service+0x1E0` |
