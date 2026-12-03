# Remaining EOS anti-cheat client methods

These 16 public methods have no proved direct raw-table fallback in their inspected implementation. This inventory records visible EOS SDK work; nested helper and callback-delivery paths remain to be reversed.

| Public method | EOS implementation | Visible local work |
| --- | --- | --- |
| `EOS_AntiCheatClient_AddNotifyMessageToServer` | `0x996938` | EOS-local notification registry; `service+0x1C0` |
| `EOS_AntiCheatClient_RemoveNotifyMessageToServer` | `0x996d74` | EOS-local notification registry; `service+0x1C0` |
| `EOS_AntiCheatClient_AddNotifyMessageToPeer` | `0x99707c` | EOS-local notification registry; `*(service+0x300)+0x18` |
| `EOS_AntiCheatClient_RemoveNotifyMessageToPeer` | `0x9974bc` | EOS-local notification registry; `*(service+0x300)+0x18` |
| `EOS_AntiCheatClient_AddNotifyPeerActionRequired` | `0x99768c` | EOS-local notification registry; `*(service+0x300)+0x28` |
| `EOS_AntiCheatClient_RemoveNotifyPeerActionRequired` | `0x997acc` | EOS-local notification registry; `*(service+0x300)+0x28` |
| `EOS_AntiCheatClient_AddNotifyPeerAuthStatusChanged` | `0x997c9c` | EOS-local notification registry; `*(service+0x300)+0x38` |
| `EOS_AntiCheatClient_RemoveNotifyPeerAuthStatusChanged` | `0x9980dc` | EOS-local notification registry; `*(service+0x300)+0x38` |
| `EOS_AntiCheatClient_AddNotifyClientIntegrityViolated` | `0x9982ac` | EOS-local notification registry; `service+0x1E0` |
| `EOS_AntiCheatClient_RemoveNotifyClientIntegrityViolated` | `0x9986e8` | EOS-local notification registry; `service+0x1E0` |
| `EOS_AntiCheatClient_PollStatus` | `0x99ccf0` | EOS-local status/event processing; `sub_99D0F4` |
| `EOS_AntiCheatClient_GetPersistentSetting` | `0x99e828` | fixed status for API version 1; `sub_99B6B0` |
| `EOS_AntiCheatClient_SetPersistentSetting` | `0x99eabc` | fixed status for API version 1; `sub_99B6B0` |
| `EOS_AntiCheatClient_RegisterPeer` | `0x99f4c0` | peer-subsystem setup and bookkeeping; `a1 + 752` |
| `EOS_AntiCheatClient_UnregisterPeer` | `0x9a012c` | peer-subsystem lookup/removal; `sub_9DD60C` |
| `EOS_AntiCheatClient_ReceiveMessageFromPeer` | `0x9a04e4` | peer-subsystem message handling; `sub_9A0784` |
