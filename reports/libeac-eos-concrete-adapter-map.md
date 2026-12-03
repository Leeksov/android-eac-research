# EOS anti-cheat client concrete implementations

The platform factory stores a service object with vtable `0x23468F8` in the anti-cheat handle slot. Public wrappers dispatch through this vtable. The last column identifies the implementation entry, not yet its raw `libeac` slot.

| Public wrapper | Vtable offset | EOS SDK implementation |
| --- | --- | --- |
| `EOS_AntiCheatClient_AddNotifyMessageToServer` | `0xb8` | `0x996938` |
| `EOS_AntiCheatClient_RemoveNotifyMessageToServer` | `0xc0` | `0x996d74` |
| `EOS_AntiCheatClient_AddNotifyMessageToPeer` | `0xc8` | `0x99707c` |
| `EOS_AntiCheatClient_RemoveNotifyMessageToPeer` | `0xd0` | `0x9974bc` |
| `EOS_AntiCheatClient_AddNotifyPeerActionRequired` | `0xd8` | `0x99768c` |
| `EOS_AntiCheatClient_RemoveNotifyPeerActionRequired` | `0xe0` | `0x997acc` |
| `EOS_AntiCheatClient_AddNotifyPeerAuthStatusChanged` | `0xe8` | `0x997c9c` |
| `EOS_AntiCheatClient_RemoveNotifyPeerAuthStatusChanged` | `0xf0` | `0x9980dc` |
| `EOS_AntiCheatClient_AddNotifyClientIntegrityViolated` | `0xf8` | `0x9982ac` |
| `EOS_AntiCheatClient_RemoveNotifyClientIntegrityViolated` | `0x100` | `0x9986e8` |
| `EOS_AntiCheatClient_BeginSession` | `0x108` | `0x9989f0` |
| `EOS_AntiCheatClient_EndSession` | `0x110` | `0x99c790` |
| `EOS_AntiCheatClient_PollStatus` | `0x118` | `0x99ccf0` |
| `EOS_AntiCheatClient_GetSystemConfig` | `0x120` | `0x99dccc` |
| `EOS_AntiCheatClient_Reserved02` | `0x128` | `0x99df74` |
| `EOS_AntiCheatClient_GetModuleBuildId` | `0x130` | `0x99e29c` |
| `EOS_AntiCheatClient_GetSystemRequirementStatus` | `0x138` | `0x99e544` |
| `EOS_AntiCheatClient_GetPersistentSetting` | `0x140` | `0x99e828` |
| `EOS_AntiCheatClient_SetPersistentSetting` | `0x148` | `0x99eabc` |
| `EOS_AntiCheatClient_AddExternalIntegrityCatalog` | `0x150` | `0x99ed50` |
| `EOS_AntiCheatClient_ReceiveMessageFromServer` | `0x158` | `0x99eff8` |
| `EOS_AntiCheatClient_GetProtectMessageOutputLength` | `0x160` | `0x99f2e0` |
| `EOS_AntiCheatClient_ProtectMessage` | `0x168` | `0x99f340` |
| `EOS_AntiCheatClient_UnprotectMessage` | `0x170` | `0x99f400` |
| `EOS_AntiCheatClient_RegisterPeer` | `0x178` | `0x99f4c0` |
| `EOS_AntiCheatClient_UnregisterPeer` | `0x180` | `0x9a012c` |
| `EOS_AntiCheatClient_ReceiveMessageFromPeer` | `0x188` | `0x9a04e4` |
