# EOS anti-cheat client wrapper offsets

IDA-decompiled public `EOS_AntiCheatClient_*` exports dispatch through an implementation object vtable. This maps wrapper names to offsets, not yet to `libeac` table slots.

| Public wrapper | Export | Vtable offset |
| --- | --- | --- |
| `EOS_AntiCheatClient_AddNotifyMessageToServer` | `0xf0423c` | `0xb8` |
| `EOS_AntiCheatClient_RemoveNotifyMessageToServer` | `0xf042a8` | `0xc0` |
| `EOS_AntiCheatClient_AddNotifyMessageToPeer` | `0xf042fc` | `0xc8` |
| `EOS_AntiCheatClient_RemoveNotifyMessageToPeer` | `0xf04368` | `0xd0` |
| `EOS_AntiCheatClient_AddNotifyPeerActionRequired` | `0xf043bc` | `0xd8` |
| `EOS_AntiCheatClient_RemoveNotifyPeerActionRequired` | `0xf04428` | `0xe0` |
| `EOS_AntiCheatClient_AddNotifyPeerAuthStatusChanged` | `0xf0447c` | `0xe8` |
| `EOS_AntiCheatClient_RemoveNotifyPeerAuthStatusChanged` | `0xf044e8` | `0xf0` |
| `EOS_AntiCheatClient_AddNotifyClientIntegrityViolated` | `0xf0453c` | `0xf8` |
| `EOS_AntiCheatClient_RemoveNotifyClientIntegrityViolated` | `0xf045a8` | `0x100` |
| `EOS_AntiCheatClient_BeginSession` | `0xf045fc` | `0x108` |
| `EOS_AntiCheatClient_EndSession` | `0xf04664` | `0x110` |
| `EOS_AntiCheatClient_PollStatus` | `0xf046cc` | `0x118` |
| `EOS_AntiCheatClient_GetSystemConfig` | `0xf0473c` | `0x120` |
| `EOS_AntiCheatClient_Reserved02` | `0xf047a8` | `0x128` |
| `EOS_AntiCheatClient_GetModuleBuildId` | `0xf04810` | `0x130` |
| `EOS_AntiCheatClient_GetSystemRequirementStatus` | `0xf0487c` | `0x138` |
| `EOS_AntiCheatClient_GetPersistentSetting` | `0xf048ec` | `0x140` |
| `EOS_AntiCheatClient_SetPersistentSetting` | `0xf04958` | `0x148` |
| `EOS_AntiCheatClient_AddExternalIntegrityCatalog` | `0xf049c0` | `0x150` |
| `EOS_AntiCheatClient_ReceiveMessageFromServer` | `0xf04a28` | `0x158` |
| `EOS_AntiCheatClient_GetProtectMessageOutputLength` | `0xf04a90` | `0x160` |
| `EOS_AntiCheatClient_ProtectMessage` | `0xf04afc` | `0x168` |
| `EOS_AntiCheatClient_UnprotectMessage` | `0xf04b6c` | `0x170` |
| `EOS_AntiCheatClient_RegisterPeer` | `0xf04bdc` | `0x178` |
| `EOS_AntiCheatClient_UnregisterPeer` | `0xf04c44` | `0x180` |
| `EOS_AntiCheatClient_ReceiveMessageFromPeer` | `0xf04cac` | `0x188` |
