# EOS anti-cheat client public method status

All 27 exports are mapped to their concrete EOS SDK implementation. Ten have a conditional direct raw `libeac` call, one checks raw-slot presence, and sixteen are classified by visible local work. No row proves runtime invocation or server policy.

| Public method | EOS implementation | Current relationship to libeac |
| --- | --- | --- |
| `EOS_AntiCheatClient_AddNotifyMessageToServer` | `0x996938` | EOS-local notification registry: no direct call in inspected implementation; later delivery unresolved |
| `EOS_AntiCheatClient_RemoveNotifyMessageToServer` | `0x996d74` | EOS-local notification registry: no direct call in inspected implementation; later delivery unresolved |
| `EOS_AntiCheatClient_AddNotifyMessageToPeer` | `0x99707c` | EOS-local notification registry: no direct call in inspected implementation; later delivery unresolved |
| `EOS_AntiCheatClient_RemoveNotifyMessageToPeer` | `0x9974bc` | EOS-local notification registry: no direct call in inspected implementation; later delivery unresolved |
| `EOS_AntiCheatClient_AddNotifyPeerActionRequired` | `0x99768c` | EOS-local notification registry: no direct call in inspected implementation; later delivery unresolved |
| `EOS_AntiCheatClient_RemoveNotifyPeerActionRequired` | `0x997acc` | EOS-local notification registry: no direct call in inspected implementation; later delivery unresolved |
| `EOS_AntiCheatClient_AddNotifyPeerAuthStatusChanged` | `0x997c9c` | EOS-local notification registry: no direct call in inspected implementation; later delivery unresolved |
| `EOS_AntiCheatClient_RemoveNotifyPeerAuthStatusChanged` | `0x9980dc` | EOS-local notification registry: no direct call in inspected implementation; later delivery unresolved |
| `EOS_AntiCheatClient_AddNotifyClientIntegrityViolated` | `0x9982ac` | EOS-local notification registry: no direct call in inspected implementation; later delivery unresolved |
| `EOS_AntiCheatClient_RemoveNotifyClientIntegrityViolated` | `0x9986e8` | EOS-local notification registry: no direct call in inspected implementation; later delivery unresolved |
| `EOS_AntiCheatClient_BeginSession` | `0x9989f0` | direct_fallback_call: raw 0x10 -> 0x4b57c via 0x9a3f78 |
| `EOS_AntiCheatClient_EndSession` | `0x99c790` | direct_fallback_call: raw 0x18 -> 0x4b684 via 0x9a3fa0 |
| `EOS_AntiCheatClient_PollStatus` | `0x99ccf0` | EOS-local status/event processing: raw poll-like bridge +0x8 may be used elsewhere; direct relation unresolved |
| `EOS_AntiCheatClient_GetSystemConfig` | `0x99dccc` | direct_fallback_call: raw 0xd0 -> 0x4bb40 via 0x9a4124 |
| `EOS_AntiCheatClient_Reserved02` | `0x99df74` | presence_check_then_queue: raw 0xd8 -> 0x4bb48 via 0x9a415c |
| `EOS_AntiCheatClient_GetModuleBuildId` | `0x99e29c` | direct_fallback_call: raw 0xe0 -> 0x4bb50 via 0x9a45e8 |
| `EOS_AntiCheatClient_GetSystemRequirementStatus` | `0x99e544` | direct_fallback_call: raw 0xe8 -> 0x4bb70 via 0x9a4620 |
| `EOS_AntiCheatClient_GetPersistentSetting` | `0x99e828` | fixed status for API version 1: direct implementation returns 16 on version-1 branch |
| `EOS_AntiCheatClient_SetPersistentSetting` | `0x99eabc` | fixed status for API version 1: direct implementation returns 16 on version-1 branch |
| `EOS_AntiCheatClient_AddExternalIntegrityCatalog` | `0x99ed50` | direct_fallback_call: raw 0x28 -> 0x4b760 via 0x9a3ff0 |
| `EOS_AntiCheatClient_ReceiveMessageFromServer` | `0x99eff8` | direct_fallback_call: raw 0x30 -> 0x4b768 via 0x9a4014 |
| `EOS_AntiCheatClient_GetProtectMessageOutputLength` | `0x99f2e0` | direct_fallback_call: raw 0x38 -> 0x4b7d4 via 0x9a4038 |
| `EOS_AntiCheatClient_ProtectMessage` | `0x99f340` | direct_fallback_call: raw 0x40 -> 0x4b810 via 0x9a4060 |
| `EOS_AntiCheatClient_UnprotectMessage` | `0x99f400` | direct_fallback_call: raw 0x48 -> 0x4b980 via 0x9a408c |
| `EOS_AntiCheatClient_RegisterPeer` | `0x99f4c0` | peer-subsystem setup and bookkeeping: nested helper effects and raw slot relation unresolved |
| `EOS_AntiCheatClient_UnregisterPeer` | `0x9a012c` | peer-subsystem lookup/removal: uses service+0x300 peer subsystem and +0x48 registry offset |
| `EOS_AntiCheatClient_ReceiveMessageFromPeer` | `0x9a04e4` | peer-subsystem message handling: helper validates peer/message state; raw slot relation unresolved |
