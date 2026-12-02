# EOS service to raw libeac table

The service stores the 240-byte table at offset `+0x1F0`. Ten mapped public methods call a raw slot when the inner object pointer at `+0x2E0` is null. `Reserved02` only checks whether its raw slot is present and queues work; it does not call that slot directly. Other paths dispatch through the inner object.

| Public EOS method | EOS implementation | Bridge | Raw table slot | Raw libeac address | Use |
| --- | --- | --- | --- | --- | --- |
| `EOS_AntiCheatClient_BeginSession` | `0x9989f0` | `0x9a3f78` | `0x10` | `0x4b57c` | `direct_fallback_call` |
| `EOS_AntiCheatClient_EndSession` | `0x99c790` | `0x9a3fa0` | `0x18` | `0x4b684` | `direct_fallback_call` |
| `EOS_AntiCheatClient_AddExternalIntegrityCatalog` | `0x99ed50` | `0x9a3ff0` | `0x28` | `0x4b760` | `direct_fallback_call` |
| `EOS_AntiCheatClient_ReceiveMessageFromServer` | `0x99eff8` | `0x9a4014` | `0x30` | `0x4b768` | `direct_fallback_call` |
| `EOS_AntiCheatClient_GetProtectMessageOutputLength` | `0x99f2e0` | `0x9a4038` | `0x38` | `0x4b7d4` | `direct_fallback_call` |
| `EOS_AntiCheatClient_ProtectMessage` | `0x99f340` | `0x9a4060` | `0x40` | `0x4b810` | `direct_fallback_call` |
| `EOS_AntiCheatClient_UnprotectMessage` | `0x99f400` | `0x9a408c` | `0x48` | `0x4b980` | `direct_fallback_call` |
| `EOS_AntiCheatClient_GetSystemConfig` | `0x99dccc` | `0x9a4124` | `0xd0` | `0x4bb40` | `direct_fallback_call` |
| `EOS_AntiCheatClient_Reserved02` | `0x99df74` | `0x9a415c` | `0xd8` | `0x4bb48` | `presence_check_then_queue` |
| `EOS_AntiCheatClient_GetModuleBuildId` | `0x99e29c` | `0x9a45e8` | `0xe0` | `0x4bb50` | `direct_fallback_call` |
| `EOS_AntiCheatClient_GetSystemRequirementStatus` | `0x99e544` | `0x9a4620` | `0xe8` | `0x4bb70` | `direct_fallback_call` |

## All identified bridge raw-slot references

| Service vtable offset | Bridge | Raw table offset | Raw function | Use |
| --- | --- | --- | --- | --- |
| `0x1b8` | `0x9a3eac` | `0x8` | `0x4b3b8` | `direct_fallback_call` |
| `0x1c0` | `0x9a3f78` | `0x10` | `0x4b57c` | `direct_fallback_call` |
| `0x1c8` | `0x9a3fa0` | `0x18` | `0x4b684` | `direct_fallback_call` |
| `0x1d0` | `0x9a3fc4` | `0x20` | `0x4b6dc` | `direct_fallback_call` |
| `0x1d8` | `0x9a3ff0` | `0x28` | `0x4b760` | `direct_fallback_call` |
| `0x1e0` | `0x9a4014` | `0x30` | `0x4b768` | `direct_fallback_call` |
| `0x1e8` | `0x9a4038` | `0x38` | `0x4b7d4` | `direct_fallback_call` |
| `0x1f0` | `0x9a4060` | `0x40` | `0x4b810` | `direct_fallback_call` |
| `0x1f8` | `0x9a408c` | `0x48` | `0x4b980` | `direct_fallback_call` |
| `0x200` | `0x9a40b8` | `0x50` | `0x4baf0` | `direct_fallback_call` |
| `0x208` | `0x9a40dc` | `0x58` | `0x4baf8` | `direct_fallback_call` |
| `0x210` | `0x9a4100` | `0x60` | `0x4bb00` | `direct_fallback_call` |
| `0x218` | `0x9a4124` | `0xd0` | `0x4bb40` | `direct_fallback_call` |
| `0x220` | `0x9a415c` | `0xd8` | `0x4bb48` | `presence_check_then_queue` |
| `0x228` | `0x9a45e8` | `0xe0` | `0x4bb50` | `direct_fallback_call` |
| `0x230` | `0x9a4620` | `0xe8` | `0x4bb70` | `direct_fallback_call` |
