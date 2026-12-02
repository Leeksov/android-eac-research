# X20 context: dispatch copies versus restored registers

Fortnite Android 43.11 ARM64 `libeac.so`, SHA-256 `a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191`; IDA base zero.

The common save trampoline at `0xC816C..0xC82C8` allocates `0x340` bytes and sets `X20=SP`. IDA shows that `0xC8170` and `0xC8174` first store incoming `X0` and `X1` at frame offsets `0x310` and `0x318`. At `0xC822C..0xC8230`, it copies saved `X0` from `0x310` to `0x1D8`; `0xC821C..0xC8220` similarly copies saved `X1` from `0x318` to `0x1C0`.

The common restore trampoline at `0xC800C..0xC8130` loads `X1` from `0x1C0` (`0xC8098`) and `X0` from `0x1D8` (`0xC812C`). It does **not** load either register from `0x310` or `0x318`.

A bounded Unicorn experiment on the exact ELF confirms this distinction. After save, all four offsets hold their corresponding input register values. Changing only `0x310/0x318` leaves restored `X0/X1` unchanged. Changing only `0x1D8/0x1C0` changes restored `X0/X1` to those new values. The machine-readable result is in `outputs/libeac-dispatch-slot-restore-probe.json`.

Thus `ctx+0x310` is an initial X0 copy used as a protection control/state word in the examined thunks and handlers; it is **not the register slot read to restore X0**. `ctx+0x318` is likewise a staging copy of X1. `X20` is the frame pointer during protected blocks. This supports register-context virtualization and obfuscated control flow, but does not by itself establish a separate bytecode stream, opcode decoder, or interpreter dispatch table. The older `libeac-context-layout.json` records matching initial markers at multiple offsets; it should be read as a store map, not a restored-slot map.
