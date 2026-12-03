# checksum_probe: copy of devirt_probe.py with an extra_hooks=[(begin,end,cb)] parameter (checksum stream).
"""Bounded, offline experiment on one IDA-identified protected AArch64 block.

No Android/JNI environment is emulated. Results only test whether this block's
computed successor is stable under synthetic saved-register contexts.
"""

from __future__ import annotations

import random
import json
import re
from pathlib import Path

from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_PROT_ALL
from unicorn import arm64_const as arm
from unicorn.arm64_const import UC_ARM64_REG_PC, UC_ARM64_REG_SP, UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2, UC_ARM64_REG_X5, UC_ARM64_REG_X8, UC_ARM64_REG_X20, UC_ARM64_REG_X30
from unicorn.unicorn_const import UC_HOOK_BLOCK, UC_HOOK_CODE, UC_HOOK_MEM_INVALID, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_MEM_READ


LIB = Path(str(Path(__file__).resolve().parents[1]) + "/reports/libeac.so")
START = 0x1804B4
STOP = 0x181178  # stop before BR X0
CTX = 0x7000000
STACK = 0x7100000
PAGE = 0x1000
GATEWAYS = Path(str(Path(__file__).resolve().parents[1]) + "/reports/libeac-gateways.json")
SVC_ADDRS = {
    int(row["continuation"], 16) + 8
    for row in json.loads(GATEWAYS.read_text())["candidates"]
    if row["kind"] == "restore_context" and row["continuation_third"].startswith("svc ")
}
SVC_ADDRS.add(0x6E414)  # direct inline clock_gettime(CLOCK_REALTIME) in JNI_OnLoad initialization
SVC_ADDRS.add(0x6E464)  # second direct clock_gettime in the same routine
SVC_ADDRS.add(0x6E494)  # third direct clock_gettime in the same routine
SVC_ADDRS.add(0x45BD4)  # direct openat("/proc/self/smaps") in integrity callback path
SVC_ADDRS.add(0x45D20)  # direct read of the smaps descriptor
SVC_ADDRS.add(0x46254)  # direct close of the smaps descriptor
HANDLER_INVENTORY = json.loads((LIB.parent / "libeac-handler-inventory.json").read_text())
HANDLER_STARTS = {int(row["start"], 16): row for row in HANDLER_INVENTORY["candidates"]}
HANDLER_TERMINALS = {
    int(row.get("sampling_terminal") or row["first_terminal"], 16): (
        int(row["start"], 16),
        row.get("sampling_branch_register") or row["terminal_instruction"].split(" ", 1)[1],
    )
    for row in HANDLER_INVENTORY["candidates"]
}
assert len(HANDLER_STARTS) == len(HANDLER_TERMINALS) == 451


def align_up(value: int) -> int:
    return (value + PAGE - 1) & ~(PAGE - 1)


def run(seed: int, from_entry: bool = False, entry_addr: int = 0xD65BC, block_start: int = START, entry_x0: int = 0x7200000, entry_x1: int = 0, context_state: int | None = None, stop: int = STOP, trace: list[int] | None = None, edges: list[tuple[int, int]] | None = None, registers: dict[str, int | str] | None = None, simulate_getenv: bool = False, interface_options: bool = False, simulate_memset: bool = False, simulate_libc: bool = False, random_initial_registers: bool = False, syscall_responses: dict[int, int] | None = None, syscall_calls: list[tuple[int, int, int, int, str]] | None = None, libc_calls: list[tuple[str, int, int, int]] | None = None, jni_calls: list[tuple[int, int, int, str, int]] | None = None, jni_call_details: list[dict] | None = None, jni_responses: dict[int, int] | None = None, stop_hits: int = 1, stateful_transitions: list[dict] | None = None, stop_on_gateway: bool = False, max_transitions: int = 16, stop_info: dict | None = None, bridge_state_writes: list[dict] | None = None, snapshot_addresses: dict[int, list[dict]] | None = None, bridge_entry_states: dict[int, list[dict]] | None = None, max_instructions: int = 100000, interface_strings: list[str] | None = None, interface_overrides: dict[int, int] | None = None, interface_output_writes: list[dict] | None = None, post_return_call: tuple[int, int] | None = None, post_return_memory_events: list[dict] | None = None, post_return_u32_overrides: dict[int, int] | None = None, post_return_stop: int | None = None, post_return_strict_memory: bool = False, invalid_memory_events: list[dict] | None = None, property_values: dict[str, str] | None = None, property_calls: list[dict] | None = None, read_data_by_fd: dict[int, bytes] | None = None, initial_u64_overrides: dict[int, int] | None = None, initial_bytes_overrides: dict[int, bytes] | None = None, jni_response_sequences: dict[int, list[int]] | None = None, format_calls: list[dict] | None = None, block_log_window: tuple[int, int, list] | None = None, extra_hooks: list | None = None) -> tuple[int | None, int, int, list[tuple[int, int]], str | None]:
    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    with LIB.open("rb") as stream:
        elf = ELFFile(stream)
        segments = [seg for seg in elf.iter_segments() if seg.header.p_type == "PT_LOAD"]
        limit = max(int(seg.header.p_vaddr) + int(seg.header.p_memsz) for seg in segments)
        uc.mem_map(0, align_up(limit), UC_PROT_ALL)
        for seg in segments:
            data = seg.data()
            if data:
                uc.mem_write(int(seg.header.p_vaddr), data)
        if simulate_memset or simulate_libc:
            # The Android linker resolves these R_AARCH64_ABS64 slots to memset.
            # The raw ELF holds addends/zeroes; route each direct import pointer
            # to the local .memset PLT hook used by this bounded experiment.
            for section in elf.iter_sections():
                if section.header.sh_type not in ("SHT_RELA", "SHT_REL"):
                    continue
                symbols = elf.get_section(section.header.sh_link)
                for relocation in section.iter_relocations():
                    if relocation["r_info_type"] != 257 or not relocation["r_info_sym"]:
                        continue
                    if symbols.get_symbol(relocation["r_info_sym"]).name == "memset":
                        uc.mem_write(int(relocation["r_offset"]), (0xB4A60).to_bytes(8, "little"))

    uc.mem_map(CTX, PAGE * 2, UC_PROT_ALL)
    uc.mem_map(STACK, PAGE * 4, UC_PROT_ALL)
    if simulate_libc:
        uc.mem_map(0x7500000, 0x400000, UC_PROT_ALL)
    rng = random.Random(seed)
    uc.mem_write(CTX, rng.randbytes(0x340))
    if not from_entry:
        # 0xC817C..0xC818C derives this relocation/base value for the context.
        uc.mem_write(CTX + 8, ((0xC817C - 0xC8CDE) & ((1 << 64) - 1)).to_bytes(8, "little"))
        if context_state is not None:
            uc.mem_write(CTX + 0x310, context_state.to_bytes(8, "little"))
        uc.reg_write(UC_ARM64_REG_X20, CTX)
    else:
        uc.mem_map(0x7200000, PAGE * 5, UC_PROT_ALL)
        if random_initial_registers:
            for index in range(2, 30):
                uc.reg_write(getattr(arm, f"UC_ARM64_REG_X{index}"), rng.getrandbits(64))
        uc.reg_write(UC_ARM64_REG_X0, entry_x0)  # synthetic JavaVM pointer or EOS options
        uc.reg_write(UC_ARM64_REG_X1, entry_x1)
        uc.reg_write(UC_ARM64_REG_X30, 0x7400000)  # distinct from synthetic JNI GetEnv stub
        if simulate_getenv:
            uc.mem_map(0x7300000, PAGE, UC_PROT_ALL)
            uc.mem_write(0x7200000, (0x7201000).to_bytes(8, "little"))
            uc.mem_write(0x7201000 + 6 * 8, (0x7300000).to_bytes(8, "little"))
            uc.mem_write(0x7202000, (0x7203000).to_bytes(8, "little"))
            for index in range(256):
                uc.mem_write(0x7203000 + index * 8, (0x7300100 + index * 4).to_bytes(8, "little"))
            uc.mem_write(0x7300000, b"\xc0\x03\x5f\xd6" * 512)  # RET, hook records each call
        if interface_options:
            # Approximate EOS SDK's stack layout at 0x9A3500..0x9A3B48:
            # version pair, size 240, callback, then six-string array pointer.
            # Names and callback behavior are artificial and must be varied.
            uc.mem_write(0x7200000, (0x600000002).to_bytes(8, "little"))
            uc.mem_write(0x7200008, (240).to_bytes(8, "little"))
            uc.mem_map(0x7300000, PAGE, UC_PROT_ALL)
            uc.mem_write(0x7300800, b"\xc0\x03\x5f\xd6")  # synthetic callback RET
            uc.mem_write(0x7200010, (0x7300800).to_bytes(8, "little"))
            uc.mem_write(0x7200018, (0x7201000).to_bytes(8, "little"))
            labels = interface_strings if interface_strings is not None else [f"synthetic-{index}" for index in range(6)]
            assert len(labels) == 6
            for index, label in enumerate(labels):
                value = 0x7201100 + index * 0x100
                uc.mem_write(0x7201000 + index * 8, value.to_bytes(8, "little"))
                encoded = label.encode("utf-8") + b"\0"
                assert len(encoded) <= 0x100
                uc.mem_write(value, encoded)
            if interface_overrides:
                for offset, value in interface_overrides.items():
                    assert 0 <= offset <= 0x18 and offset % 8 == 0
                    uc.mem_write(0x7200000 + offset, value.to_bytes(8, "little"))
            uc.reg_write(UC_ARM64_REG_X1, 0x7204000)
    if initial_u64_overrides:
        for address, value in initial_u64_overrides.items():
            uc.mem_write(address, (value & ((1 << 64) - 1)).to_bytes(8, "little"))
    if initial_bytes_overrides:
        for address, value in initial_bytes_overrides.items():
            uc.mem_write(address, value)
    uc.reg_write(UC_ARM64_REG_SP, STACK + PAGE * 3)
    mapped: list[tuple[int, int]] = []
    strict_post = [False]

    def on_invalid(_uc: Uc, access: int, address: int, size: int, value: int, _user: object) -> bool:
        if invalid_memory_events is not None:
            invalid_memory_events.append({"pc": hex(_uc.reg_read(UC_ARM64_REG_PC)), "access": access, "address": hex(address), "size": size, "post_call": strict_post[0]})
        if strict_post[0]:
            return False
        page = address & ~(PAGE - 1)
        if len(mapped) >= 16 or page < 0x10000:
            return False
        try:
            _uc.mem_map(page, PAGE, UC_PROT_ALL)
        except Exception:
            return False
        mapped.append((access, page))
        return True

    uc.hook_add(UC_HOOK_MEM_INVALID, on_invalid)
    if interface_output_writes is not None:
        def on_interface_write(_uc: Uc, access: int, address: int, size: int, value: int, _user: object) -> None:
            if 0x7204000 <= address < 0x7204100:
                interface_output_writes.append({"pc": hex(_uc.reg_read(UC_ARM64_REG_PC)), "address": hex(address), "size": size, "value": hex(value)})
        uc.hook_add(UC_HOOK_MEM_WRITE, on_interface_write)
    if block_log_window is not None:
        # (first, last, sink): log basic-block addresses while the number of
        # recorded stateful transitions is in [first, last].
        log_first, log_last, log_sink = block_log_window
        def on_window_block(_uc: Uc, address: int, size: int, _user: object) -> None:
            if stateful_transitions is not None and log_first <= len(stateful_transitions) <= log_last and len(log_sink) < 200000:
                log_sink.append((len(stateful_transitions), address))
        uc.hook_add(UC_HOOK_BLOCK, on_window_block)
    if trace is not None:
        uc.hook_add(UC_HOOK_BLOCK, lambda _uc, address, size, _user: trace.append(address) if len(trace) < 1000 else None)
    if edges is not None:
        previous: list[tuple[int, int] | None] = [None]
        def on_step(_uc: Uc, address: int, size: int, _user: object) -> None:
            if previous[0] is not None:
                source, source_size = previous[0]
                if address != source + source_size and len(edges) < 10000:
                    edges.append((source, address))
            previous[0] = (address, size)
        uc.hook_add(UC_HOOK_CODE, on_step)
    if simulate_getenv:
        jni_sequence_positions: dict[int, int] = {}
        def on_jni(_uc: Uc, address: int, size: int, _user: object) -> None:
            if address == 0x7300000:
                out_ptr = _uc.reg_read(UC_ARM64_REG_X1)
                _uc.mem_write(out_ptr, (0x7202000).to_bytes(8, "little"))
                _uc.reg_write(UC_ARM64_REG_X0, 0)
            elif 0x7300100 <= address < 0x7300500:
                index = (address - 0x7300100) // 4
                if jni_calls is not None:
                    arg1 = _uc.reg_read(UC_ARM64_REG_X1)
                    try:
                        arg1_text = bytes(_uc.mem_read(arg1, 128)).split(b"\0", 1)[0].decode("utf-8", "replace")
                    except Exception:
                        arg1_text = "<unreadable>"
                    jni_calls.append((index, _uc.reg_read(UC_ARM64_REG_X0), arg1, arg1_text, _uc.reg_read(UC_ARM64_REG_X30)))
                if jni_call_details is not None:
                    args = [_uc.reg_read(getattr(arm, f"UC_ARM64_REG_X{i}")) for i in range(4)]
                    strings = {}
                    if index in (6, 33, 94, 113, 167):
                        for i in (1, 2, 3):
                            try:
                                value = bytes(_uc.mem_read(args[i], 256)).split(b"\0", 1)[0].decode("ascii")
                                if value and all(32 <= ord(ch) < 127 for ch in value):
                                    strings[f"x{i}"] = value
                            except Exception:
                                pass
                    jni_call_details.append({"index": index, "args": [hex(value) for value in args], "strings": strings, "return_address": hex(_uc.reg_read(UC_ARM64_REG_X30))})
                if jni_response_sequences is not None and index in jni_response_sequences:
                    sequence = jni_response_sequences[index]
                    position = jni_sequence_positions.get(index, 0)
                    if position >= len(sequence):
                        _uc.emu_stop()
                        return
                    jni_sequence_positions[index] = position + 1
                    _uc.reg_write(UC_ARM64_REG_X0, sequence[position])
                elif jni_responses is not None and index in jni_responses:
                    _uc.reg_write(UC_ARM64_REG_X0, jni_responses[index])
                else:
                    _uc.emu_stop()
        uc.hook_add(UC_HOOK_CODE, on_jni)
    if syscall_responses is not None:
        read_offsets: dict[int, int] = {}
        def on_syscall(_uc: Uc, address: int, size: int, _user: object) -> None:
            if address not in SVC_ADDRS:
                return
            number = _uc.reg_read(UC_ARM64_REG_X8)
            a0 = _uc.reg_read(UC_ARM64_REG_X0)
            a1 = _uc.reg_read(UC_ARM64_REG_X1)
            a2 = _uc.reg_read(UC_ARM64_REG_X2)
            try:
                arg1_text = bytes(_uc.mem_read(a1, 256)).split(b"\0", 1)[0].decode("utf-8", "replace")
            except Exception:
                arg1_text = "<unreadable>"
            if syscall_calls is not None:
                syscall_calls.append((number, a0, a1, a2, arg1_text))
            if number == 63 and read_data_by_fd is not None and a0 in read_data_by_fd:
                payload = read_data_by_fd[a0]
                offset = read_offsets.get(a0, 0)
                chunk = payload[offset:offset + min(a2, 0x100000)]
                if chunk:
                    _uc.mem_write(a1, chunk)
                read_offsets[a0] = offset + len(chunk)
                _uc.reg_write(UC_ARM64_REG_X0, len(chunk))
                _uc.reg_write(UC_ARM64_REG_PC, address + 4)
                return
            if number in syscall_responses:
                if number == 113 and a0 == 0:  # clock_gettime(CLOCK_REALTIME)
                    _uc.mem_write(a1, (1700000000).to_bytes(8, "little") + (123456789).to_bytes(8, "little"))
                _uc.reg_write(UC_ARM64_REG_X0, syscall_responses[number] & ((1 << 64) - 1))
                _uc.reg_write(UC_ARM64_REG_PC, address + 4)
            else:
                _uc.emu_stop()
        uc.hook_add(UC_HOOK_CODE, on_syscall)
    if simulate_memset or simulate_libc:
        heap_next = [0x7500000]
        allocation_sizes: dict[int, int] = {}
        libc_names = {0xB4A30: "__cxa_atexit", 0xB4A60: "memset", 0xB4BD0: "__memset_chk", 0xB4B80: "memcpy", 0xB4AD0: "__memcpy_chk", 0xB4B00: "memmove", 0xB4AF0: "memchr", 0xB4B10: "sscanf", 0xB4B20: "memcmp", 0xB4B30: "dl_iterate_phdr", 0xB5080: "malloc", 0xB4F70: "calloc", 0xB4F60: "free", 0xB4B40: "strlen", 0xB4A80: "__strlen_chk", 0xB4AA0: "strstr", 0xB4F80: "realloc", 0xB4F90: "gettimeofday", 0xB4BC0: "clock_gettime", 0xB4A70: "time", 0xB4EC0: "vsnprintf", 0xB4FE0: "syscall", 0xB4A90: "__system_property_get", 0xB4C40: "fopen", 0xB4C80: "fread", 0xB4C90: "fclose", 0xB4BE0: "sem_init", 0xB4DB0: "pthread_mutexattr_init", 0xB4DC0: "pthread_mutexattr_settype", 0xB4DD0: "pthread_mutex_init", 0xB4DE0: "pthread_mutex_destroy", 0xB4DF0: "pthread_mutex_lock", 0xB4E00: "pthread_mutex_trylock", 0xB4E10: "pthread_mutex_unlock", 0xB4E20: "pthread_cond_init", 0xB4E40: "pthread_cond_broadcast", 0xB4E70: "pthread_join"}
        def on_libc(_uc: Uc, address: int, size: int, _user: object) -> None:
            if address not in libc_names or (not simulate_libc and address != 0xB4A60):
                return
            a0 = _uc.reg_read(UC_ARM64_REG_X0)
            a1 = _uc.reg_read(UC_ARM64_REG_X1)
            a2 = _uc.reg_read(UC_ARM64_REG_X2)
            name = libc_names[address]
            if libc_calls is not None:
                libc_calls.append((name, a0, a1, a2))
            if interface_output_writes is not None and 0x7204000 <= a0 < 0x7204100 and name in ("memset", "__memset_chk", "memcpy", "__memcpy_chk", "memmove"):
                event = {"pc": hex(_uc.reg_read(UC_ARM64_REG_X30) - 4), "address": hex(a0), "size": a2, "value": hex(a1), "kind": f"modeled_{name}"}
                if name in ("memcpy", "__memcpy_chk", "memmove") and a2 <= 0x100:
                    event["source_hex"] = bytes(_uc.mem_read(a1, a2)).hex()
                interface_output_writes.append(event)
            if name in ("memset", "__memset_chk", "memcpy", "__memcpy_chk", "memmove") and a2 > 0x100000:
                _uc.emu_stop()
                return
            if name in ("memset", "__memset_chk"):
                _uc.mem_write(a0, bytes([a1 & 0xFF]) * a2)
            elif name in ("memcpy", "__memcpy_chk", "memmove"):
                _uc.mem_write(a0, bytes(_uc.mem_read(a1, a2)))
            elif name in ("malloc", "realloc", "calloc"):
                length = a0 if name == "malloc" else a1 if name == "realloc" else a0 * a1
                if length > 0x100000 or heap_next[0] + length + 16 > 0x7900000:
                    _uc.emu_stop()
                    return
                ptr = (heap_next[0] + 15) & ~15
                heap_next[0] = ptr + max(16, length)
                if name == "calloc":
                    _uc.mem_write(ptr, b"\0" * length)
                if name == "realloc" and a0 in allocation_sizes:
                    copied = min(length, allocation_sizes[a0])
                    _uc.mem_write(ptr, bytes(_uc.mem_read(a0, copied)))
                allocation_sizes[ptr] = length
                _uc.reg_write(UC_ARM64_REG_X0, ptr)
            elif name == "strlen":
                n = 0
                while n < 0x10000 and _uc.mem_read(a0 + n, 1) != b"\0":
                    n += 1
                _uc.reg_write(UC_ARM64_REG_X0, n)
            elif name == "__strlen_chk":
                n = 0
                while n < min(a1, 0x10000) and _uc.mem_read(a0 + n, 1) != b"\0":
                    n += 1
                if n >= a1:
                    _uc.emu_stop()
                    return
                _uc.reg_write(UC_ARM64_REG_X0, n)
            elif name == "__system_property_get":
                key = bytes(_uc.mem_read(a0, 128)).split(b"\0", 1)[0].decode("ascii", "replace")
                value = (property_values or {}).get(key, "")
                encoded = value.encode("utf-8")
                if len(encoded) > 91:
                    _uc.emu_stop()
                    return
                _uc.mem_write(a1, encoded + b"\0")
                _uc.reg_write(UC_ARM64_REG_X0, len(encoded))
                if property_calls is not None:
                    property_calls.append({"name": key, "value": value, "return_length": len(encoded), "call_site": hex(_uc.reg_read(UC_ARM64_REG_X30) - 4)})
            elif name == "strstr":
                haystack = bytes(_uc.mem_read(a0, 256)).split(b"\0", 1)[0]
                needle = bytes(_uc.mem_read(a1, 128)).split(b"\0", 1)[0]
                position = haystack.find(needle)
                _uc.reg_write(UC_ARM64_REG_X0, a0 + position if position >= 0 else 0)
            elif name == "memchr":
                if a2 > 0x100000:
                    _uc.emu_stop()
                    return
                position = bytes(_uc.mem_read(a0, a2)).find(bytes([a1 & 0xFF]))
                _uc.reg_write(UC_ARM64_REG_X0, a0 + position if position >= 0 else 0)
            elif name == "memcmp":
                if a2 > 0x100000:
                    _uc.emu_stop()
                    return
                left = bytes(_uc.mem_read(a0, a2))
                right = bytes(_uc.mem_read(a1, a2))
                first_difference = next((x - y for x, y in zip(left, right) if x != y), 0)
                _uc.reg_write(UC_ARM64_REG_X0, first_difference & ((1 << 64) - 1))
            elif name == "sscanf":
                fmt = bytes(_uc.mem_read(a1, 128)).split(b"\0", 1)[0]
                if fmt != b"%*s %7s %*s %*s %*s %n":
                    _uc.emu_stop()
                    return
                line = bytes(_uc.mem_read(a0, 4096)).split(b"\0", 1)[0]
                match = re.match(rb"\s*\S+\s+(\S{1,7})\s+\S+\s+\S+\s+\S+", line)
                if match is None:
                    _uc.reg_write(UC_ARM64_REG_X0, 0)
                else:
                    _uc.mem_write(a2, match.group(1) + b"\0")
                    _uc.mem_write(_uc.reg_read(arm.UC_ARM64_REG_X3), match.end().to_bytes(4, "little"))
                    _uc.reg_write(UC_ARM64_REG_X0, 1)
            elif name == "pthread_mutexattr_init":
                # Synthetic success for the local initialization path only.
                _uc.mem_write(a0, b"\0" * 8)
                _uc.reg_write(UC_ARM64_REG_X0, 0)
            elif name == "pthread_mutexattr_settype":
                _uc.mem_write(a0, a1.to_bytes(4, "little"))
                _uc.reg_write(UC_ARM64_REG_X0, 0)
            elif name in ("pthread_mutex_init", "pthread_mutex_destroy", "pthread_mutex_lock", "pthread_mutex_trylock", "pthread_mutex_unlock", "pthread_cond_init", "pthread_cond_broadcast", "pthread_join", "sem_init", "__cxa_atexit"):
                # The synthetic heap is zero-filled; model uncontended success.
                _uc.reg_write(UC_ARM64_REG_X0, 0)
            elif name == "syscall":
                # This path calls syscall(__NR_gettid=178); a fixed synthetic TID
                # preserves only local control flow, not Android thread identity.
                if a0 != 178:
                    _uc.emu_stop()
                    return
                _uc.reg_write(UC_ARM64_REG_X0, 1234)
            elif name == "fopen":
                path = bytes(_uc.mem_read(a0, 128)).split(b"\0", 1)[0]
                mode = bytes(_uc.mem_read(a1, 16)).split(b"\0", 1)[0]
                if (path, mode) != (b"/dev/urandom", b"rb"):
                    _uc.emu_stop()
                    return
                _uc.reg_write(UC_ARM64_REG_X0, 0x78FF000)
            elif name == "fread":
                stream = _uc.reg_read(arm.UC_ARM64_REG_X3)
                length = a1 * a2
                if stream != 0x78FF000 or length > 0x100000:
                    _uc.emu_stop()
                    return
                _uc.mem_write(a0, rng.randbytes(length))
                _uc.reg_write(UC_ARM64_REG_X0, a2)
            elif name == "fclose":
                if a0 != 0x78FF000:
                    _uc.emu_stop()
                    return
                _uc.reg_write(UC_ARM64_REG_X0, 0)
            elif name == "gettimeofday":
                if a1 != 0:
                    _uc.emu_stop()
                    return
                _uc.mem_write(a0, (1700000000).to_bytes(8, "little") + (123456).to_bytes(8, "little"))
                _uc.reg_write(UC_ARM64_REG_X0, 0)
            elif name == "time":
                if a0:
                    _uc.mem_write(a0, (1700000000).to_bytes(8, "little"))
                _uc.reg_write(UC_ARM64_REG_X0, 1700000000)
            elif name == "dl_iterate_phdr":
                # Empty synthetic module list; callback is intentionally not invoked.
                _uc.reg_write(UC_ARM64_REG_X0, 0)
            elif name == "clock_gettime":
                if a0 not in (0, 1):
                    _uc.emu_stop()
                    return
                seconds = 1700000000 if a0 == 0 else 12345
                _uc.mem_write(a1, seconds.to_bytes(8, "little") + (123456789).to_bytes(8, "little"))
                _uc.reg_write(UC_ARM64_REG_X0, 0)
            elif name == "vsnprintf":
                fmt = bytes(_uc.mem_read(a2, 128)).split(b"\0", 1)[0]
                if fmt == b"%08x-%04x-%04x-%04x-%08x%04x" and a1 >= 37:
                    rendered = b"00000000-0000-0000-0000-000000000000"
                elif fmt == b"0x%X" and a1 >= 4:
                    va = bytes(_uc.mem_read(_uc.reg_read(arm.UC_ARM64_REG_X3), 32))
                    stack = int.from_bytes(va[0:8], "little")
                    gr_top = int.from_bytes(va[8:16], "little")
                    gr_offs = int.from_bytes(va[24:28], "little", signed=True)
                    argument_address = gr_top + gr_offs if gr_offs < 0 else stack
                    argument = int.from_bytes(_uc.mem_read(argument_address, 8), "little")
                    rendered = f"0x{argument & 0xFFFFFFFF:X}".encode()
                    if format_calls is not None:
                        format_calls.append({"format": "0x%X", "argument": hex(argument), "rendered": rendered.decode(), "call_site": hex(_uc.reg_read(UC_ARM64_REG_X30) - 4)})
                else:
                    _uc.emu_stop()
                    return
                _uc.mem_write(a0, rendered[:a1 - 1] + b"\0")
                _uc.reg_write(UC_ARM64_REG_X0, len(rendered))
            _uc.reg_write(UC_ARM64_REG_PC, _uc.reg_read(UC_ARM64_REG_X30))
        uc.hook_add(UC_HOOK_CODE, on_libc)
    terminal_hits = [0]
    bridge_event_order = [0]
    if stop_hits > 1:
        def on_terminal(_uc: Uc, address: int, size: int, _user: object) -> None:
            if address == stop:
                terminal_hits[0] += 1
                if terminal_hits[0] == stop_hits:
                    _uc.emu_stop()
        uc.hook_add(UC_HOOK_CODE, on_terminal)
    if stateful_transitions is not None:
        last_entry: list[tuple[int, int, int] | None] = [None]
        after_terminal = [False]
        boundaries = {0xC816C, 0xC800C, 0xC83B8, 0xC833C}
        def on_stateful_step(_uc: Uc, address: int, size: int, _user: object) -> None:
            if address in HANDLER_STARTS:
                context = _uc.reg_read(UC_ARM64_REG_X20)
                try:
                    state = int.from_bytes(_uc.mem_read(context + 0x310, 8), "little")
                    last_entry[0] = (address, state, context)
                except Exception:
                    last_entry[0] = (address, -1, context)
                after_terminal[0] = False
            terminal = HANDLER_TERMINALS.get(address)
            if terminal is not None:
                handler, branch_register = terminal
                context = _uc.reg_read(UC_ARM64_REG_X20)
                try:
                    next_state = int.from_bytes(_uc.mem_read(context + 0x310, 8), "little")
                except Exception:
                    next_state = None
                target = _uc.reg_read(getattr(arm, f"UC_ARM64_REG_{branch_register.upper()}"))
                stateful_transitions.append({
                    "handler": hex(handler),
                    "input_state": hex(last_entry[0][1]) if last_entry[0] is not None and last_entry[0][0] == handler and last_entry[0][1] >= 0 else None,
                    "input_context_pointer": hex(last_entry[0][2]) if last_entry[0] is not None and last_entry[0][0] == handler else None,
                    "context_pointer": hex(context),
                    "terminal": hex(address),
                    "next_state": hex(next_state) if next_state is not None else None,
                    "target": hex(target),
                })
                after_terminal[0] = True
                if len(stateful_transitions) >= max_transitions:
                    if stop_info is not None:
                        stop_info["reason"] = "transition_limit"
                        stop_info["address"] = hex(address)
                    _uc.emu_stop()
            elif stop_on_gateway and address in boundaries and stateful_transitions:
                if stop_info is not None:
                    stop_info["reason"] = "gateway_boundary"
                    stop_info["address"] = hex(address)
                _uc.emu_stop()
        uc.hook_add(UC_HOOK_CODE, on_stateful_step)
        if bridge_state_writes is not None:
            def on_bridge_write(_uc: Uc, access: int, address: int, size: int, value: int, _user: object) -> None:
                if not after_terminal[0]:
                    return
                context = _uc.reg_read(UC_ARM64_REG_X20)
                slots = {CTX + 0x310, context + 0x310}
                matching_slot = next((slot for slot in slots if address < slot + 8 and address + size > slot), None)
                if matching_slot is None:
                    return
                try:
                    state_before_write = int.from_bytes(_uc.mem_read(matching_slot, 8), "little")
                except Exception:
                    state_before_write = None
                bridge_event_order[0] += 1
                bridge_state_writes.append({
                    "pc": hex(_uc.reg_read(UC_ARM64_REG_PC)),
                    "address": hex(address),
                    "size": size,
                    "value": hex(value & ((1 << (size * 8)) - 1)),
                    "state_before_write": hex(state_before_write) if state_before_write is not None else None,
                    "after_handler": stateful_transitions[-1]["handler"],
                    "after_transition_index": len(stateful_transitions) - 1,
                    "event_order": bridge_event_order[0],
                })
            uc.hook_add(UC_HOOK_MEM_WRITE, on_bridge_write)
    if snapshot_addresses is not None:
        def on_snapshot(_uc: Uc, address: int, size: int, _user: object) -> None:
            records = snapshot_addresses.get(address)
            if records is None or len(records) >= 32:
                return
            context = _uc.reg_read(UC_ARM64_REG_X20)
            try:
                frame = bytes(_uc.mem_read(context, 0x340))
            except Exception:
                return
            records.append({
                "pc": hex(address),
                "context_pointer": hex(context),
                "state": hex(int.from_bytes(frame[0x310:0x318], "little")),
                "frame_hex": frame.hex(),
            })
        uc.hook_add(UC_HOOK_CODE, on_snapshot)
    if bridge_entry_states is not None:
        def on_bridge_entry(_uc: Uc, address: int, size: int, _user: object) -> None:
            records = bridge_entry_states.get(address)
            if records is None or len(records) >= 4096:
                return
            context = _uc.reg_read(UC_ARM64_REG_X20)
            try:
                state = int.from_bytes(_uc.mem_read(context + 0x310, 8), "little")
            except Exception:
                return
            bridge_event_order[0] += 1
            records.append({
                "pc": hex(address),
                "context_pointer": hex(context),
                "state": hex(state),
                "after_transition_index": len(stateful_transitions) - 1 if stateful_transitions is not None else None,
                "event_order": bridge_event_order[0],
            })
        uc.hook_add(UC_HOOK_CODE, on_bridge_entry)
    for _b, _e, _cb in (extra_hooks or []):
        uc.hook_add(UC_HOOK_CODE, _cb, begin=_b, end=_e)
    try:
        uc.emu_start(entry_addr if from_entry else block_start, 0 if stop_hits > 1 or (stateful_transitions is not None and stop_on_gateway) else stop, count=max_instructions)
        if post_return_call is not None:
            assert from_entry and interface_options and uc.reg_read(UC_ARM64_REG_PC) == stop
            if registers is not None:
                registers["initial_interface_return_x0"] = uc.reg_read(UC_ARM64_REG_X0)
            if post_return_u32_overrides:
                for address, value in post_return_u32_overrides.items():
                    uc.mem_write(address, (value & 0xFFFFFFFF).to_bytes(4, "little"))
            strict_post[0] = post_return_strict_memory
            if post_return_memory_events is not None:
                def on_post_memory(_uc: Uc, access: int, address: int, size: int, value: int, _user: object) -> None:
                    if (0x7200000 <= address < 0x7205000 or 0xC2A80 <= address < 0xC2AC0) and len(post_return_memory_events) < 4096:
                        post_return_memory_events.append({"pc": hex(_uc.reg_read(UC_ARM64_REG_PC)), "kind": "read" if access == UC_MEM_READ else "write", "address": hex(address), "size": size, "value": hex(value)})
                uc.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, on_post_memory)
            call_addr, call_x0 = post_return_call
            uc.reg_write(UC_ARM64_REG_X0, call_x0)
            uc.reg_write(UC_ARM64_REG_X30, stop)
            uc.emu_start(call_addr, post_return_stop or stop, count=max_instructions)
    except Exception as exc:
        return None, uc.reg_read(UC_ARM64_REG_X5), uc.reg_read(UC_ARM64_REG_PC), mapped, str(exc)
    if registers is not None:
        if stop_hits > 1:
            registers["terminal_hits"] = terminal_hits[0]
        for index in range(31):
            registers[f"x{index}"] = uc.reg_read(getattr(arm, f"UC_ARM64_REG_X{index}"))
        registers["sp"] = uc.reg_read(UC_ARM64_REG_SP)
        if not from_entry:
            registers["ctx_state"] = int.from_bytes(uc.mem_read(CTX + 0x310, 8), "little")
            registers["ctx_x0"] = int.from_bytes(uc.mem_read(CTX + 0x1D8, 8), "little")
            registers["ctx_x8"] = int.from_bytes(uc.mem_read(CTX + 0x2D0, 8), "little")
        try:
            registers["x1_cstr"] = bytes(uc.mem_read(int(registers["x1"]), 256)).split(b"\0", 1)[0].decode("utf-8", "replace")
        except Exception:
            registers["x1_cstr"] = "<unreadable>"
        if from_entry and interface_options:
            registers["interface_output_hex"] = bytes(uc.mem_read(0x7204000, 0x100)).hex()
            registers["interface_options_hex"] = bytes(uc.mem_read(0x7200000, 0x20)).hex()
        if from_entry:
            registers["global_c4948"] = int.from_bytes(uc.mem_read(0xC4948, 8), "little")
        for index in (0, 2, 3):
            try:
                registers[f"x{index}_cstr"] = bytes(uc.mem_read(int(registers[f"x{index}"]), 256)).split(b"\0", 1)[0].decode("utf-8", "replace")
            except Exception:
                registers[f"x{index}_cstr"] = "<unreadable>"
        try:
            registers["x3_mem_hex"] = bytes(uc.mem_read(int(registers["x3"]), 64)).hex()
        except Exception:
            registers["x3_mem_hex"] = None
    return uc.reg_read(UC_ARM64_REG_X0), uc.reg_read(UC_ARM64_REG_X5), uc.reg_read(UC_ARM64_REG_PC), mapped, None


if __name__ == "__main__":
    for mode in (False, True):
        for seed in range(4):
            target, x5, pc, mapped, error = run(seed, from_entry=mode)
            print(f"from_entry={mode} seed={seed} pc={hex(pc)} x0={target and hex(target)} x5={hex(x5)} maps={mapped} error={error}")
