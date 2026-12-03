"""Characterize the two JNI_OnLoad counted loops 0x1DEA88 / 0x295090 and the
0x15E750 dispatch that consumes their result.

Evidence layers:
  * synthetic: unpatched (and, for comparison, the earlier forced-v682=0)
    JNI_OnLoad replays under the artificial JNI/libc/clock model;
  * machine replay: unmodified handler bytes run in Unicorn from captured
    frames (free run with range hooks; isolated block 0x15E750..0x16059C);
  * results of trace_jni_text_checksum_probe.py (one-byte image changes)
    are aggregated if present.
Not Android runtime evidence.
"""

from __future__ import annotations

import json
from pathlib import Path

from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_PROT_ALL
from unicorn import arm64_const as arm
from unicorn.unicorn_const import UC_HOOK_BLOCK, UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_UNMAPPED

import devirt_probe as dp
from devirt_probe import LIB, run

ROOT = Path(__file__).resolve().parents[1]
JNI = {6: 0x7204000, 113: 0x7204100, 33: 0x7204200, 115: 0x7204300,
       23: 0, 228: 0, 35: 0x7204400, 21: 0x7204500}
PATCH = bytes.fromhex("f0031faa")  # MOV X16,XZR at 0x1E0728 (forced comparison only)
EXIT_FORCED, EXIT_NATURAL = 109, 16833
SEGMENTS = []
with LIB.open("rb") as stream:
    _elf = ELFFile(stream)
    for _seg in _elf.iter_segments():
        if _seg.header.p_type == "PT_LOAD":
            SEGMENTS.append((int(_seg.header.p_vaddr), int(_seg.header.p_memsz), _seg.data(), int(_seg.header.p_flags)))
LIMIT = max(v + s for v, s, _, _ in SEGMENTS)
RX_FIRST = next((v, v + s) for v, s, _, flags in SEGMENTS if flags == 5)


def machine(frame: bytes, ctx_pointer: int, sp: int = 0x7180000) -> Uc:
    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    uc.mem_map(0, (LIMIT + 0xFFF) & ~0xFFF, UC_PROT_ALL)
    for vaddr, _, data, _ in SEGMENTS:
        uc.mem_write(vaddr, data)
    uc.mem_map(0x7100000, 0x4000, UC_PROT_ALL)
    uc.mem_write(ctx_pointer, frame)
    if not 0x7100000 <= sp < 0x7104000:
        uc.mem_map((sp - 0x8000) & ~0xFFF, 0x10000, UC_PROT_ALL)
    faults: list[int] = []
    uc.hook_add(UC_HOOK_MEM_UNMAPPED, lambda u, a, addr, s, v, _: faults.append(addr) or False)
    uc.faults = faults  # type: ignore[attr-defined]
    uc.reg_write(arm.UC_ARM64_REG_X20, ctx_pointer)
    uc.reg_write(arm.UC_ARM64_REG_SP, sp)
    return uc


def free_run_loop(frame: bytes, ctx_pointer: int, handler: int, self_thunk: int) -> dict:
    terminal = next(k for k, v in dp.HANDLER_TERMINALS.items() if v[0] == handler)
    uc = machine(frame, ctx_pointer)
    reads: dict[int, list[int]] = {}
    info = {"entries": 0}

    def on_read(u, access, address, size, value, _):
        if address < LIMIT:
            pc = u.reg_read(arm.UC_ARM64_REG_PC)
            r = reads.setdefault(pc, [address, address, 0])
            r[0] = min(r[0], address); r[1] = max(r[1], address + size); r[2] += 1

    def on_entry(u, address, size, _):
        info["entries"] += 1

    def on_block(u, address, size, _):
        if not handler <= address <= terminal and address != self_thunk:
            info["left_to"] = hex(address)
            info["state_after"] = hex(int.from_bytes(u.mem_read(ctx_pointer + 0x310, 8), "little"))
            u.emu_stop()

    uc.hook_add(UC_HOOK_MEM_READ, on_read)
    uc.hook_add(UC_HOOK_CODE, on_entry, begin=handler, end=handler)
    uc.hook_add(UC_HOOK_BLOCK, on_block)
    uc.emu_start(handler, 1 << 48, count=2_000_000_000)
    lo = min(r[0] for r in reads.values()); hi = max(r[1] for r in reads.values())
    return {
        "handler": hex(handler), "self_thunk": hex(self_thunk), "handler_entries": info["entries"],
        "left_to": info.get("left_to"), "state_after": info.get("state_after"),
        "image_reads": [{"pc": hex(pc), "from": hex(r[0]), "to_exclusive": hex(r[1]), "count": r[2]} for pc, r in sorted(reads.items())],
        "read_range": [hex(lo), hex(hi)], "read_bytes": hi - lo,
        "unmapped_faults": len(uc.faults),
    }


def dispatch_15e750(frame: bytes, ctx_pointer: int) -> tuple[int, int, bytes]:
    uc = machine(frame, ctx_pointer, sp=ctx_pointer - 0x400)
    uc.emu_start(0x15E750, 0x16059C, count=200_000)
    assert not uc.faults
    out = bytes(uc.mem_read(ctx_pointer, 0x340))
    return uc.reg_read(arm.UC_ARM64_REG_X0), int.from_bytes(out[0x310:0x318], "little"), out


def capture(forced: bool) -> dict:
    exit_index = EXIT_FORCED if forced else EXIT_NATURAL
    snaps = {0x1DEA88: [], 0x15E750: [], 0x16059C: [], 0x295090: []}
    transitions: list[dict] = []
    run(0, from_entry=True, simulate_getenv=True, simulate_libc=True, jni_responses=JNI,
        syscall_responses={113: 0}, stop=0x7400000, stateful_transitions=transitions,
        max_transitions=exit_index + (6 if forced else 14), max_instructions=2_000_000_000,
        snapshot_addresses=snaps, initial_bytes_overrides={0x1E0728: PATCH} if forced else None)
    assert transitions[exit_index]["handler"] == "0x1dea88" and transitions[exit_index]["target"] == "0xd4d50"
    assert transitions[exit_index + 4]["target"] == "0xcca24"
    return {"snaps": snaps, "transitions": transitions, "exit_index": exit_index}


def q(frame: bytes, offset: int) -> int:
    return int.from_bytes(frame[offset:offset + 8], "little")


def main() -> None:
    forced, natural = capture(True), capture(False)

    # 1. both counted loops, free-run from their first captured frame
    f0 = natural["snaps"][0x1DEA88][0]
    loop1 = free_run_loop(bytes.fromhex(f0["frame_hex"]), int(f0["context_pointer"], 16), 0x1DEA88, 0xD0B68)
    f1 = natural["snaps"][0x295090][0]
    loop2 = free_run_loop(bytes.fromhex(f1["frame_hex"]), int(f1["context_pointer"], 16), 0x295090, 0xD5D78)
    assert loop1["left_to"] == "0xd4d50" and loop1["handler_entries"] == 16725
    print("loop1", loop1["read_range"], loop1["handler_entries"], "loop2", loop2["read_range"], loop2["handler_entries"], loop2["left_to"])

    # 2. dispatch block 0x15E750 -> BR X0 at 0x16059C: replay + slot swaps
    F = bytes.fromhex(forced["snaps"][0x15E750][0]["frame_hex"])
    N = bytes.fromhex(natural["snaps"][0x15E750][0]["frame_hex"])
    cp = int(natural["snaps"][0x15E750][0]["context_pointer"], 16)
    assert cp == int(forced["snaps"][0x15E750][0]["context_pointer"], 16)
    replay = {}
    for name, frame, run_ in (("forced", F, forced), ("natural", N, natural)):
        x0, state, out = dispatch_15e750(frame, cp)
        recorded = bytes.fromhex(run_["snaps"][0x16059C][0]["frame_hex"])
        replay[name] = {"x0_target": hex(x0), "state_written": hex(state), "frame_equals_recorded": out == recorded,
                        "saved_x0_0x1d8": hex(q(out, 0x1D8)), "slot_0x2c0": hex(q(out, 0x2C0)), "slot_0x2d0": hex(q(out, 0x2D0)),
                        "next_transition": run_["transitions"][run_["exit_index"] + 5]}
        assert out == recorded
    differing = [o for o in range(0, 0x340, 8) if F[o:o + 8] != N[o:o + 8]]
    single_swaps = []
    for offset in differing:
        x0n, _, _ = dispatch_15e750(N[:offset] + F[offset:offset + 8] + N[offset + 8:], cp)
        x0f, _, _ = dispatch_15e750(F[:offset] + N[offset:offset + 8] + F[offset + 8:], cp)
        single_swaps.append({"slot": hex(offset), "forced_value": hex(q(F, offset)), "natural_value": hex(q(N, offset)),
                             "natural_frame_with_forced_slot_x0": hex(x0n), "forced_frame_with_natural_slot_x0": hex(x0f)})
    pair = F[:0x2C0] + N[0x2C0:0x2C8] + F[0x2C8:0x2D0] + N[0x2D0:0x2D8] + F[0x2D8:]
    pair_x0, pair_state, _ = dispatch_15e750(pair, cp)
    print("dispatch", replay["forced"]["x0_target"], replay["natural"]["x0_target"], "pair swap", hex(pair_x0))

    # 3. aggregate one-byte probes if they were run
    probes = []
    for path in sorted((ROOT / "work").glob("text_checksum_probe_*.json")):
        row = json.loads(path.read_text())
        probes.append({k: row[k] for k in ("label", "changed_address", "stop_pc", "stop_info", "loop_exit_index",
                                            "dispatch_0x16059c", "gateway_0xd16a0", "last_syscalls")})

    result = {
        "sample_sha256": "a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191",
        "scope": ("Synthetic JNI_OnLoad model plus machine replay of unmodified handler bytes from captured frames. "
                  "Shows how the 0x1DEA88/0x295090 loops and the 0x15E750 dispatch behave in this model; "
                  "not Android runtime evidence and not a statement about server policy."),
        "first_rx_segment": [hex(RX_FIRST[0]), hex(RX_FIRST[1])],
        "first_rx_segment_size": hex(RX_FIRST[1] - RX_FIRST[0]),
        "loop_1dea88": loop1,
        "loop_295090": loop2,
        "dispatch_15e750": {
            "block": "0x15E750..0x16059C (BR X0); bridge store at 0x160578 str x8,[x29,#0x310]",
            "reached_via": "0x266344 exit target 0xCCA24: B 0x15E750",
            "replay": replay,
            "differing_entry_slots": [hex(o) for o in differing],
            "single_slot_swaps": single_swaps,
            "pair_0x2c0_0x2d0_natural_into_forced": {"x0_target": hex(pair_x0), "state_written": hex(pair_state)},
        },
        "one_byte_image_probes": probes,
    }
    out = ROOT / "reports/libeac-jni-text-checksum.json"
    out.write_text(json.dumps(result, indent=2) + "\n")
    print("wrote", out)


if __name__ == "__main__":
    main()
