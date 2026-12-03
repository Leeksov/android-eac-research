#!/usr/bin/env python3
"""envcheck stream — static scan of environment / anti-analysis primitives in libeac.so.

READ-ONLY. Operates on the relocated static image via reporters_lib.Image (capstone 5).
Emits work/envcheck_static.json. No IDA DB is touched. Run as:  python3 envcheck_scan.py
(No -I: capstone/pyelftools live in the user site-packages.)

Sample: Fortnite Android 43.11 ARM64 libeac.so
SHA-256 a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191, IDA base 0.
"""
_REPO = str(__import__('pathlib').Path(__file__).resolve().parents[1])
import sys, json, struct
sys.path.insert(0, _REPO + '/scripts')
from reporters_lib.elfimg import Image
import capstone

OUT = _REPO + '/scripts/envcheck_static.json'

img = Image()
mem = img.mem
md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
md.detail = True
exec_segs = [(v, m) for (v, m, o, fs, fl) in img.segs if fl & 1]  # [0x35550,0xb8000), [0xc8000,0x304000)

AARCH64_SYS = {
    25: 'fcntl', 29: 'ioctl', 56: 'openat', 57: 'close', 62: 'lseek', 63: 'read',
    64: 'write', 67: 'pread64', 79: 'newfstatat', 80: 'fstat', 94: 'exit_group',
    113: 'clock_gettime', 117: 'ptrace', 167: 'prctl', 169: 'gettimeofday',
    172: 'getpid', 178: 'gettid', 270: 'process_vm_readv',
    134: 'rt_sigaction', 135: 'rt_sigprocmask', 129: 'kill', 131: 'tgkill',
}

def dis_window(start, end):
    return list(md.disasm(bytes(mem[start:end]), start))

# --- 1. hardware system-register reads (CNTVCT/CNTPCT = cycle counter; TPIDR = TLS) ---
sysreg = {'cntvct_el0': [], 'cntpct_el0': [], 'tpidr_el0': 0, 'other': {}}
svc_sites = []
for v, m in exec_segs:
    for a in range(v, v + m - 3, 4):
        for ins in md.disasm(bytes(mem[a:a + 4]), a):
            if ins.mnemonic == 'mrs':
                op = ins.op_str
                if 'cntvct' in op: sysreg['cntvct_el0'].append(hex(a))
                elif 'cntpct' in op: sysreg['cntpct_el0'].append(hex(a))
                elif 'tpidr_el0' in op: sysreg['tpidr_el0'] += 1
                else: sysreg['other'][op] = sysreg['other'].get(op, 0) + 1
            elif ins.mnemonic == 'svc':
                svc_sites.append(a)
            break

# --- 2. syscall number per SVC site (backscan for last write to w8/x8) ---
svc_by_num = {}
svc_virtual = []  # X8 set dynamically (VM gateways)
for a in svc_sites:
    last = None
    for ins in dis_window(a - 64, a + 4):
        if ins.address >= a: break
        o = ins.op_str.replace(' ', '')
        if ins.mnemonic in ('mov', 'movz') and (o.startswith('w8,#') or o.startswith('x8,#')):
            try:
                imm = ins.op_str.split('#')[-1]
                last = int(imm, 16) if '0x' in imm else int(imm)
            except Exception:
                last = None
    if last is None:
        svc_virtual.append(hex(a))
    else:
        svc_by_num.setdefault(last, []).append(hex(a))

# --- 3. libc syscall() wrapper (.syscall @0xB4FE0) calls: number in w0 ---
def manual_branch_targets(stub_lo, stub_hi):
    """All B/BL whose decoded target lands in [stub_lo,stub_hi] (bit-exact, reliable)."""
    def sxt(x, b): return x - (1 << b) if x & (1 << (b - 1)) else x
    hits = []
    for v, m in exec_segs:
        for a in range(v, v + m - 3, 4):
            w = struct.unpack_from('<I', mem, a)[0]
            if (w >> 26) in (0b000101, 0b100101):
                t = a + sxt(w & 0x3ffffff, 26) * 4
                if stub_lo <= t <= stub_hi:
                    hits.append((hex(a), 'BL' if (w >> 26) == 0b100101 else 'B'))
    return hits

PLT = {  # import -> PLT stub entry (approx; +/-16 window used for matching)
    'syscall': 0xB4FE0, 'getpid': 0xB5150, 'gettimeofday': 0xB4F90,
    'clock_gettime': 0xB4BC0, 'dlopen': 0xB4B50, 'dl_iterate_phdr': 0xB4B30,
    '__system_property_get': 0xB4A90,
}
plt_callers = {}
for name, stub in PLT.items():
    plt_callers[name] = manual_branch_targets(stub - 4, stub + 12)

# syscall() wrapper number per call site
syscall_wrapper = []
for site, kind in plt_callers['syscall']:
    a = int(site, 16)
    num = None
    for ins in dis_window(a - 48, a + 4):
        if ins.address >= a: break
        o = ins.op_str.replace(' ', '')
        if ins.mnemonic in ('mov', 'movz') and o.startswith('w0,#'):
            try:
                imm = ins.op_str.split('#')[-1]
                num = int(imm, 16) if '0x' in imm else int(imm)
            except Exception:
                num = None
    syscall_wrapper.append({'site': site, 'nr': num, 'name': AARCH64_SYS.get(num, '?')})

out = {
    'sample_sha256': 'a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191',
    'exec_segments': [[hex(v), hex(v + m)] for v, m in exec_segs],
    'hardware_sysreg_reads': sysreg,
    'svc_syscall_numbers': {
        (AARCH64_SYS.get(n, str(n)) + ('/%d' % n)): v for n, v in sorted(svc_by_num.items())
    },
    'svc_virtual_X8_gateways': svc_virtual,  # VM reporter gateways; number carried in ctx+0x2D0
    'syscall_wrapper_calls': syscall_wrapper,
    'plt_real_callers': plt_callers,
    'notes': {
        'cntvct': 'exactly one hardware cycle-counter read in the whole image, at the single '
                  'gateway 0xC917C (ldr x30,[sp,#0x310]; mrs x0,cntvct_el0; str x0,[sp,#0x2d0]; '
                  'mov x20,sp; br x30). Result -> virtual X8 (ctx+0x2D0). No static B/BL/ADR '
                  'reaches it; it is dispatched by a computed BR from a VM handler, so its '
                  'consumer is not resolvable offline.',
        'no_ptrace_prctl_seccomp': 'No ptrace(117), prctl(167), seccomp, rt_sigaction/rt_sigprocmask, '
                                   'kill/tgkill in any readable-native SVC or in the syscall() wrapper. '
                                   'The 43 virtual-X8 SVCs are the VM reporter gateways; synthetic '
                                   'replays only ever carried 56/57/63/64/79/80/113 and 94(exit_group).',
        'libunwind': 'sub_B1A70 / sub_B4288 (and off_C29C0/off_C29C8, getpid, one process_vm_readv) are '
                     'statically-linked libunwind internals (fprintf "libunwind: unsupported .eh_frame_hdr '
                     'version"; recognises the mov x8,#0x8b; svc #0 rt_sigreturn trampoline). NOT an EAC probe.',
    },
}
with open(OUT, 'w') as f:
    json.dump(out, f, indent=1)
print('wrote', OUT)
print('CNTVCT:', sysreg['cntvct_el0'], 'TPIDR reads:', sysreg['tpidr_el0'])
print('SVC numbers (native):', {AARCH64_SYS.get(n, n): len(v) for n, v in sorted(svc_by_num.items())})
print('virtual-X8 SVC gateways:', len(svc_virtual))
print('syscall() wrapper:', syscall_wrapper)
print('dlopen real callers:', plt_callers['dlopen'] or 'NONE (VM-dispatched only)')
