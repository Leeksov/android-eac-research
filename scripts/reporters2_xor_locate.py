"""Item 2: locate the keystream XOR for a controlled plaintext byte (synthetic).
Runs the memory reporter on a one-line maps file, finds (a) every read of the maps byte at path index J
and (b) the store of payload byte 40+J, then single-steps the window between them, logging every
instruction whose result register holds a value v with v&0xFF == p^c, c, or p (low byte), to find the
instruction(s) that produce the keystream byte and the ciphertext byte."""
import sys, json, struct, collections
from reporters2_payload_trace import *
from unicorn.unicorn_const import UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_HOOK_CODE
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
md = Cs(CS_ARCH_ARM64, CS_MODE_ARM); md.detail = False

J = int(sys.argv[1]) if len(sys.argv) > 1 else 22
PATH = b'/data/local/tmp/sample.so'
LINE = b'5f0000000-5f0001000 r-xp 00000000 fd:01 1234 ' + PATH + b'\n'
VARIANTS['xl'] = dict(props={}, files={'/proc/self/maps': LINE})
# pass 1: ciphertext and the store seq
o = trace('memory', 'xl', keep=True)
c = bytes.fromhex(o['ctor'][-1]['data_at_ctor']); d = int(o['ctor'][-1]['data_addr'], 16)
W = o['_writes']
store = [w for w in W if w[1] <= d + 40 + J < w[1] + w[2] and w[5] == 'collect']
print('stores to byte', 40 + J, [(s[0], hex(s[4]), hex(s[3])) for s in store])
p = PATH[J]; cj = c[40 + J]; ks = p ^ cj
print('p %02x c %02x ks %02x' % (p, cj, ks))
# pass 2: instruction stepping with register-diff log in protected code
m = Model.load(ROOT / 'scripts/reporters2_snapshot_after_begin_session_mode1.pkl', jni_unknown='default', files=VARIANTS['xl']['files'])
REGS = [getattr(arm, 'UC_ARM64_REG_X%d' % i) for i in range(29)]
st = {'n': 0, 'prev': None, 'prevpc': None, 'log': [], 'wseq': 0, 'done': False, 'fileread': []}
target_seq = store[-1][0]
def on_w(uc, ac, ad, sz, val, u):
    if 0x7100000 <= ad < 0x7900000:
        st['wseq'] += 1
def on_code(uc, a, s, u):
    if st['done']: return
    vals = [uc.reg_read(r) for r in REGS]
    if st['prev'] is not None:
        for i, (x, y) in enumerate(zip(st['prev'], vals)):
            if x != y:
                lb = y & 0xFF
                tags = [t for t, v in (('ks', ks), ('c', cj), ('p', p)) if lb == v]
                if tags:
                    st['log'].append((st['n'], hex(st['prevpc']), 'x%d' % i, hex(y), tags, st['wseq']))
    st['prev'] = vals; st['prevpc'] = a; st['n'] += 1
    if st['wseq'] > target_seq + 2: st['done'] = True
m.uc.hook_add(UC_HOOK_MEM_WRITE, on_w)
m.uc.hook_add(UC_HOOK_CODE, on_code, begin=0xC8000, end=0x2F4000)
fn, this = REP['memory']
r = m.call(fn, (this,), phase='xl', max_transitions=len(m.st['transitions']) + 400000)
print(r, 'insns', st['n'])
# keep only log entries in the last stretch before the store
L = [e for e in st['log'] if e[5] <= target_seq + 1]
cnt = collections.Counter((e[1], tuple(e[4])) for e in L)
print('pcs producing ks low byte (count):', [(k, v) for k, v in cnt.items() if 'ks' in k[1]][:40])
print('last 40 entries before store:')
for e in L[-40:]: print(e)
json.dump(dict(J=J, p=p, c=cj, ks=ks, log_tail=L[-400:]), open(ROOT / ('scripts/reporters2_xor_locate_J%d.json' % J), 'w'), indent=0, default=str)
