"""eos2: check whether libeac ProtectMessage (raw +0x40, protector 0xC2AC0, default-key path)
matches AES-256-GCM with the 32 bytes at libeac 0x1758B as key.

Runs raw +0x40 in the post-BeginSession(mode 1) synthetic model on artificial plaintext, then
tries AES-GCM (python `cryptography`) with candidate 16-byte IVs built from the trailer fields
seen in 0x62C48 (u32 counter, key-mode word 1).  0x53310 calls 0x7DD50(ctx, 1, iv, 12, NULL, 0), 0x7E248(ctx, len, in, out), 0x7E554(ctx, tag, 16):
the mbed TLS 2.x gcm_starts/update/finish shape, with no AAD and only 12 of the 16 nonce bytes.
Synthetic; writes outputs/libeac-eos2-gcm-check.json."""
_REPO = str(__import__('pathlib').Path(__file__).resolve().parents[1])
import json, struct, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from reporters2_inbound import Inbound
from reporters2_common import rd

def protect_once(data):
    ib = Inbound(); m = ib.m
    B = 0x7C05000; dp, op, lp = B + 0x100, B + 0x1000, B + 0x80
    m.uc.mem_write(dp, data); m.uc.mem_write(lp, b'\0' * 4)
    m.uc.mem_write(B, struct.pack('<IIQI', 1, len(data), dp, len(data) + 22))
    r = ib.s.call_slot(0x40, (B, op, lp))
    assert r.get('reason') == 'returned' and int(r['x0'], 16) == 0, r
    n = struct.unpack('<I', rd(m, lp, 4))[0]
    return rd(m, op, n)
from reporters2_common import ROOT

KEY_VA = 0x1758B
from elftools.elf.elffile import ELFFile
with (ROOT / 'reports/libeac.so').open('rb') as f:
    e = ELFFile(f)
    for s in e.iter_segments():
        if s['p_type'] == 'PT_LOAD' and s['p_vaddr'] <= KEY_VA < s['p_vaddr'] + s['p_filesz']:
            f.seek(s['p_offset'] + KEY_VA - s['p_vaddr']); key = f.read(32)

plain = bytes(range(100))
out = protect_once(plain)
ct, tr = out[:100], out[100:122]
ctr = struct.unpack_from('<I', tr, 0)[0]
tag = tr[6:22]
cands = {
    'first 12 bytes of (u64 counter || u64 1) [ivlen 0xC at 0x5335C]': struct.pack('<QQ', ctr, 1)[:12],
    'u64 counter || u64 1': struct.pack('<QQ', ctr, 1),
    'u32 counter || 12 zero': struct.pack('<I', ctr) + bytes(12),
    'u64 counter || u64 0': struct.pack('<QQ', ctr, 0),
    'u64 1 || u64 counter': struct.pack('<QQ', 1, ctr),
}
results = {}
for name, iv in cands.items():
    try:
        pt = AESGCM(key).decrypt(iv, ct + tag, None) if len(iv) == 12 else None
    except Exception:
        pt = None
    if pt is None:
        try:
            d = Cipher(algorithms.AES(key), modes.GCM(iv, tag)).decryptor()
            pt = d.update(ct) + d.finalize()
        except Exception:
            pt = None
    results[name] = dict(iv=iv.hex(), tag_verifies_and_plaintext_matches=pt == plain)
res = dict(evidence='synthetic: unmodified libeac Protect in Unicorn + AES-256-GCM in python cryptography',
           key_va=hex(KEY_VA), key_hex=key.hex(), protected_hex=out.hex(), trailer_hex=tr.hex(), counter=ctr, candidates=results,
           aes256_gcm_confirmed=any(v['tag_verifies_and_plaintext_matches'] for v in results.values()))
(ROOT / 'reports/libeac-eos2-gcm-check.json').write_text(json.dumps(res, indent=1) + '\n')
print(json.dumps(res, indent=1))
