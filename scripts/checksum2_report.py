"""checksum2: assemble outputs/libeac-checksum2-results.json from the work/checksum2_* results."""
import json
from pathlib import Path
from collections import OrderedDict
import sys
sys.path.insert(0, str(Path(__file__).resolve().parent))
from checksum2_model import PASSES

ROOT = Path(__file__).resolve().parents[1]
val = json.loads((ROOT / 'scripts/checksum2_validate_result.json').read_text())
kp = json.loads((ROOT / 'scripts/checksum2_kprov_result.json').read_text())
prov = json.loads((ROOT / 'scripts/checksum2_provenance.json').read_text())
H = hex
reads = OrderedDict()
for r in prov['rodata_reads_0x12600_0x12A00']:
    reads.setdefault((r['pc'], r['addr']), r)
writes = OrderedDict()
for w in prov['watched_writes']:
    if w['addr'].startswith('0x71') and int(w['addr'], 16) >= 0x7102000:
        writes.setdefault((w['name'], w['pc']), w)
out = {
    'sample_sha256': val['sample_sha256'],
    'formulas': {
        'mix': 'mix(a,w,K) = K*g(K*(a^w)) mod 2^64, g(y) = y ^ ((y>>32)>>(y>>60))',
        'T': 'T(a,K) = mix(a,0,K) ^ a',
        'pass': 'acc=seeds; acc_i=mix(acc_i, stripe[8i], Kh) over [0x35550,0xB7FF0); n=T(acc_i,Kt_i); '
                'n=native lane update over [0xC8000,0x304000) with Kh; U=T(n0,Kt0)^T(n1,Kt1); V=T(n2,Kt2)^T(n3,Kt3); '
                'natural <=> U^V == mix(R,0,Kr) and (ctx[0x168] & 1)',
        'ctx168': 'ctx[0x168] = E*((old | dec(ctx[0x120])) & 0xFFFFFF), E=0x867D9C35BF59AA71, dec=0xB02F7DF50031A29D*x (pass 1, 0x266344 v3); '
                  'ctx[0x120]=1 iff 0xC8000 <= ctx[0x2B8] < 0x304000 at the native-call visit',
    },
    'constants': {f'pass{p}': {**{k: (H(v) if isinstance(v, int) else [H(x) for x in v]) for k, v in P.items() if k != 'enc_note'}, 'enc_note': P['enc_note']}
                  for p, P in PASSES.items()},
    'evidence': {
        'static': ['native lane update 0x36BD8/0x36C9C (MOVZ/MOVK K)', 'pass-1 reference K 12-bit limbs MOV at 0x15EA44/0x15EAC0/0x15EB10/0x15EB64',
                   'pass-2 reference K 13-bit limbs MOV at 0x1FC600/0x1FC63C/0x1FC64C/0x1FC66C/0x1FC678 (Hex-Rays 0x1F9094 line ~4180)',
                   'Hex-Rays 0x266344 reads ctx[16] (0x80) limbs against decoded lane 0x2D0; ctx[87] (0x2B8) compared in 24-bit limbs',
                   '0xCEE9C / 0xCD514 = return address after BLR X16 in gateway stubs (0xCEE98 / 0xCD510)',
                   'seed loads: LDR Q1,[X10,X18] at 0x27DE1C and LDR Q0,[X13,X12] at 0x27DE98 (register + 64-bit constant, no ADRP)'],
        'machine_fit': val['machine_fit'],
        'machine_e2e_natural': val['machine_e2e_natural'],
        'machine_e2e_byte_probes': val['machine_e2e_byte_probes'], 'probe_agreement': val['probe_agreement'],
        'machine_setup_handlers': kp,
        'synthetic_provenance': {'rodata_reads_0x12600_0x12A00': list(reads.values()),
                                 'first_ctx_writes_of_watched_values': list(writes.values())},
    },
}
(ROOT / 'reports/libeac-checksum2-results.json').write_text(json.dumps(out, indent=1) + '\n')
print('ok', len(reads), len(writes))
