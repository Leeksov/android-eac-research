"""checksum2: validation of the pure-Python model (checksum2_model.py) against machine replay.

Evidence levels (kept separate in the JSON):
  * machine_fit   : black-box fits of the obfuscated handlers in Unicorn from dumped synthetic states
                    (T transform, fold, reference transform, ctx+0x168 flag rule);
  * machine_e2e   : natural-run intermediate values and one-byte image probes replayed in Unicorn
                    from work/checksum_state_{1dea88,295090}.pkl.zlib, compared with the Python model;
  * python        : the model itself (no emulator).
Output: outputs/libeac-checksum2-model.json
"""
import json, random, sys, time
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
from unicorn import arm64_const as arm
from checksum2_model import PASSES, Image, run_pass, mix, T, M, RX1, RX2
from checksum2_lib import state, rq, run as srun
import checksum2_T_probe as P1T          # pass-1 T probe (0x266344 v1)
import checksum2_fold_probe as P1F       # pass-1 fold probe (0x124120 -> 0x15E750)
import checksum2_pass2_probe as P2       # pass-2 probes
from checksum_replay import machine as replay_machine, run_until

ROOT = Path(__file__).resolve().parents[1]
CP1, CP2 = 0x7102B50, 0x71028A0
H = lambda x: hex(x)


def ctx(st, cp, off):
    for b, e, p, d in st['regions']:
        if b <= cp + off <= e: return int.from_bytes(d[cp + off - b:cp + off - b + 8], 'little')


def machine_fits(rng):
    res = {}
    # pass-1 T (0x266344 visit 1): random plain lanes
    ok = 0; n = 12
    for _ in range(n):
        d = {s: rng.getrandbits(64) for s in P1T.SL}
        o = P1T.T4(d)
        ok += o == [T(d[s], k) for s, k in zip(P1T.SL, PASSES[1]['Kt'])]
    res['pass1_T_0x266344_v1'] = f'{ok}/{n}'
    # pass-1 fold (native output -> U,V at 0x15E750)
    ok = 0
    for _ in range(n):
        w = [rng.getrandbits(64) for _ in range(4)]
        A, B = P1F.AB(w); K = PASSES[1]['Kt']
        ok += A == T(w[0], K[0]) ^ T(w[1], K[1]) and B == T(w[2], K[2]) ^ T(w[3], K[3])
    res['pass1_fold_0x124120_to_0x15E750'] = f'{ok}/{n}'
    # pass-2 T (0x1F9094 visit 1)
    ok = 0
    for _ in range(n):
        d = {s: rng.getrandbits(64) for s in P2.SL}
        ok += P2.T2(d) == [T(d[s], k) for s, k in zip(P2.SL, PASSES[2]['Kt'])]
    res['pass2_T_0x1F9094_v1'] = f'{ok}/{n}'
    # pass-2 fold: native output (overwritten at 0xD0CC8) -> raw ctx[0x2C0]/[0x2D0] at the dispatch entry
    ok = 0
    for _ in range(6):
        w = [rng.getrandbits(64) for _ in range(4)]
        _, _, _, uc = P2.native_out_to_AB2(w); K = PASSES[2]['Kt']
        ok += rq(uc, CP2 + 0x2C0) == (P2.EA2 * (T(w[0], K[0]) ^ T(w[1], K[1]))) & M and \
              rq(uc, CP2 + 0x2D0) == (P2.EB2 * (T(w[2], K[2]) ^ T(w[3], K[3]))) & M
    res['pass2_fold_native_return_to_dispatch'] = '%d/6' % ok
    # pass-2 reference transform h(R) read at 0x1FD5C4 (Y = X - h(R))
    ok = 0
    for _ in range(8):
        R = rng.getrandbits(64); ok += P2.ref2(R) == mix(R, 0, PASSES[2]['Kr'])
    res['pass2_reference_h(R)=mix(R,0,0x79298C6F09973729)'] = f'{ok}/8'
    # pass-2 decision rule incl. ctx+0x168
    nat = P2.dispatch2(0x6D056AD1A8980E85, 0x2882ADB6BC0078C2)
    ok = 0
    for _ in range(12):
        R = rng.getrandbits(64); V = rng.getrandbits(64); good = rng.random() < .5
        U = mix(R, 0, PASSES[2]['Kr']) ^ V if good else rng.getrandbits(64)
        f = rng.getrandbits(64)
        ok += (P2.dispatch2(U, V, R=R, f168=f) == nat) == (good and f & 1 == 1)
    res['pass2_rule natural<=>U^V==mix(R)&&ctx168&1'] = f'{ok}/12'
    # pass-1 decision rule incl. ctx+0x168 (0x15E750 -> X0 at 0x16059C)
    st = state('pass1', 0x15E750, 1); KA, KB = PASSES[1]['enc_U'], PASSES[1]['enc_V']
    inv = lambda x: pow(x, -1, 1 << 64)
    def d1(U, V, f, R=None):
        u = {CP1 + 0x2C0: inv(KA) * U & M, CP1 + 0x2D0: inv(KB) * V & M, CP1 + 0x168: f}
        uc, hit, _, _ = srun(st, {0x16059C}, u64=u, patch={0x12978: R.to_bytes(8, 'little')} if R is not None else None, count=400000)
        return uc.reg_read(arm.UC_ARM64_REG_X0)
    ok = 0
    for _ in range(12):
        R = rng.getrandbits(64); V = rng.getrandbits(64); good = rng.random() < .5
        U = mix(R, 0, PASSES[1]['Kr']) ^ V if good else rng.getrandbits(64)
        f = rng.getrandbits(64)
        ok += (d1(U, V, f, R) == 0xD5364) == (good and f & 1 == 1)
    res['pass1_rule natural<=>U^V==mix(R)&&ctx168&1'] = f'{ok}/12'
    return res


def natural_vs_machine():
    cap = json.loads((ROOT / 'scripts/checksum_capture_natural.json').read_text())
    img = Image(); out = {}
    for p, nc, st_disp, cp in ((1, cap['native_calls'][0], state('pass1', 0x15E750, 1), CP1),
                               (2, cap['native_calls'][1], state('pass2', 0x1F9094, 3), CP2)):
        r = run_pass(p, img); P = PASSES[p]
        if p == 1:
            mU = P['enc_U'] * ctx(st_disp, cp, 0x2C0) & M; mV = P['enc_V'] * ctx(st_disp, cp, 0x2D0) & M
        else:
            mU = pow(P['enc_U'], -1, 1 << 64) * ctx(st_disp, cp, 0x2C0) & M; mV = pow(P['enc_V'], -1, 1 << 64) * ctx(st_disp, cp, 0x2D0) & M
        out[f'pass{p}'] = {
            'native_in_match': [H(x) for x in r['native_in']] == nc['state_in'],
            'native_out_match': [H(x) for x in r['native_out']] == nc['state_out'],
            'U': H(r['U']), 'V': H(r['V']), 'U_V_match_dispatch_entry': (r['U'], r['V']) == (mU, mV),
            'X=U^V': H(r['X']), 'ref=mix(R,0,Kr)': H(r['ref']), 'python_natural': r['natural'],
            'Kt_match_ctx_slots_at_T_visit': [ctx(state(f'pass{p}', 0x266344 if p == 1 else 0x1F9094, 1), cp, o) == k
                                              for o, k in zip(P['Kt_slots'], P['Kt'])],
        }
    return out


def machine_probe(addr):
    img = Image()
    patch = {addr: bytes([img.byte(addr) ^ 1])}
    uc, pc, cp = replay_machine(0x1DEA88, patch=patch)
    run_until(uc, pc, {0x16059C})
    t1 = uc.reg_read(arm.UC_ARM64_REG_X0)
    uc, pc, cp = replay_machine(0x295090, patch=patch)
    hit, err = run_until(uc, pc, {0x2F9554, 0xB4A60})
    return t1 == 0xD5364, hit == 0x2F9554


def probes(rng):
    disp = json.loads((ROOT / 'reports/libeac-checksum-dispatch.json').read_text())
    rows = []
    def py(addr):
        img = Image()
        if addr is not None: img = Image({addr: img.byte(addr) ^ 1})
        return run_pass(1, img)['natural'], run_pass(2, img)['natural']
    # (a) the earlier machine probe table
    for row in disp['image_byte_probes']:
        a = None if row['byte'] == 'none' else int(row['byte'], 16)
        m = (row['dispatch_15e750_x0'] == '0xd5364', row['pass2_next'] == '0x2f9554')
        rows.append({'byte': row['byte'], 'source': 'reports/libeac-checksum-dispatch.json', 'machine': m, 'python': py(a)})
    # (b) fresh machine probes at random addresses
    fresh = [rng.randrange(*RX1) for _ in range(3)] + [rng.randrange(*RX2) for _ in range(3)] + \
            [RX1[1] - 17, RX1[1] + 15, RX2[0] - 1, rng.randrange(0x1000, 0x30000), rng.randrange(0xB9160, 0xBE928)]
    for a in fresh:
        rows.append({'byte': H(a), 'source': 'fresh machine replay', 'machine': machine_probe(a), 'python': py(a)})
    for r in rows: r['agree'] = tuple(r['machine']) == tuple(r['python'])
    return rows


def main():
    rng = random.Random(20261203)
    t = time.time()
    res = {'sample_sha256': 'a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191',
           'model': 'scripts/checksum2_model.py', 'machine_fit': machine_fits(rng)}
    print(res['machine_fit'], flush=True)
    res['machine_e2e_natural'] = natural_vs_machine(); print(res['machine_e2e_natural'], flush=True)
    res['machine_e2e_byte_probes'] = probes(rng)
    res['probe_agreement'] = f"{sum(r['agree'] for r in res['machine_e2e_byte_probes'])}/{len(res['machine_e2e_byte_probes'])}"
    print(res['probe_agreement'], time.time() - t)
    (ROOT / 'scripts/checksum2_validate_result.json').write_text(json.dumps(res, indent=1) + '\n')


if __name__ == '__main__':
    main()
