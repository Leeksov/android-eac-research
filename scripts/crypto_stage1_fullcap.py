"""Capture the FULL per-position stage-1 state sequence for each reporter and decrypt the
whole record body (incl. header bytes 0-37) with the keystream law. Synthetic model."""
_REPO = str(__import__('pathlib').Path(__file__).resolve().parents[1])
import json, sys
from reporters2_stage1_state import *
from unicorn.unicorn_const import UC_HOOK_MEM_WRITE
M32=(1<<32)-1; M64=(1<<64)-1

VAR = {
 'memory':  dict(files={'/proc/self/maps': b'5f0000000-5f0001000 r-xp 00000000 fd:01 1234 /data/local/tmp/sample.so\n'}, props={}),
 'root':    dict(files={}, props={'ro.dalvik.vm.native.bridge':'libzygisk.so'}),
 'hardware':dict(files={}, props={}),
 'sandbox': dict(files={}, props={}),
 'integrity':dict(files={}, props={}),
}

def cap(rep):
    v=VAR[rep]
    m=Model.load(ROOT/'scripts/reporters2_snapshot_after_begin_session_mode1.pkl', jni_unknown='default',
                 property_values=v['props'], files=v['files'])
    S={}; X={}
    def w(uc,ac,ad,sz,val,u):
        if sz==8 and ad==0x7100838:
            S[val & 0xffffffff]=(val>>32)&M32
        if sz==8 and ad==0x7100840:
            # X slot write; we don't have a pos tag here, store in insertion order
            X.setdefault('_seq',[]).append(val & M64)
    m.uc.hook_add(UC_HOOK_MEM_WRITE, w, begin=0x7100838, end=0x7100848)
    ct=[]
    hook_pc(m, 0x50FD4, lambda m: ct.append((m.r(1), m.r(2), rd(m,m.r(3),m.r(4)))))
    m.call(REP[rep][0], (REP[rep][1],), max_transitions=len(m.st['transitions'])+600000)
    return S, ct

def decrypt(S, cipher, lane_fn, idx_off):
    out=bytearray(len(cipher))
    known=0
    for pos in range(len(cipher)):
        sp = pos+idx_off
        if sp in S:
            K=(S[sp]>>(8*lane_fn(pos)))&0xff
            out[pos]=cipher[pos]^K; known+=1
        else:
            out[pos]=cipher[pos]
    return bytes(out), known

if __name__=='__main__':
    RC=json.load(open(_REPO + '/reports/libeac-reporters2-record-crypto.json'))
    rec={r['reporter'] if r.get('variant') in (None,'root_zygisk','hardware') else r['variant']:r for r in RC['rows']}
    results={}
    for rep in ['memory','root','hardware']:
        S,ct=cap(rep)
        # pick the record (last ctor payload is the real record; match by type)
        # find matching record-crypto row by type
        row=None
        for r in RC['rows']:
            t=int(r['type'],16)
            for (typ,sub,data) in ct:
                if typ==t: row=r
        print("== %s : S positions %d..%d (n=%d), ctor payloads=%d" % (rep, min(S) if S else -1, max(S) if S else -1, len(S), len(ct)))
        results[rep]=dict(S={str(k):v for k,v in S.items()}, type=row['type'] if row else None,
                          stage1_out=row['stage1_output_at_ctor'] if row else None)
    json.dump(results, open('crypto_stage1_fullcap.json','w'))
    # calibrate lane/offset on memory using known plaintext path at 40+
    mem=results['memory']; S={int(k):v for k,v in mem['S'].items()}
    cipher=bytes.fromhex(mem['stage1_out'])
    target=b'/data/local/tmp/sample.so'  # at record pos 40
    best=None
    for off in (-1,0,1):
        for lane in [lambda p:p%4, lambda p:(p+1)%4, lambda p:(p-1)%4, lambda p:(p+off)%4]:
            pt,known=decrypt(S,cipher,lane,off)
            if target in pt:
                best=(off,lane,pt); 
    if best:
        off,lane,pt=best
        print("\ncalibrated off=%d. Memory full plaintext (dots=nonprintable):"%off)
        print(''.join(chr(b) if 32<=b<127 else '.' for b in pt))
        print("hex:",pt.hex())
    else:
        print("calibration failed; dumping S coverage for memory:", sorted(S)[:10],"...",sorted(S)[-5:])
