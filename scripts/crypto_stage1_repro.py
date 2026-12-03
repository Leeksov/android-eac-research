_REPO = str(__import__('pathlib').Path(__file__).resolve().parents[1])
import json, sys
sys.path.insert(0,_REPO + '/scripts')
import reporters2_rc4plus as rc
M32=(1<<32)-1

RC = json.load(open(_REPO + '/reports/libeac-reporters2-record-crypto.json'))
W  = json.load(open(_REPO + '/scripts/crypto_stage1_wide.json'))

# ---- (A) stage2 round-trip for all records in record-crypto.json ----
print("== stage2 (RC4+ variant) reproduction ==")
for row in RC['rows']:
    s1 = bytes.fromhex(row['stage1_output_at_ctor'])
    tr = bytes.fromhex(row['trailer'])
    q  = bytes.fromhex(row['queued_payload'])
    out = rc.crypt(s1, tr)
    print("  %-14s len=%3d stage2(stage1_out,trailer)==queued : %s" % (row['reporter'], len(s1), out==q))

# ---- (B) reproduce stage-1 ciphertext body from captured S + plaintext (keystream law) ----
# wide run 0 == /data/local/tmp/sample.so == record memory_one
run0 = next(d for d in W if d['path']=='/data/local/tmp/sample.so')
r = [x for x in run0['rows'] if 'S' in x and 'pos' in x]; r.sort(key=lambda x:x['pos'])
Snext = {}
for i in range(len(r)-1):
    Snext[r[i]['pos']] = r[i+1]['S'] & M32
# the record's stage-1 ciphertext (what the taps produced)
mem = next(row for row in RC['rows'] if row.get('variant')=='memory_one')
s1_record = bytes.fromhex(mem['stage1_output_at_ctor'])
# reconstruct c for positions we have S_next and p
ok=tot=0; recon={}
for x in r:
    pos=x['pos']
    if pos in Snext:
        K=(Snext[pos]>>(8*((pos+1)%4)))&0xff
        c=x['p']^K
        recon[pos]=c
        if pos < len(s1_record):
            tot+=1; ok+=(c==s1_record[pos])
print("\n== stage-1 keystream-law reproduction of record body ==")
print("  body positions reproduced vs record stage1_output_at_ctor: %d/%d match"%(ok,tot))
# show a few
for pos in sorted(recon)[:8]:
    rec = s1_record[pos] if pos<len(s1_record) else None
    print("    pos=%3d p=%3d recon_c=%3d record_c=%s %s"%(pos,next(x['p'] for x in r if x['pos']==pos),recon[pos],rec, 'OK' if rec==recon[pos] else ''))

# ---- (C) limb-affine fit of S'-update now including counter X ----
from z3 import BitVec,BitVecVal,Solver,sat
rows=[]
for d in W:
    rr=[x for x in d['rows'] if 'S' in x and 'X' in x and 'pos' in x]; rr.sort(key=lambda x:x['pos'])
    for i in range(len(rr)-1):
        a=rr[i]; b=rr[i+1]
        if b['pos']!=a['pos']+1: continue
        rows.append((a['S']&M32, a['X'], a['p'], rr[i-1]['p'] if i>0 else 0, b['S']&M32))
def fit_limb(width, lo, hi, feats):
    C=[BitVec('c%d'%k,width) for k in range(len(feats))]; B=BitVec('B',width); s=Solver()
    for idx in range(0,len(rows),max(1,len(rows)//70)):
        S,X,p,pp,Sn=rows[idx]; e=B
        for k,fn in enumerate(feats): e=e+C[k]*BitVecVal(fn(S,X,p,pp)&((1<<width)-1),width)
        s.add(e==BitVecVal(((Sn>>lo)&((1<<width)-1)),width))
    if s.check()!=sat: return None
    m=s.model(); cs=[m[C[k]].as_long() for k in range(len(feats))]; b=m[B].as_long()
    def f(S,X,p,pp):
        v=b
        for k,fn in enumerate(feats): v=(v+cs[k]*(fn(S,X,p,pp)&((1<<width)-1)))%(1<<width)
        return v
    ok=all(f(S,X,p,pp)==((Sn>>lo)&((1<<width)-1)) for S,X,p,pp,Sn in rows)
    return cs,b,ok
feats=[lambda S,X,p,pp:S, lambda S,X,p,pp:X&M32, lambda S,X,p,pp:(X>>32)&M32,
       lambda S,X,p,pp:p, lambda S,X,p,pp:pp]
print("\n== limb-affine fit of S' in (S,Xlo,Xhi,p,pprev) ==")
r20=fit_limb(20,0,20,feats); print("  low20:", 'OK' if (r20 and r20[2]) else ('partial/UNSAT' if not r20 else 'partial'), r20[:2] if r20 else None)
r12=fit_limb(12,20,32,feats); print("  high12:",'OK' if (r12 and r12[2]) else ('partial/UNSAT' if not r12 else 'partial'), r12[:2] if r12 else None)
