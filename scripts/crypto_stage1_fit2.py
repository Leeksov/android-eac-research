_REPO = str(__import__('pathlib').Path(__file__).resolve().parents[1])
import json
from z3 import *
D=json.load(open(_REPO + '/scripts/crypto_stage1_wide.json'))
M32=(1<<32)-1; M64=(1<<64)-1
# Build chained rows per run: need S[i], X[i], p[i], and S[i+1]. Rows have pos,p,c,S,X.
rows=[]
for d in D:
    r=[x for x in d['rows'] if 'S' in x and 'X' in x and 'pos' in x]
    r.sort(key=lambda x:x['pos'])
    for i in range(len(r)-1):
        a=r[i]; b=r[i+1]
        if b['pos']!=a['pos']+1: continue
        rows.append(dict(S=a['S']&M32, X=a['X'], Xn=b['X'], p=a['p'], pos=a['pos'], Sn=b['S']&M32,
                         pprev=r[i-1]['p'] if i>0 else 0))
print("chained rows:", len(rows))

def fit(desc, feats):
    # Sn = (sum c_k*feat_k + B) mod 2^32 ; feats: list of (name, fn(row)->int)
    n=len(feats); C=[BitVec('c%d'%k,32) for k in range(n)]; B=BitVec('B',32); s=Solver()
    step=max(1,len(rows)//60)
    for idx in range(0,len(rows),step):
        r=rows[idx]; e=B
        for k in range(n): e=e+C[k]*BitVecVal(feats[k][1](r)&M32,32)
        s.add(e==BitVecVal(r['Sn'],32))
    if s.check()!=sat: print("  %-45s UNSAT"%desc); return None
    m=s.model(); cs=[m[C[k]].as_long() for k in range(n)]; b=m[B].as_long()
    def f(r):
        v=b
        for k in range(n): v=(v+cs[k]*(feats[k][1](r)&M32))%(1<<32)
        return v
    ok=all(f(r)==r['Sn'] for r in rows)
    print("  %-45s %s coefs=%s B=%08x"%(desc,'OK' if ok else 'partial', [hex(c) for c in cs], b))
    return (cs,b,ok)

Xlo=lambda r:r['X']&M32; Xhi=lambda r:(r['X']>>32)&M32
Xnlo=lambda r:r['Xn']&M32; Xnhi=lambda r:(r['Xn']>>32)&M32
print("== affine fits for S' including counter X ==")
fit("S' ~ S,p", [('S',lambda r:r['S']),('p',lambda r:r['p'])])
fit("S' ~ S,Xlo,Xhi,p", [('S',lambda r:r['S']),('Xlo',Xlo),('Xhi',Xhi),('p',lambda r:r['p'])])
fit("S' ~ S,Xnlo,Xnhi,p", [('S',lambda r:r['S']),('Xnlo',Xnlo),('Xnhi',Xnhi),('p',lambda r:r['p'])])
fit("S' ~ S,Xlo,Xhi,pprev", [('S',lambda r:r['S']),('Xlo',Xlo),('Xhi',Xhi),('pp',lambda r:r['pprev'])])
fit("S' ~ Xlo,Xhi only", [('Xlo',Xlo),('Xhi',Xhi)])
fit("S' ~ Xnlo,Xnhi only", [('Xnlo',Xnlo),('Xnhi',Xnhi)])
fit("S' ~ S,Xlo,Xhi,Xnlo,Xnhi,p,pprev", [('S',lambda r:r['S']),('Xlo',Xlo),('Xhi',Xhi),('Xnlo',Xnlo),('Xnhi',Xnhi),('p',lambda r:r['p']),('pp',lambda r:r['pprev'])])

# Is S' independent of S (i.e. S fully determined by X and p, not chained)?
print("\n== is S a pure function of (X, p, pprev)? fit S ~ Xlo,Xhi,p,pprev ==")
rows2=[]
for d in D:
    r=[x for x in d['rows'] if 'S' in x and 'X' in x and 'pos' in x]; r.sort(key=lambda x:x['pos'])
    for i in range(len(r)):
        rows2.append(dict(S=r[i]['S']&M32, X=r[i]['X'], p=r[i]['p'], pprev=r[i-1]['p'] if i>0 else 0, pos=r[i]['pos']))
def fit2(desc,feats):
    n=len(feats);C=[BitVec('c%d'%k,32) for k in range(n)];B=BitVec('B',32);s=Solver()
    step=max(1,len(rows2)//60)
    for idx in range(0,len(rows2),step):
        r=rows2[idx];e=B
        for k in range(n):e=e+C[k]*BitVecVal(feats[k][1](r)&M32,32)
        s.add(e==BitVecVal(r['S'],32))
    if s.check()!=sat: print("  %-40s UNSAT"%desc);return
    m=s.model();cs=[m[C[k]].as_long() for k in range(n)];b=m[B].as_long()
    def f(r):
        v=b
        for k in range(n):v=(v+cs[k]*(feats[k][1](r)&M32))%(1<<32)
        return v
    ok=all(f(r)==r['S'] for r in rows2)
    print("  %-40s %s coefs=%s B=%08x"%(desc,'OK' if ok else 'partial',[hex(c) for c in cs],b))
fit2("S ~ Xlo,Xhi", [('Xlo',Xlo),('Xhi',Xhi)])
fit2("S ~ Xlo,Xhi,p,pprev", [('Xlo',Xlo),('Xhi',Xhi),('p',lambda r:r['p']),('pp',lambda r:r['pprev'])])
