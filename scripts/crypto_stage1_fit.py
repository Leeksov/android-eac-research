_REPO = str(__import__('pathlib').Path(__file__).resolve().parents[1])
import json
from z3 import *
S = json.load(open(_REPO + '/scripts/reporters2_stage1_samples.json'))
M = (1 << 32)

# build triples (state_i, p_i, state_{i+1}) from each run
triples = []
pairs_posk = []  # (pos_i, p_i, c_i, state_i, state_{i+1})
for s in S:
    seq = [t for t in s['seq'] if t[0] is not None]
    for i in range(len(seq) - 1):
        pos, st, p, c = seq[i]
        st2 = seq[i+1][1]
        triples.append((st, p, pos, st2))
        pairs_posk.append((pos, p, c, st, st2))
print("triples:", len(triples))

def try_affine(use_prev=False):
    # state' = (A*state + D*p + B) mod 2^32
    A, D, B = BitVecs('A D B', 32)
    sol = Solver()
    data = triples
    for idx in range(0, len(data), max(1, len(data)//40)):
        st, p, pos, st2 = data[idx]
        pp = p
        sol.add((A * BitVecVal(st, 32) + D * BitVecVal(pp, 32) + B) == BitVecVal(st2, 32))
    if sol.check() == sat:
        m = sol.model()
        a, d, b = m[A].as_long(), m[D].as_long(), m[B].as_long()
        # verify all
        ok = all(((a*st + d*p + b) % M) == st2 for st, p, pos, st2 in triples)
        print("affine A=%08x D=%08x B=%08x verify_all=%s" % (a, d, b, ok))
        return ok
    print("affine UNSAT")
    return False

print("\n== affine fit state'=A*state+D*p+B ==")
try_affine()

def try_affine_xorshift():
    # state' = T ^ (T >> s); T = A*state + D*p + B   (try several shift forms)
    for shift in [15, 16, 17, 13, 7, 11, 18, 19, 5, 1]:
        for shdir in ('r', 'l'):
            A, D, B = BitVecs('A D B', 32)
            sol = Solver()
            for idx in range(0, len(triples), max(1, len(triples)//30)):
                st, p, pos, st2 = triples[idx]
                T = A*BitVecVal(st,32) + D*BitVecVal(p,32) + B
                out = T ^ (LShR(T, shift) if shdir=='r' else (T << shift))
                sol.add(out == BitVecVal(st2,32))
            if sol.check()==sat:
                m=sol.model(); a,d,b=m[A].as_long(),m[D].as_long(),m[B].as_long()
                def f(st,p):
                    T=(a*st+d*p+b)%M
                    return (T ^ ((T>>shift) if shdir=='r' else ((T<<shift)%M)))%M
                ok=all(f(st,p)==st2 for st,p,pos,st2 in triples)
                if ok:
                    print("XORSHIFT shift=%d dir=%s A=%08x D=%08x B=%08x verify_all=TRUE"%(shift,shdir,a,d,b))
                    return True
    print("affine+single-xorshift: no full fit")
    return False

print("\n== affine + xorshift fit ==")
try_affine_xorshift()
