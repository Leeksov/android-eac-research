_REPO = str(__import__('pathlib').Path(__file__).resolve().parents[1])
import json
from z3 import *
S = json.load(open(_REPO + '/scripts/reporters2_stage1_samples.json'))

triples = []
for s in S:
    seq = [t for t in s['seq'] if t[0] is not None]
    for i in range(len(seq) - 1):
        pos, st, p, c = seq[i]
        st2 = seq[i+1][1]
        triples.append((st & 0xffffffff, p & 0xff, pos, st2 & 0xffffffff))
print("triples:", len(triples))

def fit_limb(width, extract, inputs_desc, make_inputs):
    """Fit out_limb = (sum coeff_k * input_k + B) mod 2^width, inputs chosen by make_inputs(st,p)."""
    ncoef = len(make_inputs(0, 0))
    coefs = [BitVec('c%d' % k, width) for k in range(ncoef)]
    B = BitVec('B', width)
    sol = Solver()
    data = triples
    step = max(1, len(data)//50)
    for idx in range(0, len(data), step):
        st, p, pos, st2 = data[idx]
        ins = make_inputs(st, p)
        expr = B
        for k in range(ncoef):
            expr = expr + coefs[k]*BitVecVal(ins[k] & ((1<<width)-1), width)
        sol.add(expr == BitVecVal(extract(st2) & ((1<<width)-1), width))
    if sol.check()!=sat:
        return None
    m=sol.model()
    cs=[m[coefs[k]].as_long() for k in range(ncoef)]; b=m[B].as_long()
    # verify all
    def f(st,p):
        ins=make_inputs(st,p); v=b
        for k in range(ncoef): v=(v+cs[k]*ins[k])%(1<<width)
        return v
    ok=all(f(st,p)==(extract(st2)&((1<<width)-1)) for st,p,pos,st2 in data)
    return (cs,b,ok)

lo20=lambda x: x & 0xFFFFF
hi12=lambda x: (x>>20)&0xFFF

# input sets to try
input_sets = {
  'st,p':          lambda st,p:[st,p],
  'st,p, st.lo20,st.hi12': lambda st,p:[st & 0xFFFFF, (st>>20)&0xFFF, p],
  'st,p,prev?':    lambda st,p:[st,p],
}

print("\n== fit low 20 bits ==")
for name,mk in input_sets.items():
    r=fit_limb(20, lo20, name, mk)
    if r: print("  inputs[%s] coefs=%s B=%05x verify_all=%s"%(name,[hex(c) for c in r[0]],r[1],r[2]))
    else: print("  inputs[%s] UNSAT"%name)

print("\n== fit high 12 bits ==")
for name,mk in input_sets.items():
    r=fit_limb(12, hi12, name, mk)
    if r: print("  inputs[%s] coefs=%s B=%03x verify_all=%s"%(name,[hex(c) for c in r[0]],r[1],r[2]))
    else: print("  inputs[%s] UNSAT"%name)
