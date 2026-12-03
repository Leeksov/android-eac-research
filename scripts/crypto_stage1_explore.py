_REPO = str(__import__('pathlib').Path(__file__).resolve().parents[1])
import json
S = json.load(open(_REPO + '/scripts/reporters2_stage1_samples.json'))
M=(1<<32); MUL=0x12FD3B7B; ADD=0x86E664E0
tr=[]
for s in S:
    seq=[t for t in s['seq'] if t[0] is not None]
    for i in range(len(seq)-1):
        pos,st,p,c=seq[i]; st2=seq[i+1][1]
        tr.append((st&0xffffffff,p&0xff,pos,st2&0xffffffff))
print("triples",len(tr))

def show(label, g):
    # g(st,p,pos)->T ; print relation stats vs st2
    diffs=set(); xors=set(); eq=0
    for st,p,pos,st2 in tr:
        T=g(st,p,pos)&0xffffffff
        if T==st2: eq+=1
        diffs.add((st2 - T)%M); xors.add(T^st2)
    print("%-40s eq=%d/%d  #distinct(st2-T)=%d  #distinct(T^st2)=%d"%(label,eq,len(tr),len(diffs),len(xors)))
    if len(diffs)==1: print("     CONSTANT st2-T =",hex(next(iter(diffs))))
    if len(xors)==1: print("     CONSTANT T^st2 =",hex(next(iter(xors))))

show("st*MUL+ADD", lambda st,p,pos: st*MUL+ADD)
show("st*MUL", lambda st,p,pos: st*MUL)
show("st*MUL+ADD+p", lambda st,p,pos: st*MUL+ADD+p)
show("(st+p)*MUL+ADD", lambda st,p,pos: (st+p)*MUL+ADD)
show("(st^p)*MUL+ADD", lambda st,p,pos: (st^p)*MUL+ADD)
show("st*MUL+ADD+p*MUL", lambda st,p,pos: st*MUL+ADD+p*MUL)
# maybe p added to state first as byte lane then mul
show("(st+p<<0)*MUL+ADD", lambda st,p,pos: (st+p)*MUL+ADD)

# Try to detect xorshift: T=st*MUL+ADD; is st2 == T ^ (T>>s) for some s?
def test_xs(gen):
    for s in range(1,32):
        for d in ('r','l'):
            ok=all( ( (gen(st,p,pos) ^ ((gen(st,p,pos)>>s) if d=='r' else (gen(st,p,pos)<<s)))&0xffffffff)==st2 for st,p,pos,st2 in tr[:50])
            if ok:
                ok2=all( ( (gen(st,p,pos) ^ ((gen(st,p,pos)>>s) if d=='r' else (gen(st,p,pos)<<s)))&0xffffffff)==st2 for st,p,pos,st2 in tr)
                print("XORSHIFT match s=%d d=%s full=%s"%(s,d,ok2)); return True
    return False
print("\nxorshift tests:")
for name,gen in [("st*MUL+ADD",lambda st,p,pos:(st*MUL+ADD)&0xffffffff),
                 ("st*MUL",lambda st,p,pos:(st*MUL)&0xffffffff),
                 ("(st+p)*MUL+ADD",lambda st,p,pos:((st+p)*MUL+ADD)&0xffffffff)]:
    print(name); test_xs(gen)

# Byte-wise: is each output byte an affine fn of input bytes+p? (independent lanes)
print("\n== per-output-byte linear-in-bytes probe (GF2^8? no, mod 256 affine) ==")
from z3 import BitVec,BitVecVal,Solver,sat
for ob in range(4):
    # out_byte = sum a_k*in_byte_k + a4*p + b  mod 256
    coef=[BitVec('a%d'%k,8) for k in range(5)]; B=BitVec('b',8); sol=Solver()
    for idx in range(0,len(tr),max(1,len(tr)//60)):
        st,p,pos,st2=tr[idx]
        ib=[(st>>(8*k))&0xff for k in range(4)]+[p]
        e=B
        for k in range(5): e=e+coef[k]*BitVecVal(ib[k],8)
        sol.add(e==BitVecVal((st2>>(8*ob))&0xff,8))
    r=sol.check()
    if r==sat:
        m=sol.model(); cs=[m[coef[k]].as_long() for k in range(5)]; b=m[B].as_long()
        def f(st,p):
            ib=[(st>>(8*k))&0xff for k in range(4)]+[p]; v=b
            for k in range(5): v=(v+cs[k]*ib[k])&0xff
            return v
        ok=all(f(st,p)==((st2>>(8*ob))&0xff) for st,p,pos,st2 in tr)
        print("  out_byte[%d]: coefs=%s b=%d verify=%s"%(ob,cs,b,ok))
    else:
        print("  out_byte[%d]: UNSAT"%ob)
