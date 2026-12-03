_REPO = str(__import__('pathlib').Path(__file__).resolve().parents[1])
import json
S = json.load(open(_REPO + '/scripts/reporters2_stage1_samples.json'))
tr=[]
for s in S:
    seq=[t for t in s['seq'] if t[0] is not None]
    for i in range(len(seq)-1):
        pos,st,p,c=seq[i]; st2=seq[i+1][1]
        tr.append((st&0xffffffff,p&0xff,pos,st2&0xffffffff))

# Build input vectors over GF(2): 32 state bits + 8 p bits + 1 (const). Also optionally pos bits.
def invec(st,p,pos, usepos=False):
    bits=[(st>>k)&1 for k in range(32)]+[(p>>k)&1 for k in range(8)]
    if usepos: bits+=[(pos>>k)&1 for k in range(8)]
    bits+=[1]
    return bits

def gf2_solve_for_bit(rows, targets):
    # solve A x = b over GF(2); rows: list of bit-lists, targets: list of 0/1
    import copy
    ncol=len(rows[0])
    # augmented
    A=[ (sum((rows[r][c]<<c) for c in range(ncol)) | (targets[r]<<ncol)) for r in range(len(rows))]
    # Gaussian elimination
    pivots={}
    used=[False]*len(A)
    col_pivot_row={}
    rref=A[:]
    row=0
    for col in range(ncol):
        piv=None
        for r in range(row,len(rref)):
            if (rref[r]>>col)&1: piv=r;break
        if piv is None: continue
        rref[row],rref[piv]=rref[piv],rref[row]
        for r in range(len(rref)):
            if r!=row and ((rref[r]>>col)&1): rref[r]^=rref[row]
        col_pivot_row[col]=row; row+=1
    # check consistency: any row with all-zero coeff but target 1
    for r in rref:
        if (r & ((1<<ncol)-1))==0 and ((r>>ncol)&1)==1:
            return None  # inconsistent
    # extract a particular solution
    x=[0]*ncol
    for col,rr in col_pivot_row.items():
        x[col]=(rref[rr]>>ncol)&1
    return x

for usepos in (False, True):
    print("== GF(2) affine fit (usepos=%s) =="%usepos)
    rows=[invec(st,p,pos,usepos) for st,p,pos,st2 in tr]
    allok=True
    sols=[]
    for j in range(32):
        targets=[(st2>>j)&1 for st,p,pos,st2 in tr]
        x=gf2_solve_for_bit(rows,targets)
        if x is None:
            print("  out bit %2d: INCONSISTENT (not GF2-affine)"%j); allok=False; sols.append(None);
            break
        # verify
        ok=all((sum(rows[r][c]*x[c] for c in range(len(x)))&1)==targets[r] for r in range(len(rows)))
        sols.append((x,ok))
        if not ok: allok=False
    if allok and all(s and s[1] for s in sols):
        print("  ALL 32 output bits are GF(2)-affine in (state,p%s). Mixer is linear over GF(2)!"%(",pos" if usepos else ""))
        # dump matrix compactly
        for j,(x,ok) in enumerate(sols):
            st_mask=sum(x[k]<<k for k in range(32))
            p_mask=sum(x[32+k]<<k for k in range(8))
            const=x[-1]
            posmask = sum(x[40+k]<<k for k in range(8)) if usepos else 0
            print("   bit%2d: state&%08x ^ p&%02x ^ pos&%02x ^ %d"%(j,st_mask,p_mask,posmask,const))
        break
    else:
        print("  not fully GF(2)-affine")
