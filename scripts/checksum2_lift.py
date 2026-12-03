"""checksum2: lift a lane transform from value traces (positions that are c*a, k*g(c*a), ...). machine replay."""
import sys, random; sys.path.insert(0, 'work')
from checksum2_valtrace import valtrace
from checksum2_lib import MASK

inv = lambda x: pow(x, -1, 1 << 64)
g = lambda y: y ^ ((y >> 32) >> (y >> 60))


def traces(st, stops, make_u64, avals):
    return [valtrace(st, stops, u64=make_u64(a))[0] for a in avals]


def lift(runs, avals, out_vals=None):
    n = len(runs[0])
    lin = {}
    rep = []
    for i in range(n):
        vs = [x[i][2] for x in runs]
        cs = {(v * inv(a)) & MASK for v, a in zip(vs, avals)}
        if len(cs) == 1:
            c = cs.pop()
            if c and c not in lin: lin[c] = i; rep.append(('LIN', i, hex(runs[0][i][0]), runs[0][i][1], hex(c)))
    for i in range(n):
        vs = [x[i][2] for x in runs]
        if len(set(vs)) == 1: continue
        for c in lin:
            gs = [g((c * a) & MASK) for a in avals]
            if all(gg & 1 for gg in gs):
                ks = {(v * inv(gg)) & MASK for v, gg in zip(vs, gs)}
                if len(ks) == 1:
                    rep.append(('KG', i, hex(runs[0][i][0]), runs[0][i][1], 'c=' + hex(c), 'k=' + hex(ks.pop())))
            if all(v == gg for v, gg in zip(vs, gs)):
                rep.append(('G', i, hex(runs[0][i][0]), runs[0][i][1], 'c=' + hex(c)))
            shs = [((c * a & MASK) >> 32) >> ((c * a & MASK) >> 60) for a in avals]
            if all(s & 1 for s in shs):
                ks = {(v * inv(s)) & MASK for v, s in zip(vs, shs)}
                if len(ks) == 1:
                    rep.append(('KSH', i, hex(runs[0][i][0]), runs[0][i][1], 'c=' + hex(c), 'k=' + hex(ks.pop())))
        if out_vals and all(v == o for v, o in zip(vs, out_vals)):
            rep.append(('OUT', i, hex(runs[0][i][0]), runs[0][i][1]))
    return rep
