import bisect, os, pickle
from elftools.elf.elffile import ELFFile
from elfimg import LIB
CACHE = os.path.join(os.path.dirname(__file__), 'funcs.pkl')
def load():
    if os.path.exists(CACHE): return pickle.load(open(CACHE, 'rb'))
    out = []
    with LIB.open('rb') as f:
        elf = ELFFile(f)
        for e in elf.get_dwarf_info().EH_CFI_entries():
            if hasattr(e, 'header') and 'initial_location' in e.header:
                out.append((e.header['initial_location'], e.header['initial_location'] + e.header['address_range']))
    out.sort(); pickle.dump(out, open(CACHE, 'wb')); return out
F = None
def func_of(a):
    global F
    F = F or load()
    i = bisect.bisect_right(F, (a, 1 << 64)) - 1
    if i >= 0 and F[i][0] <= a < F[i][1]: return F[i]
    return None
if __name__ == '__main__':
    import sys
    for t in sys.argv[1:]:
        r = func_of(int(t, 16)); print(t, r and (hex(r[0]), hex(r[1])))
    print(len(load()))
