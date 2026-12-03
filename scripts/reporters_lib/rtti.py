from elfimg import Image
import re, json, sys
i = Image()
lo, hi = 0xb9160, 0xb9160+0x5028
ro_lo, ro_hi = 0x123e0, 0x123e0+0x83cc
ti = {}
for a in range(lo, hi, 8):
    p = i.q(a)
    if ro_lo <= p < ro_hi:
        s = i.cstr(p)
        if re.match(r'^(N|[0-9]+[A-Za-z_])', s) and len(s) > 3 and (a-8) not in ti:
            # typeinfo name ptr at a; typeinfo object at a-8
            ti[a-8] = s
# vtables: qword == typeinfo addr preceded by offset-to-top
vt = {}
for a in range(lo, hi, 8):
    p = i.q(a)
    if p in ti:
        if a-8 in ti: continue
        fns = []
        b = a+8
        while b < hi and 0x35550 <= i.q(b) < 0x304000:
            fns.append(hex(i.q(b))); b += 8
        vt[hex(a+8)] = {'class': ti[p], 'typeinfo': hex(p), 'offset_to_top': i.q(a-8) - (1<<64 if i.q(a-8) >> 63 else 0), 'methods': fns}
json.dump(vt, open(sys.argv[1], 'w'), indent=1)
for k, v in vt.items():
    print(k, v['class'][:90], v['offset_to_top'], ' '.join(v['methods'][:12]))
