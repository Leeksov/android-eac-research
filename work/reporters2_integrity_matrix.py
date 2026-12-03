"""Item 5 matrix (synthetic): integrity reporter with realistic smaps (incl. Swap:) and variants."""
import json, collections
from reporters2_integrity import *
CASES = [('clean_realistic', {}, None), ('clean_minimal_no_swap', dict(realistic=False), None),
         ('anon4_dirty4', dict(anon=4, dirty=4), None), ('swap4', dict(swap=4), None),
         ('live_patch_0x80000', {}, 0x80000), ('anon4_dirty4_live_patch_0x80000', dict(anon=4, dirty=4), 0x80000),
         ('live_patch_0x36000', {}, 0x36000), ('live_patch_0xd0000_protected_seg', {}, 0xD0000),
         ('dlsym_match_clean', {}, None, dict(dlsym_match=True)), ('dlsym_match_live_patch_0x80000', {}, 0x80000, dict(dlsym_match=True)),
         ('dlsym_match_got_slot_0xbe570_redirected', {}, None, dict(dlsym_match=True, got_patch=0xBE588)),
         ('dlsym_match_minimal_smaps', dict(realistic=False), None, dict(dlsym_match=True))]
rows = []
for case, kw, patch, *more in CASES:
    out, m = run(case, smaps_kw=kw, patch=patch, **(more[0] if more else {}))
    names = collections.Counter(e['name'] for e in out['events'])
    first_cmp = next((e for e in out['events'] if e['name'] == 'cmp_4313c'), None)
    gates = [e for e in out['events'] if e['kind'] == 'gate']
    appends = [e for e in out['events'] if e['name'] == 'append_44130']
    ctors = [e for e in out['events'] if e['name'] == 'Report_ctor']
    lr = m.st.get('live_reads', [])
    row = dict(case=case, smaps=kw, live_patch=hex(patch) if patch else None, stop=out['stop'], transitions=out['transitions'],
               call_counts=dict(names), cmp_call=first_cmp, gates=gates[:4], append_calls=appends[:10], report_ctor=ctors,
               live_reads_n=len(lr), live_read_ranges=sorted({(a, n) for a, n in lr})[:12], sscanf_n=len(m.st.get('sscanf', [])),
               queue_len=(lambda b, e: (e - b) // 64 if b else 0)(*struct.unpack('<QQ', rd(m, 0xC2A30, 16))))
    if ctors:
        b, e = struct.unpack('<QQ', rd(m, 0xC2A30, 16)); t = rd(m, e - 64, 64); pb, pe = u64(t, 8), u64(t, 16)
        row['last_record'] = dict(type=hex(struct.unpack_from('<I', t, 0)[0]), sub=struct.unpack_from('<H', t, 4)[0], len=pe - pb, trailer=t[32:].hex())
    row['options'] = more[0] if more else {}
    rows.append(row)
    print(case, out['stop']['reason'], out['transitions'], dict(names), 'live_reads', len(lr), 'q', row['queue_len'], row.get('last_record'))
(ROOT / 'outputs/libeac-reporters2-integrity-matrix.json').write_text(json.dumps(dict(sample_sha256=SHA,
    evidence='synthetic: relocated model after synthetic BeginSession; integrity callback 0x3FB00 with libeac itself as the only dl_iterate_phdr module, on-disk bytes served for the module path, generated /proc/self/smaps, /proc/self/mem and process_vm_readv served from emulator memory',
    rows=rows), indent=1, default=str) + '\n')
