"""Item 2 summary (synthetic): record layout, stage-2 RC4+ variant verification, trailer = PRNG words,
record +4 = sequence counter, stage-1 per-byte XOR taps for the memory record path region."""
import json, struct
from reporters2_payload_trace import *
from reporters2_rc4plus import crypt
from reporters2_cipher_tap import tap
rows = []
for rep, var in [('root', 'root_zygisk'), ('memory', 'memory_one'), ('memory', 'memory_one_b'), ('hardware', 'hardware')]:
    o = trace(rep, var)
    c = o['ctor'][-1]; rec = o['records'][-1]
    pre = bytes.fromhex(c['data_at_ctor']); post = bytes.fromhex(rec['payload']); t = bytes.fromhex(rec['trailer'])
    prng = [int(p['x'][0], 16) for p in o['prng'][1:]]
    row = dict(reporter=rep, variant=var, type=c['type'], record_u16_at_4=rec['sub'], payload_len=len(pre),
               stage1_output_at_ctor=pre.hex(), queued_payload=post.hex(), trailer=rec['trailer'],
               trailer_first_24_bytes_equal_prng_outputs_2_to_4=t[:24] == b''.join(struct.pack('<Q', v) for v in prng[:3]),
               stage2_rc4plus_variant_reproduces_queued_payload=crypt(pre, t) == post,
               stage2_decrypt_of_queued=crypt(post, t).hex())
    if rep == 'memory':
        r, it, ctors, m = tap(rep, var)
        pairs = []
        for i in range(len(it)):
            p, cc = it[i]['p'] & 0xFF, it[i]['c'] & 0xFF
            pairs.append(dict(pos=38 + i, p=p, c=cc, k=p ^ cc, p_chr=chr(p) if 32 <= p < 127 else None))
        row['stage1_taps_path_region'] = pairs
        row['stage1_taps_check_c_equals_ciphertext_at_ctor'] = all(pre[x['pos']] == x['c'] for x in pairs)
    rows.append(row)
    print(var, row['type'], row['record_u16_at_4'], row['payload_len'], row['stage2_rc4plus_variant_reproduces_queued_payload'], row['trailer_first_24_bytes_equal_prng_outputs_2_to_4'], row.get('stage1_taps_check_c_equals_ciphertext_at_ctor'))
(ROOT / 'reports/libeac-reporters2-record-crypto.json').write_text(json.dumps(dict(sample_sha256=SHA,
    evidence='synthetic (post-BeginSession relocated model; JNI generic defaults; artificial property/maps inputs); cipher identification from taps of protected handlers',
    stage2='RC4 KSA keyed with the 32-byte record trailer, then PRGA: i+=1; j+=S[i]; swap; t=S[i]+S[j]; t2=S[(i<<5^j>>3)]+S[(j<<5^i>>3)]; out=(S[t]+S[t2^0xAA]) ^ S[j+S[i]]; payload ^= out (see work/reporters2_rc4plus.py variant C)',
    stage1='per-byte XOR, K_pos = byte (pos mod 4) of a 32-bit chained state; state update = MBA-obfuscated multiply/xorshift mixer in 10-bit limbs (bfi #20,#12), input includes the previous plaintext byte; closed form not recovered',
    rows=rows), indent=1) + '\n')
