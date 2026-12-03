"""Consolidate reporters3 captures into JSON for the writeup (synthetic)."""
_REPO = str(__import__('pathlib').Path(__file__).resolve().parents[1])
import json, struct
from reporters3_fields import run, diff_offsets, ROOT

SHA = 'a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191'
PKG = 'com.epicgames.fortnite'
APK = '/data/app/~~synthetic==/com.epicgames.fortnite-synthetic=='
L1 = b'5f0000000-5f0001000 r-xp 00000000 fd:01 1234 /data/local/tmp/sample.so\n'

def hdr(h): return h[:76]  # first 38 bytes hex

out = {'sample_sha256': SHA, 'evidence': 'synthetic (Unicorn Model2, artificial JNI/property/syscall/file inputs); not Android evidence',
       'reporters': {}}

# hardware
hw = run('hardware')
out['reporters']['hardware'] = dict(type=hw['rec']['type'], seq=hw['rec']['sub'], len=hw['rec']['len'],
    pre_ctor_hex=hw['rec']['input_hex'], header_hex_0_37=hdr(hw['rec']['input_hex']),
    collected_props=hw['props'], firstInstall_render=hw['snpr'])

# sandbox
sb = run('sandbox')
out['reporters']['sandbox'] = dict(type=sb['rec']['type'], seq=sb['rec']['sub'], len=sb['rec']['len'],
    pre_ctor_hex=sb['rec']['input_hex'], header_hex_0_37=hdr(sb['rec']['input_hex']),
    collected=[c for c in sb['coll'] if c[0] == 'jni_str'])

# memory
mem = run('memory', files={'/proc/self/maps': L1})
out['reporters']['memory'] = dict(type=mem['rec']['type'], seq=mem['rec']['sub'], len=mem['rec']['len'],
    pre_ctor_hex=mem['rec']['input_hex'], header_hex_0_37=hdr(mem['rec']['input_hex']))

# root
rt = run('root', props={'ro.dalvik.vm.native.bridge': 'libzygisk.so'})
out['reporters']['root'] = dict(type=rt['rec']['type'], seq=rt['rec']['sub'], len=rt['rec']['len'],
    pre_ctor_hex=rt['rec']['input_hex'], header_hex_0_37=hdr(rt['rec']['input_hex']))

# header cross-compare: how many of bytes 0-37 are identical across reporters (ciphertext)
heads = {k: bytes.fromhex(v['header_hex_0_37']) for k, v in out['reporters'].items()}
out['header_note'] = ('headers are stage-1 ciphertext and per-reporter keystream differs, so cross-reporter byte equality '
                      'is not expected; within a reporter bytes 28-31 are a content digest and 12-15 a body length/count')

(ROOT / 'scripts/reporters3_capture.json').write_text(json.dumps(out, indent=1, default=str))
for k, v in out['reporters'].items():
    print('%-10s type=%s seq=%s len=%d hdr=%s' % (k, v['type'], v['seq'], v['len'], v['header_hex_0_37']))
print('saved work/reporters3_capture.json')
