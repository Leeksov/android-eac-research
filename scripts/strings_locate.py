"""Locate per-path ciphertext blobs: run a case, collect all .rodata byte reads, split into
table-zone (0x12400-0x12900) vs ciphertext candidates (elsewhere), list decoded sink strings."""
_REPO = str(__import__('pathlib').Path(__file__).resolve().parents[1])
import sys,json,time
sys.path.insert(0,_REPO + '/scripts')
import devirt_probe as DP
from unicorn import Uc as _Uc
from unicorn.unicorn_const import UC_HOOK_MEM_READ
RS=set()
def mk():
    def f(*a,**k):
        self=_Uc(*a,**k)
        def on_read(u,acc,addr,size,val,_):
            if 0x200<=addr<0x31548:
                for i in range(size):
                    if 0x200<=addr+i<0x31548: RS.add(addr+i)
        self.hook_add(UC_HOOK_MEM_READ,on_read,None,0x200,0x31548); return self
    return f
SB=['/data/user/0/com.epicgames.fortnite/files','/data/user/0/com.epicgames.fortnite',
    '/data/app/~~sample/com.epicgames.fortnite/base.apk','/data/app/~~sample/com.epicgames.fortnite/lib/arm64']
CASES={
 'memory':dict(from_entry=True,entry_addr=0x3BDA8,entry_x0=0x7200000,simulate_libc=True,stop=0x7400000,
   syscall_responses={56:3,57:0,113:0},read_data_by_fd={3:b'00400000-00452000 r-xp 00000000 00:00 0 /system/lib64/libc.so\n'},
   max_transitions=2000,max_instructions=20_000_000),
 'integrity':dict(from_entry=True,entry_addr=0x3FB00,entry_x0=0x7200000,simulate_libc=True,stop=0x7400000,
   syscall_responses={56:3,63:0,57:0,113:0},max_transitions=2000,max_instructions=20_000_000),
 'hardware':dict(from_entry=True,entry_addr=0x37E5C,entry_x0=0x7204000,simulate_getenv=True,simulate_libc=True,
   initial_u64_overrides={0xC4948:0x7200000},initial_bytes_overrides={0x7204800:b'0123456789abcdef\0'},
   jni_responses={6:0x7204100,33:0x7204200,23:0,35:0x7204300,113:0x7204400,167:0x7204500,115:0x7204600,169:0x7204800,170:0,228:0,31:0x7204900,94:0x7204A00,101:1700000000000},
   property_values={'ro.build.date':'x','ro.product.manufacturer':'x','ro.product.model':'x','ro.product.board':'x','ro.soc.model':'x','ro.hardware':'x'},
   syscall_responses={113:0},stop=0x7400000,max_transitions=4000,max_instructions=20_000_000),
 'sandbox':dict(from_entry=True,entry_addr=0x3D334,entry_x0=0x7204000,simulate_getenv=True,simulate_libc=True,
   initial_u64_overrides={0xC4948:0x7200000},
   initial_bytes_overrides={0x7204800+i*0x100:p.encode()+b'\0' for i,p in enumerate(SB)},
   jni_responses={6:0x7204100,33:0x7204200,23:0,35:0x7204300,31:0x7204400,170:0,228:0,94:0x7204500,95:0x7204600,169:0x7204800},
   syscall_responses={113:0},stop=0x7400000,max_transitions=4000,max_instructions=20_000_000),
}
def rngs(a):
    o=[]
    for x in sorted(a):
        if o and x==o[-1][1]: o[-1][1]=x+1
        else: o.append([x,x+1])
    return o
name=sys.argv[1]; kw=CASES[name]; RS.clear(); DP.Uc=mk()
props,sysc,jni,fmt=[],[],[],[]
t0=time.time();info={}
try:
    _,_,pc,_,err=DP.run(0,stop_info=info,property_calls=props,syscall_calls=sysc,jni_call_details=jni,format_calls=fmt,**kw)
except Exception as e: pc,err=0,f'EXC {e}'
R=rngs(RS)
TABLE=[r for r in R if 0x12400<=r[0]<0x12900]
CIPH=[r for r in R if not(0x12400<=r[0]<0x12900) and r[1]-r[0]>=4]
print(name,round(time.time()-t0,1),'stop',hex(pc),str(err)[:30])
print(' ciphertext-candidate ranges:',[[hex(a),hex(b),b-a] for a,b in CIPH])
strs=sorted(set([p['name'] for p in props if p.get('name')]+[s[4] for s in sysc if s[4]]+[c.get('text','') for c in jni if c.get('text')]+[f.get('format','') for f in fmt if f.get('format')]))
for s in strs:
    if s and all(32<=ord(c)<127 for c in s): print('   ',repr(s))
