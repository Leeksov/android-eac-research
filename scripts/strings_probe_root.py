_REPO = str(__import__('pathlib').Path(__file__).resolve().parents[1])
import sys
sys.path.insert(0,_REPO + '/scripts')
import devirt_probe as DP
from unicorn import Uc as _Uc
from unicorn.unicorn_const import UC_HOOK_MEM_READ
RS=set()
def mk():
    def f(*a,**k):
        self=_Uc(*a,**k)
        def on_read(u,acc,addr,size,val,_):
            if 0<=addr<0x31548:
                for i in range(size): RS.add(addr+i)
        self.hook_add(UC_HOOK_MEM_READ,on_read,None,0,0x31548)
        return self
    return f
DP.Uc=mk()
props,sysc=[],[]
DP.run(0,from_entry=True,entry_addr=0xD39DC,entry_x0=0x7200000,simulate_libc=True,stop=0x7400000,
       syscall_responses={56:3,64:13,57:0,79:0,63:0,113:0},
       property_values={'ro.debuggable':'1','ro.dalvik.vm.native.bridge':'libzygisk.so'},
       max_transitions=2000,max_instructions=20_000_000,property_calls=props,syscall_calls=sysc)
# compress
def rngs(a):
    o=[]
    for x in sorted(a):
        if o and x==o[-1][1]: o[-1][1]=x+1
        else: o.append([x,x+1])
    return o
for a,b in rngs(RS):
    if b-a>=4: print(hex(a),hex(b),b-a)
print("n_props",len(props),"n_sysc",len(sysc))
