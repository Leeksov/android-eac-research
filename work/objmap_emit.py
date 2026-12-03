"""Assemble the curated object-graph + task-scheduler JSON deliverable."""
import json, os
HERE = os.path.dirname(__file__)
OUT = os.path.join(HERE, '..', 'outputs', 'libeac-objmap-object-graph.json')
rtti = {e['vtable']: e for e in json.load(open(os.path.join(HERE, 'objmap_rtti.json')))}

def obj(vt, **kw):
    e = rtti.get(vt, {})
    d = {'vtable': vt, 'rtti': e.get('class'), 'typeinfo': e.get('typeinfo'),
         'n_vtable_methods': e.get('n_methods'), 'vtable_methods': e.get('methods')}
    d.update(kw); return d

doc = {
 'sample_sha256': 'a49bcdf489001b90bfeb1879e332e9ec1c474bdca73ca14579a7435f3b894191',
 'stream': 'objmap',
 'ida_base': 0,
 'evidence': {
   'static': 'capstone 5.0.7 over the relocated ELF image (reporters_lib.Image); RTTI/vtables, FDE function bounds, disassembly, whole-image reference scan.',
   'synthetic': 'object identities/offsets and call-edges from prior Unicorn replays (reporters2 enqueue-trace, model2, vm-function-map). Not Android evidence.'},
 'globals': {
   'g_cEAC': {'addr': '0xc29e0', 'desc': 'void* holding the cEAC instance; accessor 0x36128 (adrp 0xc2000; ldr [x8,#0x9e0])', 'ev': 'static'},
   'listener_vector': {'addr': '0xc29f0', 'desc': 'vector<shared_ptr<ISimpleCheatScan>> of the 5 reporters; built lazily by 0x36D60', 'ev': 'static'},
   'pending_report_queue': {'addr': '0xc2a30', 'desc': 'vector<Report> (64B elems), pthread_mutex @+0x18; push 0x519A4, IsEmpty 0x51930', 'ev': 'static'},
   'session_mode': {'addr': '0xc2ab0', 'desc': '1=ClientServer 2=PeerToPeer; set by BeginSession', 'ev': 'static'},
   'msg_to_server_cb': {'addr': '0xc2a80', 'desc': 'mode-1 MessageToServer sink (EOS sub_9B3554)', 'ev': 'static'},
   'client_data': {'addr': '0xc2ab8', 'desc': 'EOS ClientData (service*) passed back unchanged', 'ev': 'static'},
   'mode2_cbs': {'addr': '0xc2aa0/0xc2aa8', 'desc': 'P2P sinks (EOS sub_99A1A0/sub_99A3EC)', 'ev': 'static'},
   'protector': {'addr': '0xc2ac0', 'desc': 'lazily built AEAD protector (ctor 0x62914) for Protect/UnprotectMessage', 'ev': 'static'},
   'reporter_cfg_3_300000': {'addr': '0x128e0', 'desc': '8-byte const {u32 3, u32 300000} -> task+0x80/+0x84 for Root & Sandbox', 'ev': 'static'},
   'reporter_cfg_8_300000': {'addr': '0x12840', 'desc': '8-byte const {u32 8, u32 300000} -> task+0x80/+0x84 for Integrity & Memory', 'ev': 'static'},
 },
 'objects': [
   obj('0xb9180', name='cEAC', base_class='cEACBase (vtable 0xb9788)', size_bytes='0x1d88',
       heap_instance_synthetic='0x7500090', global_ptr='g_cEAC @0xc29e0',
       constructed_in='JNI_OnLoad protected tree (vtable store sites 0x35f70/0x36004; sub_52028 schedules reporters)',
       key_fields={
         '+0x08': 'cGameClientHydra (EMBEDDED subobject; accessor 0x4961C returns this+8)',
         '+0x16c': 'u32 enqueue/epoch counter (bumped in worker Enqueue 0x6BAD8)',
         '+0x1a78': 'cBackgroundWorker A (EMBEDDED, 0x178B) = synthetic 0x7501B08; receives HardwareId one-shot',
         '+0x1bf0': 'cBackgroundWorker B (EMBEDDED, 0x178B) = synthetic 0x7501C80',
         '+0x1d68': 'vector<Task> PARKED list (0x90B elems) = synthetic 0x7501DF8; holds Root/Sandbox/Integrity/Memory tasks'},
       vtable_slot3='+0x18 -> 0x36b3c -> tailjump sub_52868 (second listener enumerator)'),
   obj('0xb9788', name='cEACBase', note='base of cEAC'),
   obj('0xb9850', name='cGameClientHydra', embedded_at='cEAC+0x08', ctor='0x4BE28',
       key_fields={'+0x08':'=1 after BeginSession','+0x0c':'state/mode (1 or 2); 0x4B768 requires 1|2',
         '+0x10':'active protocol ptr (-> v5 @+0x18 or v6 @+0x9D8)',
         '+0x18':'v5 cGameClientProtocol (EMBEDDED, ctor 0x5E86C)',
         '+0x9d8':'v6 cGameClientProtocol (EMBEDDED, ctor 0x5E86C)',
         '+0x13cc':'traffic state 0=init 1=burst(64KiB/2s) 2=steady(4KiB/2s)',
         '+0x13e8/+0x13f0':'120s flush timers','+0x14d0':'transport nonce',
         '+0x1498':'u32 max message = 0x200','+0x14a0':'outbound packet queue (ctor 0x5BB90)',
         '+0x1638':'cBackgroundWorker (EMBEDDED, ctor 0x6B810) = hydra worker (started by BeginSession, thread 0x75016D0)',
         '+0x1960':'copied GetInterface strings'}),
   obj('0xb9a98', name='v5::cGameClientProtocol', embedded_at='cGameClientHydra+0x18', ctor='0x5E86C',
       note='vtable[16] 0x60D00 returns 5 (version); vtable[17] 0x60D08 returns 3 (msg type?)'),
   obj('0xb9b68', name='v6::cGameClientProtocol', embedded_at='cGameClientHydra+0x9D8', ctor='0x5E86C',
       note='vtable[16] 0x62124 returns 6; vtable[17] 0x6212C returns 3 (or 15 when arg==13)'),
   obj('0xba210', name='cBackgroundWorker', size_bytes='0x178', instances=['cEAC+0x1A78','cEAC+0x1BF0','cGameClientHydra+0x1638'],
       key_fields={'+0x98':'std::multiset<TaskNode> ordered by due time','+0x16c':'u32 enqueue counter',
         '+0x170':'u32 run counter','+0x174':'atomic stop byte (checked in Enqueue 0x6B9B8)'},
       methods_named={'[4]0x6bf10':'thread loop (Run)','[5]0x6b560':'Start (pthread_create -> 0x6B420 -> loop)'},
       enqueue='0x6B988 Enqueue(worker,task,flag=w2,delay_ms=w3,period_ms=w4)',
       wrappers={'0x6B978':'(flag=1,delay=0,period=0) one-shot','0x6BC14':'(flag=1,delay=arg2,period=0)',
                 '0x6BC24':'(flag=0,delay=arg2,period=arg3) periodic'},
       node_ctor='0x6BD60: node due@+0x68 = CLOCK_MONOTONIC + delay_ms*1e6; period@+0x20; id@+0x40',
       loop_reenqueue='0x6C0AC: re-Enqueue(flag=0, delay=period, period) ONLY if callback_result!=0 && !cancelled'),
   obj('0xb9918', name='cAES_GCM_mbedtls', note='game-message Protect/Unprotect AEAD'),
   obj('0xb9978', name='cResourcePool<mbedtls_gcm_context,8>'),
   obj('0xb9c20', name='cHttpsClientImpl_mbedtls', note='Analytics HTTPS telemetry channel'),
   obj('0xba108', name='cUnixSocket'),
   obj('0xba1b8', name='cThread'),
   obj('0xba050', name='cHTTPClient'), obj('0xba0a8', name='cHTTPSClient'),
   obj('0xba2b0', name='CAndroidHardwareID'),
 ],
 'reporters': [
   {'class':'cHardwareIdReporter','vtable':'0xb93e0','base_vtable':'0xb9460','id':'0x46(70)','scheduler_slot2':'0x37898','callback':'0x37E5C','cfg_delay_period':[0,0],'routing':'ENQUEUED immediately to cEAC+0x1A78 via 0x6B978 (flag=1, one-shot)'},
   {'class':'cRootReporter','vtable':'0xb9520','base_vtable':'0xb95a0','id':'0x47(71)','scheduler_slot2':'0x38870','callback':'0x3AD80','cfg_delay_period':[3,300000],'cfg_src':'0x128e0','routing':'PARKED in cEAC+0x1D68'},
   {'class':'cMemoryReporter','vtable':'0xb95b8','base_vtable':'0xb9638','id':'0x48(72)','scheduler_slot2':'0x3B0E8','callback':'0x3BDA8','cfg_delay_period':[8,300000],'cfg_src':'0x12840','routing':'PARKED in cEAC+0x1D68'},
   {'class':'cSandboxReporter','vtable':'0xb9650','base_vtable':'0xb96d0','id':'0x49(73)','scheduler_slot2':'0x3C124','callback':'0x3D334','cfg_delay_period':[3,300000],'cfg_src':'0x128e0','routing':'PARKED in cEAC+0x1D68'},
   {'class':'cIntegrityReporter','vtable':'0xb96e8','base_vtable':'0xb9768','id':'0x4A(74)','scheduler_slot2':'0x3D554','callback':'0x3FB00','cfg_delay_period':[8,300000],'cfg_src':'0x12840','routing':'PARKED in cEAC+0x1D68'},
 ],
 'reporter_base': {'rtti':'ISimpleCheatScan','ctor':'0x51C58','layout':'{vptr; u8 stop_flag@+8; u32 id@+0xC}',
                   'slot0':'0x37E2C ret 1','slot1':'0x51C70 set stop flag','slot2':'per-class scheduler (above)','slot3':'ret stub'},
 'task_struct_0x90': {
   '+0x00..0x30':'std::function<bool(void*)> (vtable 0xB9470, callback addr @+0x08)',
   '+0x40':'reporter this',
   '+0x48':'cancel/flag byte','+0x4c':'u32','+0x50':'u32',
   '+0x58':'u64 (-> node, passed to node_ctor)','+0x60':'u32 = 1','+0x68':'u64',
   '+0x70':'u32 reporter ID (0x46..0x4A)',
   '+0x80':'u32 cfg[0] -> enqueue DELAY (ms) when drained via 0x6BC24',
   '+0x84':'u32 cfg[1] -> enqueue PERIOD (ms); 300000 = 5 min',
   '+0x88':'u32'},
 'scheduler_sub_52028': {
   'reached_by':'JNI_OnLoad -> sub_36134 -> sub_52028 (protected, via call_state_target)',
   'does':['0x36D60 build listener vector','0x52488 reserve local vector<Task>',
           'each reporter slot2 emplaces a Task into the local vector',
           'HardwareId task -> 0x6B978 Enqueue(cEAC+0x1A78, task, flag=1, delay=0, period=0)  [runs once, immediately]',
           'Root/Sandbox/Integrity/Memory tasks -> 0x529F8 vec_grow into cEAC+0x1D68 (parked)'],
   'evidence':'synthetic (libeac-reporters2-enqueue-trace.json) + static disasm of the primitives'},
 'parked_list_consumer': {
   'status':'NOT FOUND in any reachable path (static + all prior synthetic runs)',
   'static_findings':[
     'cEAC+0x1D68 is never read via a plain ldr/str [reg,#0x1d68] anywhere (readable or protected); the writer sub_52028 also computes &parked inside VM handlers, so a disp-scan cannot by itself prove reader absence.',
     'The periodic enqueue wrapper 0x6BC24 (flag=0, delay=arg2, period=arg3) and 0x6BC14 are COMPLETELY UNREFERENCED across the whole image: no b/bl, no ADR/ADRP+ADD materialization, no 64-bit data pointer.',
     'Enqueue 0x6B988 has no caller except the wrapper tails (0x6B984/0x6BC20/0x6BC30) and the loop re-enqueue 0x6C0AC.',
     'Only 0x6B978 (flag=1, one-shot) is wired to real callers: sub_52028 (HardwareId), hydra prepare 0x4CAB8/0x4D110, analytics 0x5813C, HTTPS 0x63C00/0x63FBC/0x643CC/0x64688.',
     'The 63-function VM map and 1137-node state-transition graph contain NO call_state_target edge to 0x6BC24/0x6BC14, and none to 0x6B988 for a parked task.'],
   'synthetic_negatives':'reporters2/model2 saw no read of cEAC+0x1D68 across JNI_OnLoad, GetInterface, BeginSession(1&2), poll, worker drains, transport handshake, inbound types 0..39, forced flush.',
   'conclusion':'The drain is gated behind a condition not reachable offline (no server/live session). Most plausibly a server message or an established hydra/session state triggers a protected handler to iterate cEAC+0x1D68 and Enqueue each task on a cBackgroundWorker (candidate target cEAC+0x1BF0). This is a hypothesis, not proven.'},
 'task_numbers_3_8_300000': {
   'mechanical_meaning':'task+0x80 and task+0x84 are consumed ONLY by the Enqueue path as (delay_ms, period_ms). node due = CLOCK_MONOTONIC + delay_ms; period_ms is the re-run interval applied by loop 0x6C0AC.',
   '3_and_8':'Per-reporter initial DELAY in ms: Root & Sandbox = 3 ms (const 0x128E0), Integrity & Memory = 8 ms (const 0x12840). A fixed stagger between the two reporter groups.',
   '300000':'PERIOD = 300000 ms = 5 minutes.',
   '0_0':'HardwareId = (0,0): no delay, no period; it is the only reporter enqueued immediately (one-shot flag=1), so period is irrelevant for it.',
   'caveat':'Because all five reporter callbacks return 0 (false), the worker loop never re-enqueues them; the 5-min period only takes effect if the (unseen) parked-list drainer re-enqueues or sets the callbacks to return true. In this build the (delay,period) wrapper that would apply these values is itself unreferenced.'},
}
json.dump(doc, open(OUT, 'w'), indent=1)
print("wrote", OUT, "objects:", len(doc['objects']), "reporters:", len(doc['reporters']))
