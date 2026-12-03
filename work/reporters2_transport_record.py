"""Item 3 evidence file: synthetic transport handshake and inbound message-type scan (artificial server data)."""
import json
from reporters2_msgtype_scan import *
ib = Inbound()
SC = 0x1122334455667788
steps = []
for name, data in [('server_connect_request_flags_0x8', pkt(0x8, SC, 0))]:
    r = ib.receive(data); _, cbs = ib.poll()
    steps.append(dict(step=name, inbound_hex=data.hex(), client_packets=[c.get('record') for c in cbs]))
data = pkt(0x20, SC, ib.nonce()); r = ib.receive(data); _, cbs = ib.poll()
steps.append(dict(step='server_accept_flags_0x20_seq_eq_client_nonce', inbound_hex=data.hex(), client_packets=[c.get('record') for c in cbs], conn_id_after=hex(ib.conn())))
data = pkt(0x3, SC, 0, msg(bytes(32))); r = ib.receive(data); ib.drain(); _, cbs = ib.poll()
steps.append(dict(step='server_data_flags_0x3_msgtype_0', inbound_hex=data.hex(), client_packets=[c.get('record') for c in cbs]))
scan = {}
for v in range(0, 26):
    n, f, ib2 = one(0, v, bytes(24))
    scan[v] = dict(protected_transitions=n, analytics=[e['str'] for e in ib2.ev if e['kind'].startswith('analytics')],
                   readable=[k for k in f if k not in ('0x6b100', '0x6b120', '0xaeff4', '0xaf070', '0x4c100', '0x4c878', '0x4e760', '0x4e790', '0x4c888', '0x4c7f8', '0x4c808', '0x4c810', '0x4c460', '0x38800', '0x6b800', '0x6c194')][:12])
(ROOT / 'outputs/libeac-reporters2-transport.json').write_text(json.dumps(dict(sample_sha256=SHA,
    evidence='synthetic: post-BeginSession(mode 1) model; all server-side packets are artificial; framing from readable 0x5C7A4/0x5C4B8/0x5C2CC/0x5CAD4/0x4CDF0',
    packet_header='u16 version(2) | u16 flags | u64 connection_id | u64 sequence | u32 crc32c(init 0, field zeroed) | fragment',
    message_header='u32 total_len | u32 word1 | u32 crc32c(init 0, field zeroed) | body (u32 body[4..8] read as message type by protected 0x4D79C)',
    handshake=steps, message_type_scan_body_word1=scan), indent=1, default=str) + '\n')
for s in steps: print(s['step'], [(p['size'], p['data_hex']) for p in s['client_packets'] if p])
print({k: (v['protected_transitions'], v['analytics']) for k, v in scan.items() if v['protected_transitions'] != 25})
