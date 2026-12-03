"""Check the three encoded equalities controlling v664 at 0x222EEC.

This solves only the local predicate over v166. It does not establish that a
model for v166 can arise from the bridge's entry context.
"""

import json
from pathlib import Path

import z3

from extract_hexrays_exit import BitVecTranslator, extract_assignment_expression, normalize_expression, parse_expression


source = Path('scripts/ida_decompile_bridges/0x2225f8_0x2225f8.c').read_text()
v166 = z3.BitVec('v166', 64)
translator = BitVecTranslator({'v166': v166})
v167 = translator.translate(parse_expression(extract_assignment_expression(source, 'v167')))
translator.bindings['v167'] = v167

anchor = 'v170 = ((0xC15BC89A7E1B357FLL'
start = source.index(anchor) + len('v170 = ')
first_expr = normalize_expression(source[start:source.index(';', start)])
first = translator.translate(parse_expression(first_expr))
v168 = translator.translate(parse_expression(extract_assignment_expression(source, 'v168')))
v169 = translator.translate(parse_expression(extract_assignment_expression(source, 'v169')))

solver = z3.Solver()
solver.set(timeout=30000)
solver.add(first == 1, v168 == 0x1B928B7E9928DA07, v169 == 0xCE5A456D58EE4810)
result = solver.check()
output = {'scope': 'local predicate only; logical shifts confirmed against IDA instructions', 'solver': str(result), 'assertions': len(solver.assertions())}
if result == z3.sat:
    output['v166_model'] = hex(solver.model().eval(v166).as_long())
if result == z3.unknown:
    output['reason_unknown'] = solver.reason_unknown()
Path('scripts/bridge_2225f8_opaque_smt.json').write_text(json.dumps(output, indent=2)+'\n')
print(output)
