"""Rank unproved IDA-exported handler exits for manual abstraction review.

This inventory makes no proof claims. It only measures how much pseudocode and
how many terminal variables a reviewer must inspect for each known input set.
"""

import json
import re
from pathlib import Path

from extract_hexrays_exit import extract_assignment_expression, extract_return_expression


ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'outputs'
manifest = json.loads((OUT / 'libeac-decompiler-corpus-manifest.json').read_text())
sampled = json.loads((OUT / 'libeac-sampled-handler-exits.json').read_text())
samples = {}
for row in sampled['entries']:
    samples.setdefault(row['handler'], []).append(row)

rows = []
for row in manifest['handlers']:
    if row['exit_proof_status'] != 'synthetic_samples_only' or not row['terminal_expression_parsed'] or not row['pseudocode_file']:
        continue
    source = (ROOT / row['pseudocode_file']).read_text()
    try:
        target_expr = extract_return_expression(source)
    except Exception:
        continue
    assignments = re.findall(r'\b(v\d+\[98\])\s*=', source)
    state_expr = None
    if assignments and len(set(assignments)) == 1:
        try:
            state_expr = extract_assignment_expression(source, assignments[0])
        except Exception:
            pass
    target_vars = set(re.findall(r'\bv\d+\b', target_expr))
    state_vars = set(re.findall(r'\bv\d+\b', state_expr or ''))
    divergent = sum(item['status'] != 'stable_synthetic_pair' for item in samples[row['handler']])
    rows.append({
        'handler': row['handler'],
        'pseudocode_file': row['pseudocode_file'],
        'source_lines': source.count('\n'),
        'literal_inputs': row['incoming_literal_states'],
        'divergent_inputs': divergent,
        'target_tail_variables': len(target_vars),
        'state_tail_variables': len(state_vars) if state_expr is not None else None,
        'state_assignment': assignments[0] if state_expr is not None else None,
        'target_expression_bytes': len(target_expr),
        'state_expression_bytes': len(state_expr) if state_expr is not None else None,
        'review_score': round((source.count('\n') + 25 * len(target_vars) + 10 * len(state_vars)) / row['incoming_literal_states']),
    })

rows.sort(key=lambda item: (item['review_score'], item['handler']))
result = {
    'sample_sha256': manifest['sample_sha256'],
    'scope': 'manual review queue only; no derived transitions or runtime reachability',
    'unproved_parsed_handlers': len(rows),
    'handlers': rows,
}
(OUT / 'libeac-proof-candidate-queue.json').write_text(json.dumps(result, indent=2)+'\n')
lines = ['# Candidate handler proof queue', '', 'Ranked by pseudocode size and terminal-expression variables per known literal input. This is a review aid, not a proof.', '', '| Handler | Inputs | Divergent | Source lines | Target vars | State vars | Score |', '| --- | ---: | ---: | ---: | ---: | ---: | ---: |']
for item in rows[:30]:
    lines.append(f"| `{item['handler']}` | {item['literal_inputs']} | {item['divergent_inputs']} | {item['source_lines']} | {item['target_tail_variables']} | {item['state_tail_variables'] if item['state_tail_variables'] is not None else '?'} | {item['review_score']} |")
(OUT / 'libeac-proof-candidate-queue.md').write_text('\n'.join(lines)+'\n')
print('queued', len(rows), 'parsed unproved handlers')
