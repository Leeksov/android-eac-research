"""idaproofs: convert a Hex-Rays decompile_many() output file into the redo
dump format (`// 0x<h> @ 0x<h>` header line + the function's pseudocode).

decompile_many() is used for functions whose Hex-Rays run exceeds the IDA
Assist idascript budget: the decompilation and file write happen natively.
Hex-Rays warnings that decompile_many prints after the function (e.g.
"variable 'v0' is possibly undefined") are kept as leading comment lines; the
"local variable allocation has failed" marker, if present, is preserved.

Usage: python3 work/idaproofs_extract_dm.py <decompile_many.c> 0x<h>
"""

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def main(src: str, handler: str) -> None:
    text = Path(src).read_text()
    ea = int(handler, 16)
    marker = f"//----- ({ea:016X}) "
    start = text.index(marker)
    lines = text[start:].splitlines()[1:]
    body, warnings = [], []
    depth_closed = False
    for line in lines:
        if not depth_closed:
            body.append(line)
            if line == "}":
                depth_closed = True
            continue
        if line.startswith("//-----") or line.startswith("// nfuncs="):
            break
        if line.startswith("// "):
            warnings.append(line)
    assert depth_closed, "function end not found"
    out = [f"// {handler} @ {handler}"] + [f"// hexrays-warning: {w[3:]}" for w in warnings] + body
    dest = ROOT / f"scripts/ida_decompile_redo/{handler}_{handler}.c"
    dest.write_text("\n".join(out) + "\n")
    print(dest, len(body), "lines; JUMPOUT", sum("JUMPOUT" in l for l in body), "; alloc_fail", any("allocation has failed" in l for l in out), "; warnings", len(warnings))


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
