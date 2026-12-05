#!/usr/bin/env python3
"""One-off differential oracle for the IDNA2008 derived property of src/names/idna_data.rs (`docs/notes/idna.md`).

NOT part of the build and not a dependency of anything: it reads the tables of the published `idna` package (the
IDNA2008 reference implementation for Python, an independent computation of RFC 5892 section 3 from Unicode data, the
`idna.idnadata` module of version 3.20, Unicode 18.0.0) and writes them as plain ranges. Python's `encodings.idna` is
IDNA2003 and is not used; UTS #46 data (IdnaMappingTable, IdnaTestV2) is not IDNA2008 and is not used.

    python tools/idna_oracle.py --out tests/data/idna-derived-idna-3.20-unicode-18.0.0.tsv

Output lines are `CLASS<TAB>first<TAB>last` in hexadecimal for PVALID, CONTEXTJ and CONTEXTO; every other code point is
DISALLOWED or UNASSIGNED (this oracle does not tell them apart).
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", type=Path, required=True)
    a = ap.parse_args()
    import idna
    import idna.idnadata as d

    rows = [
        f"# IDNA2008 PVALID, CONTEXTJ and CONTEXTO ranges of the `idna` package {idna.__version__}, tables for Unicode {d.__version__};",
        "# one-off oracle for src/names/idna_data.rs (tools/idna_oracle.py). Other code points are DISALLOWED or UNASSIGNED.",
    ]
    for name in ("PVALID", "CONTEXTJ", "CONTEXTO"):
        spans = []
        for v in d.codepoint_classes[name]:
            lo, hi = v >> 32, v & 0xFFFFFFFF  # packed, hi exclusive
            if spans and spans[-1][1] + 1 == lo:
                spans[-1] = (spans[-1][0], hi - 1)
            else:
                spans.append((lo, hi - 1))
        rows.extend(f"{name}\t{lo:X}\t{hi:X}" for lo, hi in spans)
    a.out.write_text("\n".join(rows) + "\n", encoding="utf-8", newline="\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
