#!/usr/bin/env python3
"""One-off extract of the IANA registry "IDNA Rules and Derived Property Values" for the tests of src/names/idna.rs.

Standard library only. The registry table of Unicode 12.0.0 (RFC 9233 made it consistent with that release; IANA has
published no later table, and RFC 9233 5 paragraph 1 adds no exception to RFC 5892) is read from
`https://www.iana.org/assignments/idna-tables-12.0.0/idna-tables-properties.csv`, which a person downloads into a
directory of its own:

    python -I tools/idna_iana.py --csv <idna-tables-properties.csv> --out tests/data/idna-iana-12.0.0.tsv

Output lines are `CLASS<TAB>first<TAB>last` in hexadecimal for PVALID, CONTEXTJ, CONTEXTO and DISALLOWED (maximal runs).
UNASSIGNED is left out: a code point assigned after 12.0.0 is UNASSIGNED in the registry and not in the data of the
crate, which follows the current Unicode release. The IANA registries are dedicated to the public domain (CC0 1.0,
https://www.iana.org/help/licensing-terms).
"""

from __future__ import annotations

import argparse
import hashlib
import sys
from pathlib import Path


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--csv", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    a = ap.parse_args()
    raw = a.csv.read_bytes()
    lines = raw.decode("utf-8").splitlines()
    if lines[0].split(",")[:2] != ["Codepoint", "Property"]:
        raise SystemExit("not an IANA idna-tables-properties.csv")
    cls: dict[int, str] = {}
    for line in lines[1:]:
        cps, prop = line.split(",")[:2]
        lo, _, hi = cps.partition("-")
        for c in range(int(lo, 16), int(hi or lo, 16) + 1):
            cls[c] = prop
    if len(cls) != 0x110000:
        raise SystemExit(f"{len(cls)} code points listed, expected {0x110000}")
    rows = []
    for name in ("PVALID", "CONTEXTJ", "CONTEXTO", "DISALLOWED"):
        start = None
        for c in range(0x110001):
            inside = c <= 0x10FFFF and cls[c] == name
            if inside and start is None:
                start = c
            elif not inside and start is not None:
                rows.append(f"{name}\t{start:X}\t{c - 1:X}")
                start = None
    head = [
        f"# IANA registry 'IDNA Rules and Derived Property Values', table of Unicode 12.0.0 (idna-tables-properties.csv, SHA-256 {hashlib.sha256(raw).hexdigest()}),",
        "# as ranges of PVALID, CONTEXTJ, CONTEXTO and DISALLOWED; UNASSIGNED left out. tools/idna_iana.py. IANA registries: CC0 1.0.",
    ]
    a.out.write_text("\n".join(head + rows) + "\n", encoding="utf-8", newline="\n")
    print(f"{len(rows)} ranges")
    return 0


if __name__ == "__main__":
    sys.exit(main())
