#!/usr/bin/env python3
"""One-off extract of Unicode's NormalizationTest.txt for the NFC code in src/names/idna.rs (`docs/notes/idna.md`).

Standard library only. Run it on a directory of its own that holds the file:

    python -I tools/idna_nfc_vectors.py --normalization-test <NormalizationTest.txt> --version 18.0.0 \
        --skip-part1 --out tests/data/idna-nfc-18.0.0.tsv

The output keeps every line of the file whose five columns are not all equal (the trivial lines add nothing the
others do not exercise), as `c1 c2 c3 c4 c5` with each column a space-separated list of hexadecimal code points and
the columns separated by tabs. The file's own contract (its header) is: NFC(c1) = NFC(c2) = NFC(c3) = c2 and
NFC(c4) = NFC(c5) = c4. Unicode data files are used under the Unicode License v3 (https://www.unicode.org/license.txt);
the notice is repeated in the output header.
"""

from __future__ import annotations

import argparse
import hashlib
import sys
from pathlib import Path


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--normalization-test", type=Path, required=True)
    ap.add_argument("--version", required=True)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument(
        "--skip-part1",
        action="store_true",
        help="leave out Part 1, the character-by-character lines (17154 of the 20k); the unit test runs them from the file itself when CERTPATH_NORMALIZATION_TEST_IDNA names it",
    )
    a = ap.parse_args()
    raw = a.normalization_test.read_bytes()
    text = raw.decode("utf-8")
    first = text.splitlines()[0]
    if a.version not in first:
        raise SystemExit(f"first line {first!r} does not name Unicode {a.version}")
    rows = []
    part = None
    for line in text.splitlines():
        body = line.split("#", 1)[0].strip()
        if line.startswith("@Part"):
            part = line.split()[0]
        if not body or body.startswith("@"):
            continue
        if a.skip_part1 and part == "@Part1":
            continue
        cols = body.split(";")[:5]
        if len(cols) != 5:
            raise SystemExit(f"bad line {line!r}")
        cols = [c.strip() for c in cols]
        if len(set(cols)) == 1:
            continue
        rows.append("\t".join(cols))
    head = [
        f"# NFC vectors from <https://www.unicode.org/Public/{a.version}/ucd/NormalizationTest.txt> (SHA-256 {hashlib.sha256(raw).hexdigest()}),",
        f"# every line (Part 1 {'left out' if a.skip_part1 else 'kept'}) whose five columns are not all equal. Columns c1..c5; NFC(c1) = NFC(c2) = NFC(c3) = c2 and NFC(c4) = NFC(c5) = c4.",
        "# Copyright (c) 1991-2026 Unicode, Inc. Unicode data files are distributed under the Unicode License v3,",
        "# https://www.unicode.org/license.txt, whose notice applies to this extract.",
    ]
    a.out.write_text("\n".join(head + rows) + "\n", encoding="utf-8", newline="\n")
    print(f"{len(rows)} lines")
    return 0


if __name__ == "__main__":
    sys.exit(main())
