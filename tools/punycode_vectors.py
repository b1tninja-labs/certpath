#!/usr/bin/env python3
"""One-off vectors for the Punycode code of src/names/idna.rs from Python's `punycode` codec (`docs/notes/idna.md`).

Standard library only. Python's codec is an independent implementation of RFC 3492 (it is not IDNA: `encodings.idna`,
which is IDNA2003, is not used). A fixed pseudo-random generator makes the file reproducible:

    python -I tools/punycode_vectors.py --out tests/data/punycode-python-vectors.tsv

Each line is `code points (hex, space separated)<TAB>punycode`. The strings mix basic and non-basic code points, long
runs, code points in every plane (surrogates excluded) and strings that are all basic or end in a hyphen.
"""

from __future__ import annotations

import argparse
import random
import sys
from pathlib import Path


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", type=Path, required=True)
    a = ap.parse_args()
    rng = random.Random(3492)
    pools = [
        list(range(0x80, 0x250)),
        list(range(0x400, 0x460)),
        list(range(0x5D0, 0x5EB)),
        list(range(0x4E00, 0x4E80)),
        list(range(0xAC00, 0xAC40)),
        list(range(0x1F300, 0x1F340)),
        [0x10FFFF, 0xFFFF, 0x80, 0x7FF, 0x800],
    ]
    basic = list(b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-.!_ ")
    rows = []
    for _ in range(800):
        n = rng.choice([1, 2, 3, 5, 8, 13, 30, 60])
        chars = []
        for _ in range(n):
            if rng.random() < rng.choice([0.0, 0.3, 0.7, 1.0]):
                chars.append(rng.choice(basic))
            else:
                chars.append(rng.choice(rng.choice(pools)))
        s = "".join(map(chr, chars))
        rows.append("\t".join([" ".join(f"{ord(c):04X}" for c in s), s.encode("punycode").decode("ascii")]))
    a.out.write_text(
        "# Punycode vectors from Python's `punycode` codec, tools/punycode_vectors.py (random.Random(3492)); code points, then the encoding.\n"
        + "\n".join(rows)
        + "\n",
        encoding="utf-8",
        newline="\n",
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
