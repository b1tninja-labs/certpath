#!/usr/bin/env python3
"""One-off oracle for the NFKC of src/names/prep.rs: Python's own database at Unicode 3.2.0.

    python -I tools/nfkc_oracle.py > tests/data/nfkc-3.2.0-oracle.tsv

`unicodedata.ucd_3_2_0` is the Unicode 3.2.0 database that CPython keeps for its `stringprep` module, so it is the
same release as `src/names/unidata.rs` (the module-level `unicodedata.normalize` is the interpreter's current release
and is not used). Output, deterministic (seed fixed):

    C <code point> <NFKC code points>      every code point whose NFKC is not itself (surrogates excluded)
    S <input code points> ; <NFKC>         random strings over the characters that decompose, compose or reorder

Code points are hexadecimal, separated by spaces.
"""

from __future__ import annotations

import random
import sys
import unicodedata

U = unicodedata.ucd_3_2_0


def hx(s: str) -> str:
    return " ".join(f"{ord(c):X}" for c in s)


def main() -> None:
    assert U.unidata_version == "3.2.0"
    print(f"# NFKC at Unicode {U.unidata_version} from Python {sys.version.split()[0]} unicodedata.ucd_3_2_0")
    pool: list[str] = []
    for cp in range(0x110000):
        if 0xD800 <= cp <= 0xDFFF:
            continue
        c = chr(cp)
        n = U.normalize("NFKC", c)
        if n != c:
            print(f"C {cp:X} {hx(n)}")
        if n != c or U.combining(c) != 0 or 0x1100 <= cp <= 0x11FF:
            pool.append(c)
    pool_all = pool + [chr(x) for x in range(0x20, 0x7F)] * 3 + [chr(x) for x in range(0xAC00, 0xD7A4, 97)]
    rng = random.Random(20261204)
    for _ in range(4000):
        s = "".join(rng.choice(pool_all) for _ in range(rng.randint(1, 12)))
        print(f"S {hx(s)} ; {hx(U.normalize('NFKC', s))}")


if __name__ == "__main__":
    main()
