"""Writes tests/data/transcode-oracle.tsv: Python's UTF-16BE and UTF-32BE codecs on the octet strings that certpath's
BMPString and UniversalString transcoding (src/names/transcode.rs) is checked against (docs/notes/oracles.md).

Run once, with the standard library only:  python -I tools/transcode_oracle.py > tests/data/transcode-oracle.tsv

Columns: kind (bmp or uni), the octets in hex, Python's result as space-separated hex code points, or ERR when the
strict codec raises. For kind bmp Python decodes UTF-16, which pairs surrogates; a BMPString has no pairs, so the Rust
test requires a refusal whenever a code unit is a surrogate, whatever Python says, and equality otherwise.
"""

import random
import sys

rng = random.Random(0x4518)


def py(kind, octets):
    codec = "utf-16-be" if kind == "bmp" else "utf-32-be"
    try:
        return " ".join("%X" % ord(c) for c in octets.decode(codec))
    except UnicodeDecodeError:
        return "ERR"


rows = []
units = [0, 1, 0x7F, 0x80, 0xFF, 0x100, 0x7FF, 0x800, 0xD7FF, 0xD800, 0xDBFF, 0xDC00, 0xDFFF, 0xE000, 0xFFFD, 0xFFFE, 0xFFFF]
for u in units:
    rows.append(("bmp", u.to_bytes(2, "big")))
points = units + [0x10000, 0x10FFFF, 0x110000, 0x7FFFFFFF, 0xFFFFFFFF, 0x1F600, 0x20000]
for c in points:
    rows.append(("uni", c.to_bytes(4, "big")))
for kind, width in (("bmp", 2), ("uni", 4)):
    rows.append((kind, b""))
    for n in (1, 3, 5, 7):  # octet counts that are not a whole number of characters
        rows.append((kind, bytes(rng.randrange(256) for _ in range(n))))
# a surrogate pair as UTF-16
rows.append(("bmp", bytes.fromhex("D83DDE00")))
rows.append(("bmp", bytes.fromhex("D83D0041")))
for _ in range(2000):
    n = rng.randrange(1, 7)
    pool = [rng.randrange(0x80), rng.randrange(0x10000), rng.randrange(0xD800, 0xE000), rng.randrange(0xE000, 0x10000)]
    rows.append(("bmp", b"".join(rng.choice(pool).to_bytes(2, "big") for _ in range(n))))
    pool = [rng.randrange(0x80), rng.randrange(0x10000), rng.randrange(0xD800, 0xE000), rng.randrange(0x10000, 0x110000), rng.randrange(0x110000, 0x120000), rng.randrange(1 << 32)]
    rows.append(("uni", b"".join(rng.choice(pool).to_bytes(4, "big") for _ in range(n))))
for kind, octets in rows:
    sys.stdout.write("%s\t%s\t%s\n" % (kind, octets.hex().upper(), py(kind, octets)))
