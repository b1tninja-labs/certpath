#!/usr/bin/env python3
"""Generate src/names/unidata.rs: the Unicode data the RFC 4518 string preparation needs.

Standard library only. Run it from the repository root, with the interpreter in isolated mode, on files kept in a
directory of their own (they are data, not code):

    python -I tools/gen_unidata.py --unicode-dir <dir with UnicodeData-3.2.0.txt, CompositionExclusions-3.2.0.txt,
        DerivedNormalizationProps-3.2.0.txt> --rfc3454 <rfc3454.txt> --rfc4518 <rfc4518.txt> --out src/names/unidata.rs

`--check` regenerates in memory and fails when the committed file differs. Nothing is typed from memory: the tables of
RFC 3454 (A.1, B.2, C.3, C.4, C.5, C.8) and the combining marks of RFC 4518 Appendix A are parsed from the RFC text,
and the normalization data is computed from the Unicode 3.2.0 data files named in the output header.
"""

from __future__ import annotations

import argparse
import hashlib
import re
import sys
from pathlib import Path

UNICODE_BASE = "https://www.unicode.org/Public/3.2-Update/"
UNICODE_FILES = (
    "UnicodeData-3.2.0.txt",
    "CompositionExclusions-3.2.0.txt",
    "DerivedNormalizationProps-3.2.0.txt",
)
TEST_ONLY = ("MAPPED_TO_NOTHING_B1",)
SBASE, LBASE, VBASE, TBASE = 0xAC00, 0x1100, 0x1161, 0x11A7
LCOUNT, VCOUNT, TCOUNT = 19, 21, 28
SCOUNT = LCOUNT * VCOUNT * TCOUNT  # 11172 Hangul syllables


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def rfc_table(text: str, name: str) -> list[str]:
    """The data lines between `Start Table <name>` and `End Table <name>`, page furniture removed."""
    lines = text.splitlines()
    start = next(i for i, l in enumerate(lines) if l.strip() == f"----- Start Table {name} -----")
    end = next(i for i, l in enumerate(lines) if l.strip() == f"----- End Table {name} -----")
    out = []
    for l in lines[start + 1 : end]:
        s = l.strip().replace("\x0c", "")
        if not s or s.startswith("Hoffman & Blanchet") or s.startswith("RFC 3454 "):
            continue
        out.append(s)
    return out


def parse_ranges(entries: list[str]) -> list[tuple[int, int]]:
    out = []
    for e in entries:
        body = e.split(";")[0].strip()
        if "-" in body:
            a, b = body.split("-")
            out.append((int(a, 16), int(b, 16)))
        else:
            out.append((int(body, 16), int(body, 16)))
    return out


def merge(ranges: list[tuple[int, int]]) -> list[tuple[int, int]]:
    out: list[tuple[int, int]] = []
    for lo, hi in sorted(ranges):
        if out and lo <= out[-1][1] + 1:
            out[-1] = (out[-1][0], max(out[-1][1], hi))
        else:
            out.append((lo, hi))
    return out


def parse_b2(entries: list[str]) -> dict[int, list[int]]:
    out: dict[int, list[int]] = {}
    for e in entries:
        parts = [p.strip() for p in e.split(";")]
        assert len(parts) == 3 and parts[2] in ("Case map", "Additional folding"), e
        cp = int(parts[0], 16)
        assert cp not in out
        out[cp] = [int(x, 16) for x in parts[1].split()]
    return out


def parse_rfc4518_combining(text: str) -> list[tuple[int, int]]:
    lines = text.splitlines()
    i = next(n for n, l in enumerate(lines) if l.startswith("Appendix A.  Combining Marks"))
    body = []
    for l in lines[i + 1 :]:
        if l.startswith("Appendix B"):
            break
        if re.fullmatch(r"\s+([0-9A-F]{4,5}(-[0-9A-F]{4,5})?\s*)+", l):
            body.append(l)
    toks = " ".join(body).split()
    return merge(parse_ranges(toks))


def parse_unicode_data(path: Path):
    ccc: dict[int, int] = {}
    decomp: dict[int, tuple[bool, list[int]]] = {}  # cp -> (is_compat, mapping)
    for line in path.read_text(encoding="ascii").splitlines():
        f = line.split(";")
        cp = int(f[0], 16)
        if f[1].endswith(", Last>") or f[1].endswith(", First>"):
            assert not f[5] and f[3] == "0", line
            continue
        if f[3] != "0":
            ccc[cp] = int(f[3])
        if f[5]:
            m = f[5].split()
            compat = m[0].startswith("<")
            if compat:
                m = m[1:]
            decomp[cp] = (compat, [int(x, 16) for x in m])
    return ccc, decomp


def parse_exclusions(path: Path) -> set[int]:
    out = set()
    for line in path.read_text(encoding="ascii").splitlines():
        s = line.split("#")[0].strip()
        if s:
            out.add(int(s, 16))
    return out


def parse_full_exclusion(path: Path) -> set[int]:
    """Full_Composition_Exclusion from DerivedNormalizationProps, used only to cross-check the computed set."""
    out = set()
    for line in path.read_text(encoding="ascii").splitlines():
        s = line.split("#")[0].strip()
        if not s:
            continue
        rng, prop = [p.strip() for p in s.split(";")[:2]]
        if prop == "Full_Composition_Exclusion":
            if ".." in rng:
                a, b = rng.split("..")
                out.update(range(int(a, 16), int(b, 16) + 1))
            else:
                out.add(int(rng, 16))
    return out


def full_decomp(cp: int, decomp) -> list[int]:
    if cp in decomp:
        out: list[int] = []
        for c in decomp[cp][1]:
            out.extend(full_decomp(c, decomp))
        return out
    return [cp]


def hexs(n: int) -> str:
    h = f"{n:X}"
    parts = []
    while h:
        parts.append(h[-4:])
        h = h[:-4]
    return "0x" + "_".join(reversed(parts))


FNV_OFFSET, FNV_PRIME = 0xCBF29CE484222325, 0x100000001B3


def fnv(words: list[int]) -> int:
    h = FNV_OFFSET
    for w in words:
        for b in w.to_bytes(4, "little"):
            h = ((h ^ b) * FNV_PRIME) & 0xFFFFFFFFFFFFFFFF
    return h


def generate(unicode_dir: Path, rfc3454: Path, rfc4518: Path) -> str:
    t3454 = rfc3454.read_text(encoding="ascii")
    t4518 = rfc4518.read_text(encoding="ascii")
    unassigned = merge(parse_ranges(rfc_table(t3454, "A.1")))
    private = merge(parse_ranges(rfc_table(t3454, "C.3")))
    nonchar = merge(parse_ranges(rfc_table(t3454, "C.4")))
    surrogate = merge(parse_ranges(rfc_table(t3454, "C.5")))
    display = merge(parse_ranges(rfc_table(t3454, "C.8")))
    b1 = merge(parse_ranges(rfc_table(t3454, "B.1")))
    b2 = parse_b2(rfc_table(t3454, "B.2"))
    marks = parse_rfc4518_combining(t4518)

    ccc, decomp = parse_unicode_data(unicode_dir / "UnicodeData-3.2.0.txt")
    listed = parse_exclusions(unicode_dir / "CompositionExclusions-3.2.0.txt")
    # Full composition exclusion (UAX #15): the listed exclusions, the singletons and the non-starter decompositions.
    excl = set(listed)
    for cp, (compat, m) in decomp.items():
        if compat:
            continue
        if len(m) == 1 or ccc.get(m[0], 0) != 0 or ccc.get(cp, 0) != 0:
            excl.add(cp)
    derived = parse_full_exclusion(unicode_dir / "DerivedNormalizationProps-3.2.0.txt")
    assert excl == derived, (sorted(excl - derived)[:10], sorted(derived - excl)[:10])

    # Table: full compatibility decomposition (Hangul is algorithmic and absent).
    dec_rows = []
    dec_pool: list[int] = []
    for cp in sorted(decomp):
        full = full_decomp(cp, decomp)
        assert 1 <= len(full) <= 18 and all(c != cp for c in full)
        dec_rows.append((cp, len(dec_pool), len(full)))
        dec_pool.extend(full)
    # Table: primary composites, (first, second) -> composite.
    comp_rows = []
    for cp, (compat, m) in sorted(decomp.items()):
        if not compat and len(m) == 2 and cp not in excl:
            comp_rows.append((m[0], m[1], cp))
    comp_rows.sort()
    assert len({(a, b) for a, b, _ in comp_rows}) == len(comp_rows)
    # Table: canonical combining class as ranges.
    ccc_rows: list[tuple[int, int, int]] = []
    for cp in sorted(ccc):
        if ccc_rows and ccc_rows[-1][1] == cp - 1 and ccc_rows[-1][2] == ccc[cp]:
            ccc_rows[-1] = (ccc_rows[-1][0], cp, ccc[cp])
        else:
            ccc_rows.append((cp, cp, ccc[cp]))
    # Table: B.2 case folding.
    b2_rows = []
    b2_pool: list[int] = []
    for cp in sorted(b2):
        b2_rows.append((cp, len(b2_pool), len(b2[cp])))
        b2_pool.extend(b2[cp])
    assert all(len(v) <= 4 for v in b2.values())
    # B.1 (RFC 3454) is kept to let a test show RFC 4518 2.2 covers it; it is not a prohibition.

    tables: dict[str, tuple[str, str, list[tuple[int, ...]]]] = {
        "UNASSIGNED": ("(u32, u32)", "RFC 3454 Table A.1: unassigned code points in Unicode 3.2 (RFC 4518 2.4 prohibits them)", [(a, b) for a, b in unassigned]),
        "PRIVATE_USE": ("(u32, u32)", "RFC 3454 Table C.3: private use (RFC 4518 2.4)", list(private)),
        "NON_CHARACTER": ("(u32, u32)", "RFC 3454 Table C.4: non-character code points (RFC 4518 2.4)", list(nonchar)),
        "SURROGATES": ("(u32, u32)", "RFC 3454 Table C.5: surrogate codes (RFC 4518 2.4); a `str` never holds one", list(surrogate)),
        "DISPLAY_OR_DEPRECATED": ("(u32, u32)", "RFC 3454 Table C.8: change display properties or are deprecated (RFC 4518 2.4)", list(display)),
        "MAPPED_TO_NOTHING_B1": ("(u32, u32)", "RFC 3454 Table B.1: commonly mapped to nothing (kept for the cross-check with RFC 4518 2.2)", list(b1)),
        "COMBINING_MARKS": ("(u32, u32)", "RFC 4518 Appendix A: Mn, Mc and Me code points (normative there)", list(marks)),
        "CASE_FOLD": ("(u32, u16, u8)", "RFC 3454 Table B.2: code point, offset into `CASE_FOLD_POOL`, length", b2_rows),
        "CASE_FOLD_POOL": ("u32", "the mapped-to code points of `CASE_FOLD`", [(x,) for x in b2_pool]),
        "CCC": ("(u32, u32, u8)", "canonical combining class, non-zero values only: first, last, class (`UnicodeData` field 3)", ccc_rows),
        "DECOMP": ("(u32, u16, u8)", "full compatibility decomposition (`UnicodeData` field 5, applied recursively): code point, offset into `DECOMP_POOL`, length; Hangul syllables are algorithmic", dec_rows),
        "DECOMP_POOL": ("u32", "the decomposed code points of `DECOMP`", [(x,) for x in dec_pool]),
        "COMPOSE": ("(u32, u32, u32)", "primary composites: first, second, composite (canonical pairs not excluded from composition)", comp_rows),
    }
    # The order in which the checksum visits the tables is the order of this list; src/names/prep.rs repeats it.
    order = list(tables)
    words: list[int] = []
    for name in order:
        rows = tables[name][2]
        words.append(len(rows))
        for r in rows:
            words.extend(r)
    checksum = fnv(words)

    files = [(UNICODE_BASE + f, sha256(unicode_dir / f)) for f in UNICODE_FILES]
    out = []
    w = out.append
    w("//! Generated by `tools/gen_unidata.py`. Do not edit: regenerate (`--check` verifies this file).")
    w("//!")
    w("//! Unicode data for the RFC 4518 string preparation (`src/names/prep.rs`). The repertoire of RFC 4518 is Unicode 3.2")
    w("//! (RFC 4518 section 2, paragraph 4), so the normalization data is that of Unicode **3.2.0**, the release RFC 3454")
    w("//! was written against (Table A.1 is its unassigned list).")
    w("//!")
    w("//! Sources, by SHA-256 of the file as read:")
    for url, h in files:
        w(f"//! - <{url}>  {h}")
    w(f"//! - RFC 3454 (RFC Editor text, tables A.1, B.1, B.2, C.3, C.4, C.5, C.8)  {sha256(rfc3454)}")
    w(f"//! - RFC 4518 (RFC Editor text, Appendix A combining marks)  {sha256(rfc4518)}")
    w("//!")
    w("//! Composition exclusions are computed (listed exclusions, singletons, non-starter decompositions) and checked")
    w("//! against `Full_Composition_Exclusion` of DerivedNormalizationProps-3.2.0.txt by the generator.")
    w("")
    w('/// The Unicode release the normalization data comes from.')
    w('pub const UNICODE_VERSION: &str = "3.2.0";')
    w("#[cfg(test)]")
    w("/// FNV-1a over the little-endian bytes of the tables in the order of `prep::table_checksum`.")
    w(f"pub const CHECKSUM: u64 = {hexs(checksum)};")
    w("")
    for name in order:
        ty, doc, rows = tables[name]
        w(f"/// {doc}.")
        w("#[rustfmt::skip]")
        if name in TEST_ONLY:
            w("#[cfg(test)]")
        w(f"pub static {name}: [{ty}; {len(rows)}] = [")
        if ty == "u32":
            for i in range(0, len(rows), 8):
                w("    " + ", ".join(hexs(r[0]) for r in rows[i : i + 8]) + ",")
        else:
            for r in rows:
                w("    (" + ", ".join(hexs(x) if j == 0 or ty.count("u32") > j else str(x) for j, x in enumerate(r)) + "),")
        w("];")
        w("")
    return "\n".join(out).rstrip("\n") + "\n"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--unicode-dir", type=Path, required=True)
    ap.add_argument("--rfc3454", type=Path, required=True)
    ap.add_argument("--rfc4518", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--check", action="store_true")
    a = ap.parse_args()
    text = generate(a.unicode_dir, a.rfc3454, a.rfc4518)
    if a.check:
        if a.out.read_text(encoding="ascii") != text:
            print("unidata.rs differs from the generator output", file=sys.stderr)
            return 1
        return 0
    a.out.write_text(text, encoding="ascii", newline="\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
