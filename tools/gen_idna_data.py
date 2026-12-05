#!/usr/bin/env python3
"""Generate src/names/idna_data.rs: the Unicode data IDNA2008 needs (RFC 5890 to 5893, RFC 8753).

Standard library only (not even `unicodedata`: the Unicode release is the one in the data files, never the
interpreter's). Run it from the repository root with the interpreter in isolated mode, on files kept in a directory
of their own (they are data, not code):

    python -I tools/gen_idna_data.py --unicode-dir <dir> --version 18.0.0 --rfc5892 <rfc5892.txt> \
        --out src/names/idna_data.rs

`--check` regenerates in memory and fails when the committed file differs. `--compare-rfc5892` compares the derived
property computed for the given release with RFC 5892 Appendix B (which is Unicode 5.2.0) and exits non-zero on any
difference; `--compare-iana <csv>` does the same against the IANA registry table of the same release (RFC 9233 made the registry
consistent with Unicode 12.0.0; no later table exists); `--dump-derived <file>` writes the derived property as
`start end CLASS` lines (for a differential);
`--oracle-unicodedata` recomputes the Unicode-derived pieces with the interpreter's `unicodedata` and `str.casefold`
and fails on a difference (only meaningful when the interpreter's Unicode version equals `--version`).

Nothing is typed from memory: the exceptions table of RFC 5892 section 2.6 is parsed from the RFC text, every other
category is computed from the named Unicode files, and the generator asserts the computed composition exclusions
equal `Full_Composition_Exclusion` of DerivedNormalizationProps.txt and (when present) that the Joining_Type derived
from ArabicShaping.txt and the General_Category equals DerivedJoiningType.txt.
"""

from __future__ import annotations

import argparse
import hashlib
import re
import sys
from pathlib import Path

BASE = "https://www.unicode.org/Public/{version}/ucd/"
FILES = (
    "UnicodeData.txt",
    "DerivedCoreProperties.txt",
    "PropList.txt",
    "Scripts.txt",
    "ArabicShaping.txt",
    "CaseFolding.txt",
    "Blocks.txt",
    "HangulSyllableType.txt",
    "CompositionExclusions.txt",
    "DerivedNormalizationProps.txt",
)
OPTIONAL_FILES = ("extracted/DerivedJoiningType.txt",)
MAX = 0x10FFFF
SBASE, LBASE, VBASE, TBASE = 0xAC00, 0x1100, 0x1161, 0x11A7
LCOUNT, VCOUNT, TCOUNT = 19, 21, 28
NCOUNT = VCOUNT * TCOUNT
SCOUNT = LCOUNT * NCOUNT

CLASSES = ("DISALLOWED", "PVALID", "CONTEXTJ", "CONTEXTO", "UNASSIGNED")
BIDI_CLASSES = (
    "L", "R", "AL", "EN", "ES", "ET", "AN", "CS", "NSM", "BN", "B", "S", "WS", "ON",
    "LRE", "LRO", "RLE", "RLO", "PDF", "LRI", "RLI", "FSI", "PDI",
)  # fmt: skip
BIDI_USED = ("L", "R", "AL", "EN", "ES", "ET", "AN", "CS", "NSM", "BN", "ON")
IGNORABLE_BLOCKS = (
    "Combining Diacritical Marks for Symbols",
    "Musical Symbols",
    "Ancient Greek Musical Notation",
)


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def fnv(words: list[int]) -> int:
    h = 0xCBF29CE484222325
    for w in words:
        for k in range(4):
            h ^= (w >> (8 * k)) & 0xFF
            h = (h * 0x100000001B3) & 0xFFFFFFFFFFFFFFFF
    return h


def data_lines(path: Path):
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.split("#", 1)[0].strip()
        if line:
            yield [f.strip() for f in line.split(";")]


def parse_cp_range(text: str) -> tuple[int, int]:
    if ".." in text:
        a, b = text.split("..")
        return int(a, 16), int(b, 16)
    return int(text, 16), int(text, 16)


def prop_ranges(path: Path, name: str) -> list[tuple[int, int]]:
    """`XXXX..YYYY ; name` lines (PropList, DerivedCoreProperties, DerivedNormalizationProps with two fields)."""
    out = []
    for f in data_lines(path):
        if len(f) >= 2 and f[1] == name:
            out.append(parse_cp_range(f[0]))
    return out


def merge(ranges: list[tuple[int, int]]) -> list[tuple[int, int]]:
    out: list[tuple[int, int]] = []
    for a, b in sorted(ranges):
        if out and a <= out[-1][1] + 1:
            out[-1] = (out[-1][0], max(out[-1][1], b))
        else:
            out.append((a, b))
    return out


def runs(values: list, keep) -> list[tuple[int, int, object]]:
    """Maximal runs (start, end, value) of equal values over 0..MAX where keep(value) is true."""
    out = []
    i = 0
    n = len(values)
    while i < n:
        v = values[i]
        j = i
        while j + 1 < n and values[j + 1] == v:
            j += 1
        if keep(v):
            out.append((i, j, v))
        i = j + 1
    return out


class Ucd:
    def __init__(self, d: Path, version: str):
        self.d = d
        self.version = version
        for name in FILES:
            first = (d / name).read_text(encoding="utf-8").splitlines()[0]
            if version not in first and name not in ("UnicodeData.txt", "CompositionExclusions.txt"):
                raise SystemExit(f"{name}: first line {first!r} does not name Unicode {version}")
        self.gc = ["Cn"] * (MAX + 1)
        self.ccc = [0] * (MAX + 1)
        self.bidi: list[str | None] = [None] * (MAX + 1)
        self.decomp: dict[int, tuple[bool, list[int]]] = {}  # cp -> (canonical?, mapping)
        self._unicode_data()
        self.exclusion_list = self._composition_exclusions()
        self.fold = self._case_folding()
        self.compose_map: dict[tuple[int, int], int] = {}
        self.fce = self._full_composition_exclusion_computed()
        self._check_fce()
        self._build_compose()

    def _unicode_data(self) -> None:
        first = None
        for f in data_lines(self.d / "UnicodeData.txt"):
            cp = int(f[0], 16)
            name, gc, ccc, bidi, dec = f[1], f[2], int(f[3]), f[4], f[5]
            if name.endswith(", First>"):
                first = cp
                continue
            lo = first if name.endswith(", Last>") else cp
            first = None
            for c in range(lo, cp + 1):
                self.gc[c] = gc
                self.ccc[c] = ccc
                self.bidi[c] = bidi
            if dec:
                tagged = dec.startswith("<")
                mapping = [int(x, 16) for x in (dec.split(">", 1)[1] if tagged else dec).split()]
                self.decomp[cp] = (not tagged, mapping)

    def _composition_exclusions(self) -> set[int]:
        out = set()
        for raw in (self.d / "CompositionExclusions.txt").read_text(encoding="utf-8").splitlines():
            line = raw.split("#", 1)[0].strip()
            if line:
                out.add(int(line, 16))
        return out

    def _case_folding(self) -> dict[int, list[int]]:
        out: dict[int, list[int]] = {}
        for f in data_lines(self.d / "CaseFolding.txt"):
            if f[1] in ("C", "F"):  # full case folding: toCaseFold of Unicode 3.13 (S and T are not part of it)
                out[int(f[0], 16)] = [int(x, 16) for x in f[2].split()]
        return out

    def _full_composition_exclusion_computed(self) -> set[int]:
        ex = set(self.exclusion_list)
        for cp, (canon, m) in self.decomp.items():
            if not canon:
                continue
            if len(m) == 1:
                ex.add(cp)  # singleton
            elif self.ccc[cp] != 0 or self.ccc[m[0]] != 0:
                ex.add(cp)  # non-starter decomposition
        return ex

    def _check_fce(self) -> None:
        listed: set[int] = set()
        for a, b in prop_ranges(self.d / "DerivedNormalizationProps.txt", "Full_Composition_Exclusion"):
            listed.update(range(a, b + 1))
        if listed != self.fce:
            raise SystemExit(
                f"computed composition exclusions differ from Full_Composition_Exclusion: "
                f"{sorted(listed ^ self.fce)[:10]}"
            )

    def _build_compose(self) -> None:
        for cp, (canon, m) in self.decomp.items():
            if canon and len(m) == 2 and cp not in self.fce:
                self.compose_map[(m[0], m[1])] = cp

    # -- normalization -----------------------------------------------------------------------------------------
    def decompose(self, cps: list[int], compat: bool) -> list[int]:
        out: list[int] = []

        def rec(cp: int) -> None:
            if SBASE <= cp < SBASE + SCOUNT:
                s = cp - SBASE
                out.append(LBASE + s // NCOUNT)
                out.append(VBASE + (s % NCOUNT) // TCOUNT)
                if s % TCOUNT:
                    out.append(TBASE + s % TCOUNT)
                return
            d = self.decomp.get(cp)
            if d and (compat or d[0]):
                for c in d[1]:
                    rec(c)
            else:
                out.append(cp)

        for c in cps:
            rec(c)
        # canonical ordering: stable sort of each run of non-starters by combining class
        i = 0
        while i < len(out):
            if self.ccc[out[i]] == 0:
                i += 1
                continue
            j = i
            while j < len(out) and self.ccc[out[j]] != 0:
                j += 1
            out[i:j] = sorted(out[i:j], key=lambda c: self.ccc[c])
            i = j
        return out

    def pair(self, a: int, b: int) -> int | None:
        if LBASE <= a < LBASE + LCOUNT and VBASE <= b < VBASE + VCOUNT:
            return SBASE + ((a - LBASE) * VCOUNT + (b - VBASE)) * TCOUNT
        if SBASE <= a < SBASE + SCOUNT and (a - SBASE) % TCOUNT == 0 and TBASE < b < TBASE + TCOUNT:
            return a + (b - TBASE)
        return self.compose_map.get((a, b))

    def compose(self, seq: list[int]) -> list[int]:
        if not seq:
            return seq
        t = list(seq)
        starter_pos = 0
        starter = t[0]
        last = self.ccc[starter]
        if last != 0:
            last = 256
        comp_pos = 1
        for ch in seq[1:]:
            cls = self.ccc[ch]
            c = self.pair(starter, ch)
            if c is not None and (last < cls or last == 0):
                t[starter_pos] = c
                starter = c
            else:
                if cls == 0:
                    starter_pos = comp_pos
                    starter = ch
                last = cls
                t[comp_pos] = ch
                comp_pos += 1
        return t[:comp_pos]

    def nfkc(self, cps: list[int]) -> list[int]:
        return self.compose(self.decompose(cps, True))

    def nfc(self, cps: list[int]) -> list[int]:
        return self.compose(self.decompose(cps, False))

    def casefold(self, cps: list[int]) -> list[int]:
        out: list[int] = []
        for c in cps:
            out.extend(self.fold.get(c, [c]))
        return out


def rfc_exceptions(rfc5892: Path) -> dict[int, str]:
    """The table of RFC 5892 section 2.6, parsed from the RFC text and checked against the set F it prints."""
    text = rfc5892.read_text(encoding="utf-8")
    start = text.rindex("2.6.  Exceptions (F)")
    end = text.rindex("2.7.  BackwardCompatible (G)")
    section = text[start:end]
    table = {
        int(m.group(1), 16): m.group(2)
        for m in re.finditer(r"^\s*([0-9A-F]{4,6});\s+(PVALID|CONTEXTO|CONTEXTJ|DISALLOWED)\b", section, re.M)
    }
    at = section.index("F: cp is in {")
    block = section[at : section.index("}", at)]
    listed = {int(x, 16) for x in re.findall(r"\b[0-9A-F]{4,6}\b", block.split("{", 1)[1])}
    if listed != set(table):
        raise SystemExit("RFC 5892 2.6: the set F and the table differ")
    return table


def rfc_appendix_b(rfc5892: Path) -> dict[int, str]:
    text = rfc5892.read_text(encoding="utf-8")
    start = text.index("Appendix B.1.  Code Points in Unicode Character Database (UCD) Format")
    out: dict[int, str] = {}
    for m in re.finditer(
        r"^([0-9A-F]{4,6})(?:\.\.([0-9A-F]{4,6}))?\s*;\s+(PVALID|CONTEXTO|CONTEXTJ|DISALLOWED|UNASSIGNED)\b",
        text[start:],
        re.M,
    ):
        lo = int(m.group(1), 16)
        hi = int(m.group(2), 16) if m.group(2) else lo
        for c in range(lo, hi + 1):
            out[c] = m.group(3)
    return out


def iana_registry(csv_path: Path) -> dict[int, str]:
    """The IANA registry "IDNA Rules and Derived Property Values" (`idna-tables-properties.csv`): code point to class."""
    out: dict[int, str] = {}
    lines = csv_path.read_text(encoding="utf-8").splitlines()
    if lines[0].split(",")[:2] != ["Codepoint", "Property"]:
        raise SystemExit("not an IANA idna-tables-properties.csv")
    for line in lines[1:]:
        cps, prop = line.split(",")[:2]
        lo, _, hi = cps.partition("-")
        for c in range(int(lo, 16), int(hi or lo, 16) + 1):
            out[c] = prop
    return out


def derive(u: Ucd, exceptions: dict[int, str]) -> list[int]:
    """RFC 5892 section 3 for every code point; the value is an index into CLASSES."""
    d = u.d
    ignorable = set()
    for a, b in prop_ranges(d / "DerivedCoreProperties.txt", "Default_Ignorable_Code_Point"):
        ignorable.update(range(a, b + 1))
    for name in ("White_Space", "Noncharacter_Code_Point"):
        for a, b in prop_ranges(d / "PropList.txt", name):
            ignorable.update(range(a, b + 1))
    noncharacter = {c for a, b in prop_ranges(d / "PropList.txt", "Noncharacter_Code_Point") for c in range(a, b + 1)}
    join_control = {c for a, b in prop_ranges(d / "PropList.txt", "Join_Control") for c in range(a, b + 1)}
    blocks: dict[str, tuple[int, int]] = {}
    for f in data_lines(d / "Blocks.txt"):
        blocks[f[1]] = parse_cp_range(f[0])
    ignorable_blocks = set()
    for name in IGNORABLE_BLOCKS:
        if name not in blocks:
            raise SystemExit(f"Blocks.txt has no block named {name!r}")
        ignorable_blocks.update(range(blocks[name][0], blocks[name][1] + 1))
    old_hangul = set()
    for f in data_lines(d / "HangulSyllableType.txt"):
        if f[1] in ("L", "V", "T"):
            a, b = parse_cp_range(f[0])
            old_hangul.update(range(a, b + 1))
    letter_digit = {"Ll", "Lu", "Lo", "Nd", "Lm", "Mn", "Mc"}
    out = [0] * (MAX + 1)
    for cp in range(MAX + 1):
        if cp in exceptions:
            v = exceptions[cp]
        elif u.gc[cp] == "Cn" and cp not in noncharacter:
            v = "UNASSIGNED"
        elif cp == 0x2D or 0x30 <= cp <= 0x39 or 0x61 <= cp <= 0x7A:
            v = "PVALID"
        elif cp in join_control:
            v = "CONTEXTJ"
        elif u.gc[cp] != "Cn" and u.nfkc(u.casefold(u.nfkc([cp]))) != [cp]:
            v = "DISALLOWED"  # Unstable (B)
        elif cp in ignorable or cp in ignorable_blocks or cp in old_hangul:
            v = "DISALLOWED"
        elif u.gc[cp] in letter_digit:
            v = "PVALID"
        else:
            v = "DISALLOWED"
        out[cp] = CLASSES.index(v)
    return out


def joining_types(u: Ucd) -> list[str]:
    jt = ["U"] * (MAX + 1)
    explicit: set[int] = set()
    for f in data_lines(u.d / "ArabicShaping.txt"):
        cp = int(f[0], 16)
        jt[cp] = f[2]
        explicit.add(cp)
    for cp in range(MAX + 1):
        if cp not in explicit and u.gc[cp] in ("Mn", "Me", "Cf"):
            jt[cp] = "T"
    derived = u.d / "extracted" / "DerivedJoiningType.txt"
    if derived.exists():
        check = ["U"] * (MAX + 1)
        for f in data_lines(derived):
            a, b = parse_cp_range(f[0])
            for c in range(a, b + 1):
                check[c] = f[1]
        if check != jt:
            bad = [c for c in range(MAX + 1) if check[c] != jt[c]][:10]
            raise SystemExit(f"ArabicShaping-derived Joining_Type differs from DerivedJoiningType.txt: {bad}")
    return jt


def scripts(u: Ucd) -> dict[str, list[tuple[int, int]]]:
    want = {"Greek": "greek", "Hebrew": "hebrew", "Hiragana": "kana_han", "Katakana": "kana_han", "Han": "kana_han"}
    out: dict[str, list[tuple[int, int]]] = {"greek": [], "hebrew": [], "kana_han": []}
    for f in data_lines(u.d / "Scripts.txt"):
        if f[1] in want:
            out[want[f[1]]].append(parse_cp_range(f[0]))
    return {k: merge(v) for k, v in out.items()}


def hexs(n: int) -> str:
    """A hexadecimal literal, grouped by four digits from the right as `clippy::unreadable_literal` wants."""
    if n <= 0xFFFF:
        return f"0x{n:X}"
    digits = f"{n:X}"
    digits = digits.rjust(-(-len(digits) // 4) * 4, "0")
    return "0x" + "_".join(digits[i : i + 4] for i in range(0, len(digits), 4))


def emit_pairs(name: str, doc: str, rows: list[tuple[int, int]]) -> str:
    body = "".join(f"    ({hexs(a)}, {hexs(b)}),\n" for a, b in rows)
    return f"/// {doc}\n#[rustfmt::skip]\npub static {name}: [(u32, u32); {len(rows)}] = [\n{body}];\n\n"


def emit_triples(name: str, ty: str, doc: str, rows: list[tuple[int, int, int]]) -> str:
    body = "".join(f"    ({hexs(a)}, {hexs(b)}, {hexs(c) if ty == 'u32' else c}),\n" for a, b, c in rows)
    return f"/// {doc}\n#[rustfmt::skip]\npub static {name}: [(u32, u32, {ty}); {len(rows)}] = [\n{body}];\n\n"


def tables(u: Ucd, derived: list[int]) -> dict:
    jt = joining_types(u)
    sc = scripts(u)
    bidi_vals = [None if b is None else BIDI_CLASSES.index(b) for b in u.bidi]
    t: dict = {}
    t["derived"] = [(a, b, v) for a, b, v in runs(derived, lambda v: True)]
    t["marks"] = merge([(c, c) for c in range(MAX + 1) if u.gc[c] in ("Mn", "Mc", "Me")])
    t["virama"] = merge([(c, c) for c in range(MAX + 1) if u.ccc[c] == 9])
    t["jt_t"] = merge([(c, c) for c in range(MAX + 1) if jt[c] == "T"])
    t["jt_ld"] = merge([(c, c) for c in range(MAX + 1) if jt[c] in ("L", "D")])
    t["jt_rd"] = merge([(c, c) for c in range(MAX + 1) if jt[c] in ("R", "D")])
    t["scripts"] = sc
    t["bidi"] = [(a, b, v) for a, b, v in runs(bidi_vals, lambda v: v is not None)]
    t["ccc"] = [(a, b, v) for a, b, v in runs(u.ccc, lambda v: v != 0)]
    t["canon"] = sorted(
        (cp, m[0], m[1] if len(m) == 2 else 0) for cp, (canon, m) in u.decomp.items() if canon and len(m) <= 2
    )
    if any(canon and len(m) > 2 for canon, m in u.decomp.values()):
        raise SystemExit("a canonical decomposition longer than two code points")
    t["compose"] = sorted((a, b, c) for (a, b), c in u.compose_map.items())
    return t


def checksum_words(t: dict) -> list[int]:
    words: list[int] = []
    for key in ("derived", "bidi", "ccc", "canon", "compose"):
        for row in t[key]:
            words.extend(row)
    for key in ("marks", "virama", "jt_t", "jt_ld", "jt_rd"):
        for row in t[key]:
            words.extend(row)
    for key in ("greek", "hebrew", "kana_han"):
        for row in t["scripts"][key]:
            words.extend(row)
    return words


def generate(d: Path, version: str, rfc5892: Path, rfc_name: str = "rfc5892.txt") -> tuple[str, Ucd, list[int]]:
    u = Ucd(d, version)
    exceptions = rfc_exceptions(rfc5892)
    derived = derive(u, exceptions)
    t = tables(u, derived)
    base = BASE.format(version=version)
    srcs = []
    for name in FILES + tuple(f for f in OPTIONAL_FILES if (d / f).exists()):
        srcs.append(f"//! - <{base}{name}>  {sha256(d / name)}")
    srcs.append(f"//! - RFC 5892 (RFC Editor text, section 2.6 exceptions table)  {sha256(rfc5892)}")
    out = [
        "//! Generated by `tools/gen_idna_data.py`. Do not edit: regenerate (`--check` verifies this file).\n",
        "//!\n",
        f"//! Unicode data for IDNA2008 (`src/names/idna.rs`): RFC 5892 section 3 derived property, the contextual\n",
        f"//! rules of RFC 5892 Appendix A (as amended by RFC 8753 section 6), the Bidi rule of RFC 5893 and the NFC data\n",
        f"//! RFC 5891 needs, all for Unicode **{version}**. `docs/notes/idna.md` says why this release.\n",
        "//!\n",
        "//! Sources, by SHA-256 of the file as read:\n",
        "\n".join(srcs) + "\n",
        "//!\n",
        "//! The Unicode data files are Copyright (c) 1991-2026 Unicode, Inc. and distributed under the Unicode License v3\n",
        "//! (<https://www.unicode.org/license.txt>), whose notice applies to the tables below, which are derived from them.\n",
        "//!\n",
        "//! The derived property is computed by the generator from those files and the RFC 5892 section 2.6 table; the\n",
        "//! generator asserts the computed composition exclusions equal `Full_Composition_Exclusion` and that\n",
        "//! `Joining_Type` computed from `ArabicShaping.txt` equals `DerivedJoiningType.txt`.\n\n",
        f'/// The Unicode release every table below comes from.\npub const UNICODE_VERSION: &str = "{version}";\n\n',
        f"/// FNV-1a over the little-endian bytes of the tables in the order of `idna::table_checksum`.\n",
        f"#[cfg(test)]\npub const CHECKSUM: u64 = {hexs(fnv(checksum_words(t)))};\n\n",
        "/// Derived property classes of [`DERIVED`].\n",
    ]
    for i, c in enumerate(CLASSES):
        out.append(f"pub const {c}: u8 = {i};\n")
    out.append("\n/// `Bidi_Class` codes of [`BIDI`].\n")
    for i, c in enumerate(BIDI_CLASSES):
        if c in BIDI_USED:  # the other classes are in no list of RFC 5893 section 2 and so are never named
            out.append(f"pub const BIDI_{c}: u8 = {i};\n")
    out.append("\n")
    out.append(
        emit_triples(
            "DERIVED",
            "u8",
            "RFC 5892 section 3 derived property: a partition of 0..=10FFFF into runs of one class, sorted.",
            t["derived"],
        )
    )
    out.append(emit_pairs("MARKS", "`General_Category` Mn, Mc or Me (RFC 5891 4.2.3.2).", t["marks"]))
    out.append(emit_pairs("VIRAMA", "`Canonical_Combining_Class` = 9 (Virama), RFC 5892 A.1 and A.2.", t["virama"]))
    out.append(emit_pairs("JT_T", "`Joining_Type` = T (RFC 5892 A.1).", t["jt_t"]))
    out.append(emit_pairs("JT_LD", "`Joining_Type` = L or D (RFC 5892 A.1).", t["jt_ld"]))
    out.append(emit_pairs("JT_RD", "`Joining_Type` = R or D (RFC 5892 A.1).", t["jt_rd"]))
    out.append(emit_pairs("SCRIPT_GREEK", "Script = Greek (RFC 5892 A.4).", t["scripts"]["greek"]))
    out.append(emit_pairs("SCRIPT_HEBREW", "Script = Hebrew (RFC 5892 A.5, A.6).", t["scripts"]["hebrew"]))
    out.append(
        emit_pairs(
            "SCRIPT_KANA_HAN", "Script = Hiragana, Katakana or Han (RFC 5892 A.7).", t["scripts"]["kana_han"]
        )
    )
    out.append(emit_triples("BIDI", "u8", "`Bidi_Class` of every assigned code point (RFC 5893).", t["bidi"]))
    out.append(emit_triples("CCC", "u8", "`Canonical_Combining_Class` of every code point that has one.", t["ccc"]))
    body = "".join(f"    ({hexs(a)}, {hexs(b)}, {hexs(c)}),\n" for a, b, c in t["canon"])
    out.append(
        "/// Canonical decompositions: (code point, first, second), second 0 for a singleton. Hangul is algorithmic.\n"
        f"#[rustfmt::skip]\npub static CANON: [(u32, u32, u32); {len(t['canon'])}] = [\n{body}];\n\n"
    )
    body = "".join(f"    ({hexs(a)}, {hexs(b)}, {hexs(c)}),\n" for a, b, c in t["compose"])
    out.append(
        "/// Primary composites: (first, second, composite), sorted by (first, second). Hangul is algorithmic.\n"
        f"#[rustfmt::skip]\npub static COMPOSE: [(u32, u32, u32); {len(t['compose'])}] = [\n{body}];\n"
    )
    return "".join(out), u, derived


def oracle(u: Ucd, derived: list[int]) -> int:
    """Recompute the Unicode-derived pieces with the interpreter's own database; only valid at the same release."""
    import unicodedata

    if unicodedata.unidata_version != u.version:
        raise SystemExit(f"interpreter has Unicode {unicodedata.unidata_version}, data is {u.version}")
    bad = 0
    for cp in range(MAX + 1):
        ch = chr(cp)
        if 0xD800 <= cp <= 0xDFFF:
            continue
        if (unicodedata.category(ch) != u.gc[cp]) or unicodedata.combining(ch) != u.ccc[cp]:
            bad += 1
            continue
        b = unicodedata.bidirectional(ch)
        if u.bidi[cp] is not None and b != u.bidi[cp]:
            bad += 1
            continue
        if u.gc[cp] != "Cn":
            mine = "".join(map(chr, u.nfkc(u.casefold(u.nfkc([cp])))))
            theirs = unicodedata.normalize("NFKC", unicodedata.normalize("NFKC", ch).casefold())
            theirs = unicodedata.normalize("NFKC", theirs)
            if mine != theirs:
                bad += 1
            if "".join(map(chr, u.nfc([cp]))) != unicodedata.normalize("NFC", ch):
                bad += 1
    return bad


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--unicode-dir", type=Path, required=True)
    ap.add_argument("--version", required=True)
    ap.add_argument("--rfc5892", type=Path, required=True)
    ap.add_argument("--out", type=Path)
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--compare-rfc5892", action="store_true")
    ap.add_argument("--dump-derived", type=Path)
    ap.add_argument(
        "--compare-iana",
        type=Path,
        help="idna-tables-properties.csv of the IANA registry for the same release (the registry stops at 12.0.0)",
    )
    ap.add_argument("--oracle-unicodedata", action="store_true")
    a = ap.parse_args()
    text, u, derived = generate(a.unicode_dir, a.version, a.rfc5892)
    rc = 0
    if a.compare_rfc5892:
        rfc = rfc_appendix_b(a.rfc5892)
        diffs = [c for c in range(MAX + 1) if CLASSES[derived[c]] != rfc.get(c, "UNASSIGNED")]
        missing = [c for c in range(MAX + 1) if c not in rfc]
        print(f"RFC 5892 Appendix B: {len(rfc)} code points listed, {len(missing)} not listed, {len(diffs)} differ")
        for c in diffs[:20]:
            print(f"  U+{c:04X} computed {CLASSES[derived[c]]} RFC {rfc.get(c)}")
        rc |= 1 if diffs else 0
    if a.compare_iana:
        reg = iana_registry(a.compare_iana)
        diffs = [c for c in range(MAX + 1) if CLASSES[derived[c]] != reg.get(c)]
        print(f"IANA registry: {len(reg)} code points listed, {len(diffs)} differ")
        for c in diffs[:20]:
            print(f"  U+{c:04X} computed {CLASSES[derived[c]]} registry {reg.get(c)}")
        rc |= 1 if diffs else 0
    if a.oracle_unicodedata:
        bad = oracle(u, derived)
        print(f"unicodedata oracle: {bad} differences")
        rc |= 1 if bad else 0
    if a.dump_derived:
        with a.dump_derived.open("w", encoding="utf-8") as f:
            for lo, hi, v in runs(derived, lambda v: True):
                f.write(f"{lo:X} {hi:X} {CLASSES[v]}\n")
    if a.check:
        if not a.out or a.out.read_text(encoding="utf-8") != text:
            print("idna_data.rs is out of date", file=sys.stderr)
            return 1
    elif a.out:
        a.out.write_text(text, encoding="utf-8", newline="\n")
    return rc


if __name__ == "__main__":
    sys.exit(main())
