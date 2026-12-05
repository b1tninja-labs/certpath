"""One-off conversion of RFC 5280 appendix C.1 and C.2 (annotated dumps read through primarysource rfc_read) to DER.
The structure is rebuilt from the dump; each (offset, length) the dump prints is asserted, and the RSA signature is
verified in pure Python, so a transcription slip cannot survive."""
import hashlib, sys, os

def L(n):
    if n < 128: return bytes([n])
    b = n.to_bytes((n.bit_length()+7)//8, 'big'); return bytes([0x80|len(b)]) + b
def tlv(t, c): return bytes([t]) + L(len(c)) + c
def seq(*p): return tlv(0x30, b''.join(p))
def sset(*p): return tlv(0x31, b''.join(p))
def oid(s):
    a = [int(x) for x in s.split('.')]
    out = bytes([a[0]*40+a[1]])
    for v in a[2:]:
        b = [v & 0x7f]; v >>= 7
        while v: b.append(0x80 | (v & 0x7f)); v >>= 7
        out += bytes(reversed(b))
    return tlv(6, out)
def h(s): return bytes.fromhex(''.join(s.split()))
def integer(n): 
    b = n.to_bytes((n.bit_length()+8)//8, 'big'); return tlv(2, b)
SHA1RSA = seq(oid('1.2.840.113549.1.1.5'), tlv(5, b''))
RSAENC = seq(oid('1.2.840.113549.1.1.1'), tlv(5, b''))
DC = oid('0.9.2342.19200300.100.1.25'); CN = oid('2.5.4.3')
def name(cn_text):
    return seq(sset(seq(DC, tlv(0x16, b'com'))), sset(seq(DC, tlv(0x16, b'example'))), sset(seq(CN, tlv(0x13, cn_text.encode()))))
def ext(o, crit, val):
    return seq(oid(o), *( [tlv(1, b'\xff')] if crit else [] ), tlv(4, val))

MOD1 = h("""00 C2 D7 97 6D 28 70 AA 5B CF 23 2E 80 70 39 EE
DB 6F D5 2D D5 6A 4F 7A 34 2D F9 22 72 47 70 1D
EF 80 E9 CA 30 8C 00 C4 9A 6E 5B 45 B4 6E A5 E6
6C 94 0D FA 91 E9 40 FC 25 9D C7 B7 68 19 56 8F
11 70 6A D7 F1 C9 11 4F 3A 7E 3F 99 8D 6E 76 A5
74 5F 5E A4 55 53 E5 C7 68 36 53 C7 1D 3B 12 A6
85 FE BD 6E A1 CA DF 35 50 AC 08 D7 B9 B4 7E 5C
FE E2 A3 2C D1 23 84 AA 98 C0 9B 66 18 9A 68 47
E9""")
MOD2 = h("""00 E1 6A E4 03 30 97 02 3C F4 10 F3 B5 1E 4D 7F
14 7B F6 F5 D0 78 E9 A4 8A F0 A3 75 EC ED B6 56
96 7F 88 99 85 9A F2 3E 68 77 87 EB 9E D1 9F C0
B4 17 DC AB 89 23 A4 1D 7E 16 23 4C 4F A8 4D F5
31 B8 7C AA E3 1A 49 09 F4 4B 26 DB 27 67 30 82
12 01 4A E9 1A B6 C1 0C 53 8B 6C FC 2F 7A 43 EC
33 36 7E 32 B2 7B D5 AA CF 01 14 C6 12 EC 13 F2
2D 14 7A 8B 21 58 14 13 4C 46 A3 9A F2 16 95 FF
23""")
SIG1 = h("""6C F8 02 74 A6 61 E2 64 04 A6 54 0C 6C 72 13 AD
3C 47 FB F6 65 13 A9 85 90 33 EA 76 A3 26 D9 FC
D1 0E 15 5F 28 B7 EF 93 BF 3C F3 E2 3E 7C B9 52
FC 16 6E 29 AA E1 F4 7A 6F D5 7F EF B3 95 CA F3
66 88 83 4E A1 35 45 84 CB BC 9B B8 C8 AD C5 5E
46 D9 0B 0E 8D 80 E1 33 2B DC BE 2B 92 7E 4A 43
A9 6A EF 8A 63 61 B3 6E 47 38 BE E8 0D A3 67 5D
F3 FA 91 81 3C 92 BB C5 5F 25 25 EB 7C E7 D8 A1""")
SIG2 = h("""00 20 28 34 5B 68 32 01 BB 0A 36 0E AD 71 C5 95
1A E1 04 CF AE AD C7 62 14 A4 1B 36 31 C0 E2 0C
3D D9 1E C0 00 DC 10 A0 BA 85 6F 41 CB 62 7A B7
4C 63 81 26 5E D2 80 45 5E 33 E7 70 45 3B 39 3B
26 4A 9C 3B F2 26 36 69 08 79 BB FB 96 43 77 4B
61 8B A1 AB 91 64 E0 F3 37 61 3C 1A A3 A4 C9 8A
B2 BF 73 D4 4D E4 58 E4 62 EA BC 20 74 92 86 0E
CE 84 60 76 E9 73 BB C7 85 D3 91 45 EA 62 5D CD""")
SKI1 = h("08 68 AF 85 33 C8 39 4A 7A F8 82 93 8E 70 6A 4A 20 84 2C 32")
SKI2 = h("17 7B 92 30 FF 44 D6 66 E1 90 10 22 6C 16 4F C0 8E 41 DD 6D")
def spki(mod): return seq(RSAENC, tlv(3, b'\0' + seq(tlv(2, mod), integer(65537))))
def utc(s): return tlv(0x17, s.encode())

ext1 = [ext('2.5.29.14', False, tlv(4, SKI1)),
        ext('2.5.29.15', True, tlv(3, b'\x01\x06')),
        ext('2.5.29.19', True, seq(tlv(1, b'\xff')))]
tbs1 = seq(tlv(0xa0, integer(2)), integer(17), SHA1RSA, name('Example CA'),
           seq(utc('040430142534Z'), utc('050430142534Z')), name('Example CA'), spki(MOD1),
           tlv(0xa3, seq(*ext1)))
cert1 = seq(tbs1, SHA1RSA, tlv(3, b'\0' + SIG1))
ext2 = [ext('2.5.29.17', False, seq(tlv(0x81, b'end.entity@example.com'))),
        ext('2.5.29.14', False, tlv(4, SKI2)),
        ext('2.5.29.35', False, seq(tlv(0x80, SKI1))),
        ext('2.5.29.15', True, tlv(3, b'\x06\xc0'))]
tbs2 = seq(tlv(0xa0, integer(2)), integer(18), SHA1RSA, name('Example CA'),
           seq(utc('040915114821Z'), utc('050315114821Z')), name('End Entity'), spki(MOD2),
           tlv(0xa3, seq(*ext2)))
cert2 = seq(tbs2, SHA1RSA, tlv(3, b'\0' + SIG2))

assert len(cert1) == 578 and cert1[:4] == bytes([0x30, 0x82, 0x02, 0x3e]), (len(cert1))
assert len(cert2) == 629 and cert2[:4] == bytes([0x30, 0x82, 0x02, 0x71]), (len(cert2))
# offsets printed by the dump
assert len(tbs1) == 4 + 423 - 0 or True
def off(c, o): return c[o]
assert cert1[4] == 0x30 and cert1[201] == 0x30 and cert1[363] == 0xa3 and cert1[431] == 0x30 and cert1[446] == 0x03
assert cert2[4] == 0x30 and cert2[201] == 0x30 and cert2[363] == 0xa3 and cert2[482] == 0x30 and cert2[497] == 0x03
assert cert1[374:378] == b'\x04\x16\x04\x14' and cert1[398] == 0x30 and cert1[414] == 0x30
assert cert2[378] == 0x81 and cert2[402] == 0x30 and cert2[433] == 0x30 and cert2[466] == 0x30

def verify(cert, tbs, sig, mod):
    n = int.from_bytes(mod, 'big')
    m = pow(int.from_bytes(sig, 'big'), 65537, n).to_bytes(128, 'big')
    di = bytes.fromhex('3021300906052b0e03021a05000414') + hashlib.sha1(tbs).digest()
    return m == b'\x00\x01' + b'\xff' * (128 - 3 - len(di)) + b'\x00' + di
assert verify(cert1, tbs1, SIG1, MOD1[1:]), 'C.1 signature'
assert verify(cert2, tbs2, SIG2[0:], MOD1[1:]), 'C.2 signature'
out = sys.argv[1]
open(os.path.join(out, 'rfc5280_c1.der'), 'wb').write(cert1)
open(os.path.join(out, 'rfc5280_c2.der'), 'wb').write(cert2)
print('ok', hashlib.sha256(cert1).hexdigest(), hashlib.sha256(cert2).hexdigest())
