"""Convert limbo.json (C2SP/x509-limbo, pinned commit; see docs/notes/conformance.md) into two tab-separated files:
certs (id, base64 DER, deduplicated by SHA-256) and cases. Standard library only; run with python -I.
usage: limbo_extract.py limbo.json outdir [--sample FAIL_STRIDE SUCCESS_STRIDE]"""
import base64, calendar, collections, datetime, hashlib, json, os, re, sys

src, out = sys.argv[1], sys.argv[2]
sample = None
if len(sys.argv) > 3 and sys.argv[3] == '--sample':
    sample = (int(sys.argv[4]), int(sys.argv[5]))
data = json.load(open(src, encoding='utf-8'))
assert data['version'] == 1
EKU = {'anyExtendedKeyUsage': '2.5.29.37.0', 'serverAuth': '1.3.6.1.5.5.7.3.1', 'clientAuth': '1.3.6.1.5.5.7.3.2',
       'codeSigning': '1.3.6.1.5.5.7.3.3', 'emailProtection': '1.3.6.1.5.5.7.3.4', 'timeStamping': '1.3.6.1.5.5.7.3.8',
       'OCSPSigning': '1.3.6.1.5.5.7.3.9'}
SKIP_FEATURES = {'has-crl', 'has-mldsa', 'pedantic-public-suffix-wildcard', 'pedantic-webpki-subscriber-key',
                 'pedantic-webpki-eku'}
def skip_reason(t):
    i = t['id']
    if t.get('crls') or i.startswith('crl::'): return 'crl'
    if i.startswith('rfc9881::'): return 'mldsa'
    if set(t['features']) & SKIP_FEATURES: return 'feature:' + sorted(set(t['features']) & SKIP_FEATURES)[0]
    for p in ('webpki::cn::', 'webpki::san::', 'webpki::eku::', 'webpki::aki::'):
        if i.startswith(p): return 'profile-or-hostname:' + p
    return None
def pems(lst):
    r = []
    for p in lst:
        for m in re.finditer(r'-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----', p, re.S):
            r.append(base64.b64decode(''.join(m.group(1).split())))
    return r
certs = {}
def cid(der):
    h = hashlib.sha256(der).hexdigest()[:16]
    certs[h] = der
    return h
skipped = collections.Counter(); kept = collections.Counter(); rows = []
bt_seen = collections.Counter()
for t in data['testcases']:
    why = skip_reason(t)
    if why:
        skipped[why] += 1; continue
    if sample and t['id'].startswith('bettertls::nameconstraints::'):
        n = int(t['id'].rsplit('tc', 1)[1])
        stride = sample[1] if t['expected_result'] == 'SUCCESS' else sample[0]
        if n % stride != 0:
            skipped['bettertls-nc-not-sampled'] += 1; continue
    peer = pems([t['peer_certificate']])
    assert len(peer) == 1, t['id']
    tr, un = pems(t['trusted_certs']), pems(t['untrusted_intermediates'])
    vt = t['validation_time']
    if vt:
        d = datetime.datetime.fromisoformat(vt.replace('Z', '+00:00'))
        assert d.tzinfo is not None
        ts = str(calendar.timegm(d.utctimetuple())) + ('.5' if d.microsecond else '')
    else:
        ts = '-'
    pn = t['expected_peer_name']
    pnv = '%s:%s' % (pn['kind'], pn['value']) if pn else '-'
    ekus = ','.join(EKU[e] for e in t['extended_key_usage']) or '-'
    kus = ','.join(t['key_usage']) or '-'
    md = t.get('max_chain_depth')
    clean = lambda s: s.replace('\t', ' ').replace('\n', ' ')
    rows.append([t['id'], t['validation_kind'], 'S' if t['expected_result'] == 'SUCCESS' else 'F', ts, pnv,
                 ','.join(t['features']) or '-', ekus, kus, '-' if md is None else str(md),
                 ','.join(cid(c) for c in tr) or '-', ','.join(cid(c) for c in un) or '-', cid(peer[0])])
    kept[t['id'].split('::')[0]] += 1
os.makedirs(out, exist_ok=True)
with open(os.path.join(out, 'limbo_cases.tsv'), 'w', newline='\n') as f:
    f.write('# id\tkind\texpected(S/F)\tvalidation_time(epoch|-)\texpected_peer_name\tfeatures\teku_oids\tkey_usage\tmax_chain_depth\ttrusted\tuntrusted\tpeer\n')
    for r in rows: f.write('\t'.join(r) + '\n')
with open(os.path.join(out, 'limbo_certs.tsv'), 'w', newline='\n') as f:
    f.write('# id (first 16 hex of sha256 of the DER)\tbase64 DER\n')
    for h in sorted(certs): f.write('%s\t%s\n' % (h, base64.b64encode(certs[h]).decode()))
print('kept', sum(kept.values()), dict(kept)); print('skipped', sum(skipped.values()), dict(skipped))
print('certs', len(certs), sum(map(len, certs.values())))
