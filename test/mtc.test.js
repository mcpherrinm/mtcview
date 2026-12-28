import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { concat, eq, hex, sha256, uint } from '../js/bytes.js';
import { parseConfig, pemBlocks } from '../js/config.js';
import { certEntry, evalInclusionProof, leafHash, parseCert, parseEntry, validSubtree, verifyCert } from '../js/mtcert.js';
import { certText } from '../js/text.js';
import { parseCheckpoint, parseLogList, parseVkey, tilePath, verifyCheckpoint } from '../js/tlog.js';

const fixture = (name, enc) => readFileSync(new URL(`fixtures/${name}`, import.meta.url), enc);
const bytes = (name) => new Uint8Array(fixture(name));

const demo = () => parseCert(pemBlocks(fixture('demo.crt', 'utf8'))[0].der);
const keys = parseLogList(fixture('log-list.txt', 'utf8'));
const hasMlDsa = await crypto.subtle.generateKey('ML-DSA-44', false, ['sign', 'verify']).then(() => true, () => false);

function bundle() {
  const b = bytes('entries.bin');
  const out = [];
  for (let p = 0; p < b.length;) { const n = uint(b, p, 2); out.push(b.slice(p + 2, p + 2 + n)); p += 2 + n; }
  return out;
}

test('parses the demo certificate', () => {
  const doc = demo();
  assert.equal(doc.info.serial, (1n << 48n) | 1n);
  assert.equal(doc.info.issuer.taid, '44947.6.2');
  assert.equal(doc.info.key.desc, 'ML-DSA-44');
  assert.deepEqual(doc.info.extensions.find((e) => e.name === 'subjectAltName').lines, ['DNS:mtc.certcat.dev']);
  assert.deepEqual([doc.proof.start, doc.proof.end, doc.proof.hashes.length], [1, 2, 0]);
  assert.deepEqual(doc.proof.sigs.map((s) => s.taid), ['44947.6.2', '66252.128.0']);
  assert.equal(doc.proof.node.end, doc.buf.length);
});

test('renders the demo certificate as text', () => {
  const lines = certText(demo()).split('\n');
  assert.deepEqual(lines.slice(0, 14), [
    'Certificate:',
    '    Data:',
    '        Version: 3 (0x2)',
    '        Serial Number: 281474976710657 (0x1000000000001)',
    '        Signature Algorithm: id-alg-mtcProof',
    '        Issuer: trustAnchorID=44947.6.2',
    '        Validity',
    '            Not Before: Dec 11 19:20:13 2026 GMT',
    '            Not After : Dec 18 11:20:12 2026 GMT',
    '        Subject: ',
    '        Subject Public Key Info:',
    '            Public Key Algorithm: ML-DSA-44',
    '                ML-DSA-44 Public-Key:',
    '                pub:',
  ]);
  const at = lines.indexOf('        X509v3 extensions:');
  assert.deepEqual(lines.slice(at + 1, at + 19), [
    '            X509v3 Key Usage: critical',
    '                Digital Signature',
    '            X509v3 Extended Key Usage: ',
    '                TLS Web Server Authentication',
    '            X509v3 Basic Constraints: critical',
    '                CA:FALSE',
    '            X509v3 Authority Key Identifier: ',
    '                82:DF:13:06:02',
    '            Authority Information Access: ',
    '                CA Issuers - URI:http://stg-44947.6.2.i.lencr.org/',
    '            X509v3 Subject Alternative Name: critical',
    '                DNS:mtc.certcat.dev',
    '            X509v3 Certificate Policies: ',
    '                Policy: 2.23.140.1.2.1',
    '            X509v3 CRL Distribution Points: ',
    '                Full Name:',
    '                  URI:http://stg-44947.6.2.c.lencr.org/19.crl',
    '    Signature Algorithm: id-alg-mtcProof',
  ]);
  assert.equal(lines[at + 19], '    Signature Value:');
  assert.equal(lines[at + 20], '        00:00:00:00:00:00:00:01:00:00:00:00:00:02:00:00:00:12:');
});

test('certificate reconstructs its log entry', async () => {
  const entries = bundle();
  assert.equal(parseEntry(entries[0]).typeName, 'null_entry');
  const entry = await certEntry(demo());
  assert.equal(hex(entry), hex(entries[1]));
  assert.equal(hex(await leafHash(entry)), hex(bytes('tile0.bin').subarray(32, 64)));
  const parsed = parseEntry(entries[1]);
  assert.equal(parsed.info.issuer.taid, '44947.6.2');
  assert.equal(parsed.root.end, entries[1].length);
});

test('every node lies within its parent', () => {
  const check = (n) => n.children.forEach((c) => { assert(c.start >= n.start && c.end <= n.end, c.name); check(c); });
  check(demo().root);
});

test('subtree validity', () => {
  assert(validSubtree(0n, 5n) && validSubtree(4n, 8n) && validSubtree(8n, 13n) && validSubtree(3n, 3n));
  assert(!validSubtree(2n, 5n) && !validSubtree(5n, 4n) && !validSubtree(4n, 9n));
});

test('inclusion proofs against a naive Merkle tree', async () => {
  const leaves = await Promise.all(Array.from({ length: 13 }, (_, i) => leafHash([i])));
  const mth = async (a, b) => {
    if (b - a === 1) return leaves[a];
    let k = 1; while (k * 2 < b - a) k *= 2;
    return sha256(concat([1], await mth(a, a + k), await mth(a + k, b)));
  };
  const path = async (m, a, b) => {
    if (b - a === 1) return [];
    let k = 1; while (k * 2 < b - a) k *= 2;
    return m < a + k ? [...await path(m, a, a + k), await mth(a + k, b)] : [...await path(m, a + k, b), await mth(a, a + k)];
  };
  for (const [s, e] of [[0, 13], [0, 8], [8, 13], [4, 8], [12, 13], [8, 11]]) {
    for (let i = s; i < e; i++) {
      const got = await evalInclusionProof(i, s, e, leaves[i], await path(i, s, e));
      assert(eq(got, await mth(s, e)), `[${s},${e}) index ${i}`);
    }
  }
  await assert.rejects(evalInclusionProof(0, 0, 8, leaves[0], []));
  await assert.rejects(evalInclusionProof(8, 0, 8, leaves[0], []));
});

test('vkeys, log lists and checkpoints', async () => {
  const le = keys.find((k) => k.name === 'oid/1.3.6.1.4.1.44947.6.2');
  assert.equal(le.origin, 'oid/1.3.6.1.4.1.44947.6.2.0.1');
  assert.deepEqual([le.type, le.key.length], [6, 1312]);
  const id = await sha256(concat(new TextEncoder().encode(`${le.name}\n`), [le.type], le.key));
  assert.equal(hex(id.subarray(0, 4)), le.id);

  const cp = parseCheckpoint(fixture('checkpoint.txt', 'utf8'));
  assert.deepEqual([cp.origin, cp.size, cp.hash.length], ['oid/1.3.6.1.4.1.44947.6.2.0.1', 3, 32]);
  assert.equal(cp.sigs[0].id, le.id);
});

test('tile paths', () => {
  assert.equal(tilePath('entries', 0, 3), 'tile/entries/000.p/3');
  assert.equal(tilePath(0, 1234067, 1234067 * 256 + 256), 'tile/0/x001/x234/067');
  assert.equal(tilePath(1, 0, 70000), 'tile/1/000');
  assert.equal(tilePath(1, 1, 70000), 'tile/1/001.p/17');
});

test('config', () => {
  const cfg = parseConfig('# c\nca .\nmirror https://m.example/mirror/\nloglist list.txt\nbogus x\n', 'https://log.example/a/index.html');
  assert.deepEqual(cfg.sources, [{ kind: 'ca', url: 'https://log.example/a' }, { kind: 'mirror', url: 'https://m.example/mirror' }]);
  assert.deepEqual(cfg.loglists, ['https://log.example/a/list.txt']);
  assert.equal(cfg.errors.length, 1);
});

test('default configuration parses', () => {
  const html = readFileSync(new URL('../index.html', import.meta.url), 'utf8');
  const cfg = parseConfig(html.match(/id="default-config">([\s\S]*?)<\/script>/)[1], 'https://example.com/');
  assert.deepEqual(cfg.errors, []);
  assert.equal(cfg.cosigners[0].key.length, 1312);
});

test('ML-DSA-44 signatures', { skip: !hasMlDsa && 'no ML-DSA in this runtime' }, async () => {
  const r = await verifyCert(demo(), keys);
  assert.deepEqual(r.sigs.map((s) => s.status), ['valid', 'unknown key']);
  const cp = await verifyCheckpoint(parseCheckpoint(fixture('checkpoint.txt', 'utf8')), keys);
  assert.equal(cp[0].status, 'valid');
});

test('persistent cache evicts the oldest entries', async () => {
  const items = new Map();
  const cache = {
    keys: async () => [...items.keys()].map((url) => ({ url })),
    match: async (req) => items.get(req.url ?? req)?.clone(),
    put: async (u, response) => { items.set(u, response); },
    delete: async (req) => items.delete(req.url),
  };
  globalThis.caches = { open: async () => cache };
  const store = await import('../js/cache.js');
  const blob = (x) => new Uint8Array(700_000).fill(x);
  for (const x of [1, 2, 3, 4]) {
    await store.write(`origin tile/${x}`, blob(x));
    await new Promise((r) => setTimeout(r, 2));
  }
  assert.equal(await store.read('origin tile/2'), null);
  assert(eq(await store.read('origin tile/4'), blob(4)));
  assert.equal(items.size, 2);
  await store.write('origin big', new Uint8Array(1_500_000));
  assert.equal(await store.read('origin big'), null);
  delete globalThis.caches;
});

test('Retry-After parsing', async () => {
  const { retryTime } = await import('../js/tlog.js');
  assert.equal(retryTime('30', 1000), 31000);
  assert.equal(retryTime('Wed, 21 Oct 2026 07:28:00 GMT'), Date.UTC(2026, 9, 21, 7, 28));
  assert.equal(retryTime(null), null);
  assert.equal(retryTime('soon'), null);
});

test('cosigners list', async () => {
  const { parseCosigners } = await import('../js/config.js');
  const dir = parseCosigners(JSON.parse(fixture('cosigners.json', 'utf8')), 'test');
  const magnolia = dir.issuers.find((c) => c.id === '66252.128.1');
  assert.deepEqual([magnolia.url, magnolia.min, magnolia.name], ['https://testing-1.magnolia-ca.dev/log', 1, 'Geomys Magnolia Test CA 1']);
  assert.equal(dir.issuers.find((c) => c.id === '52580.200109.2.1').min, 3);
  const mirror = dir.mirrors.find((c) => c.id === '66252.128.0');
  assert.equal(mirror.url, 'https://witness.navigli.skylight.geomys.org/mirror');

  // key_sha256 is the hash of the key's SubjectPublicKeyInfo.
  const html = readFileSync(new URL('../index.html', import.meta.url), 'utf8');
  const key = parseConfig(html.match(/id="default-config">([\s\S]*?)<\/script>/)[1], 'https://example.com/').cosigners[0];
  const spki = concat(Buffer.from('30820532300b06096086480165030403110382052100', 'hex'), key.key);
  assert.equal(hex(await sha256(spki)), mirror.keyHash);

  // A key file gives the keys for those hashes; unlisted keys are dropped.
  const { listedKeys, cosignerInfo } = await import('../js/config.js');
  const pem = (der) => `-----BEGIN PUBLIC KEY-----\n${Buffer.from(der).toString('base64')}\n-----END PUBLIC KEY-----\n`;
  const other = spki.slice();
  other[100] ^= 1;
  const found = await listedKeys(`# comment\n${pem(other)}${pem(spki)}`, [...dir.issuers, ...dir.mirrors], 'pem');
  assert.deepEqual(found.map((k) => [k.name, k.id, k.type]), [[key.name, key.id, 6]]);
  assert(eq(found[0].key, key.key));
  assert.deepEqual(cosignerInfo(dir, key.name), { name: mirror.name, url: mirror.url, kind: 'mirror' });
  assert.equal(cosignerInfo(dir, 'oid/1.3.6.1.4.1.1'), null);
});

test('checkpoint documents', async () => {
  const { checkpointDoc, normalizeNote } = await import('../js/checkpoint.js');
  const text = fixture('checkpoint.txt', 'utf8');
  const doc = checkpointDoc(text);
  assert.deepEqual([doc.cp.origin, doc.cp.size], ['oid/1.3.6.1.4.1.44947.6.2.0.1', 3]);
  assert.equal(doc.sigs.length, 1);
  const [sig] = doc.sigs;
  assert.deepEqual([sig.name, sig.id, sig.kind], ['oid/1.3.6.1.4.1.44947.6.2', parseCheckpoint(text).sigs[0].id, 'ML-DSA-44 subtree cosignature']);
  assert.deepEqual([sig.timestamp, sig.signature.length], [1797020393, 2420]);
  assert.deepEqual(doc.junk, []);
  assert.deepEqual(checkpointDoc(`${text}stray line\n`).junk, ['stray line']);
  // Pasted text may lose its last newline or gain CRs.
  assert.equal(normalizeNote(text.trimEnd().replace(/\n/g, '\r\n')), text);
  assert.throws(() => checkpointDoc('just a line'), /not a signed note/);
});
