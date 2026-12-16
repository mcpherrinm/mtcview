// X.509 certificate structure: names the nodes of the DER tree and extracts the
// fields the summary view needs. Also handles TBSCertificateLogEntry, which is
// a TBSCertificate without serialNumber/signature and with a hashed public key.
import { hex, short, text } from './bytes.js';
import { content, expand, parseDer } from './der.js';
import { oidLabel, oidName } from './oids.js';

const TAID_ATTR = '1.3.6.1.5.5.7.25.3';
const KEY_USAGE = ['digitalSignature', 'nonRepudiation', 'keyEncipherment', 'dataEncipherment',
  'keyAgreement', 'keyCertSign', 'cRLSign', 'encipherOnly', 'decipherOnly'];

const name = (node, n) => { if (node) node.name = n; return node; };

export function nameInfo(node) {
  const parts = [];
  let taid = null;
  for (const rdn of node.children) {
    for (const atv of rdn.children) {
      const [t, v] = atv.children;
      if (t.oid === TAID_ATTR) taid = v.value;
      parts.push(`${oidName(t.oid) ?? t.oid}=${v.value}`);
    }
  }
  return { text: parts.join(', '), taid };
}

function ip(b) {
  if (b.length === 4) return b.join('.');
  return hex(b).match(/.{4}/g)?.join(':') ?? hex(b);
}

function generalName(n) {
  const c = content(n);
  switch (n.tag) {
    case 1: name(n, 'rfc822Name'); return `email:${text(c)}`;
    case 2: name(n, 'dNSName'); return `DNS:${text(c)}`;
    case 4: name(n, 'directoryName'); return `dirName:${nameInfo(n.children[0]).text}`;
    case 6: name(n, 'uniformResourceIdentifier'); return `URI:${text(c)}`;
    case 7: name(n, 'iPAddress'); n.value = ip(c); return `IP:${ip(c)}`;
    default: return `${n.type}:${hex(c)}`;
  }
}

// All nodes of the given context tag anywhere below n.
function find(n, tag, out = []) {
  if (n.cls === 2 && n.tag === tag) out.push(n);
  for (const c of n.children) find(c, tag, out);
  return out;
}

// Human-readable lines for the extension whose decoded value is v.
const EXTENSIONS = {
  keyUsage(v) {
    const c = content(v);
    const bits = [];
    for (let i = 0; i < (c.length - 1) * 8; i++) if (c[1 + (i >> 3)] & (0x80 >> (i & 7))) bits.push(KEY_USAGE[i]);
    return [bits.join(', ')];
  },
  extKeyUsage: (v) => v.children.map((o) => oidLabel(o.oid)),
  basicConstraints(v) {
    const ca = v.children.find((c) => c.tag === 1);
    const len = v.children.find((c) => c.tag === 2);
    return [`CA: ${ca?.value ?? 'FALSE'}${len ? `, pathLen: ${len.int}` : ''}`];
  },
  subjectAltName: (v) => v.children.map(generalName),
  issuerAltName: (v) => v.children.map(generalName),
  subjectKeyIdentifier: (v) => [hex(content(v))],
  authorityKeyIdentifier: (v) => find(v, 0).map((k) => name(k, 'keyIdentifier') && hex(content(k))),
  authorityInfoAccess: (v) => v.children.map((ad) => `${oidName(ad.children[0].oid) ?? ad.children[0].oid}: ${generalName(ad.children[1])}`),
  cRLDistributionPoints: (v) => find(v, 6).map(generalName),
  certificatePolicies: (v) => v.children.map((p) => oidLabel(p.children[0].oid)),
  'mtcCertificationAuthority-SHA256'(v) {
    const [alg, min, max] = v.children;
    name(alg, 'sigAlg'); name(min, 'minSerial'); name(max, 'maxSerial');
    return [`sigAlg: ${oidLabel(alg.children[0].oid)}`, `minSerial: ${min.int}`, `maxSerial: ${max.int}`];
  },
  mtcTlogPrefixURLs: (v) => v.children.map((u) => u.value),
};

function extension(ext) {
  const oid = ext.children[0].oid;
  const value = ext.children.at(-1);
  const critical = ext.children.length === 3 && ext.children[1].value === 'TRUE';
  name(ext, oidName(oid) ?? 'extension');
  name(ext.children[0], 'extnID');
  if (ext.children.length === 3) name(ext.children[1], 'critical');
  name(value, 'extnValue');
  const [inner] = expand(value);
  let lines;
  try {
    lines = EXTENSIONS[oidName(oid)]?.(inner);
  } catch {
    // fall through to hex
  }
  return { oid, name: oidName(oid) ?? oid, critical, decoded: !!lines, lines: lines ?? [short(content(value))] };
}

function publicKey(spki) {
  const [alg, key] = spki.children;
  name(alg, 'algorithm'); name(key, 'subjectPublicKey');
  const oid = alg.children[0].oid;
  const bytes = content(key).subarray(1);
  let desc = oidName(oid) ?? oid;
  if (oid === '1.2.840.113549.1.1.1') {
    const [seq] = expand(key, 1);
    if (seq) {
      name(seq.children[0], 'modulus'); name(seq.children[1], 'publicExponent');
      desc = `RSA ${seq.children[0].int.toString(2).length} bits`;
    }
  } else if (alg.children[1]?.oid) {
    desc = `ECDSA ${oidName(alg.children[1].oid) ?? alg.children[1].oid}`;
  }
  return { oid, bytes, desc };
}

// Names the fields of a TBSCertificate (or TBSCertificateLogEntry) and returns
// what the summary needs. `f` holds the field nodes by name.
export function tbsInfo(children, isEntry) {
  const c = children;
  const f = {};
  let i = 0;
  const take = (n) => { f[n] = name(c[i++], n); };
  if (c[i].type === '[0]') take('version');
  if (!isEntry) { take('serialNumber'); take('signature'); }
  take('issuer'); take('validity'); take('subject');
  if (isEntry) { take('subjectPublicKeyAlgorithm'); take('subjectPublicKeyInfoHash'); } else take('subjectPublicKeyInfo');
  for (; i < c.length; i++) {
    f[{ 1: 'issuerUniqueID', 2: 'subjectUniqueID', 3: 'extensions' }[c[i].tag]] = c[i];
  }
  name(f.issuerUniqueID, 'issuerUniqueID'); name(f.subjectUniqueID, 'subjectUniqueID'); name(f.extensions, 'extensions');
  name(f.validity.children[0], 'notBefore'); name(f.validity.children[1], 'notAfter');

  const info = {
    f,
    version: Number(f.version?.children[0].int ?? 0n) + 1,
    issuer: nameInfo(f.issuer),
    subject: nameInfo(f.subject),
    notBefore: f.validity.children[0].date,
    notAfter: f.validity.children[1].date,
    extensions: (f.extensions?.children[0].children ?? []).map(extension),
  };
  if (isEntry) {
    const oid = f.subjectPublicKeyAlgorithm.children[0].oid;
    info.key = { oid, desc: oidName(oid) ?? oid };
    info.keyHash = content(f.subjectPublicKeyInfoHash);
  } else {
    info.serial = f.serialNumber.int;
    info.key = publicKey(f.subjectPublicKeyInfo);
  }
  return info;
}

export function parseCertificate(der) {
  const root = name(parseDer(der), 'Certificate');
  const [tbs, sigAlg, sigValue] = root.children;
  name(tbs, 'tbsCertificate'); name(sigAlg, 'signatureAlgorithm'); name(sigValue, 'signatureValue');
  const info = tbsInfo(tbs.children, false);
  info.sigAlg = sigAlg.children[0].oid;
  return { kind: 'cert', buf: der.subarray(0, root.end), root, tbs, sigValue, info };
}
