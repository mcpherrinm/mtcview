// A certificate as text, laid out like `openssl x509 -text`. Names OpenSSL
// does not know (trust anchor IDs, the MTC extensions) use this viewer's own.
import { hex, text, uint } from './bytes.js';
import { content, decodeOid } from './der.js';
import { oidName } from './oids.js';

const RSA = '1.2.840.113549.1.1.1';
const EC = '1.2.840.10045.2.1';
const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
// Where OpenSSL's name for an OID differs from the one in oids.js.
const OPENSSL = { ecPublicKey: 'id-ecPublicKey', Ed25519: 'ED25519', Ed448: 'ED448', 'RSASSA-PSS': 'rsassaPss',
  'P-256': 'prime256v1', 'P-384': 'secp384r1', 'P-521': 'secp521r1' };
const CURVE_BITS = { 'P-256': 256, 'P-384': 384, 'P-521': 521 };
const KEY_USAGE = ['Digital Signature', 'Non Repudiation', 'Key Encipherment', 'Data Encipherment',
  'Key Agreement', 'Certificate Sign', 'CRL Sign', 'Encipher Only', 'Decipher Only'];
const EKU = { serverAuth: 'TLS Web Server Authentication', clientAuth: 'TLS Web Client Authentication',
  codeSigning: 'Code Signing', emailProtection: 'E-mail Protection', timeStamping: 'Time Stamping', OCSPSigning: 'OCSP Signing' };
const ACCESS = { caIssuers: 'CA Issuers' };
const TLS_FEATURES = { 5: 'status_request', 17: 'status_request_v2' };
const SCT_HASH = { 4: 'SHA256', 5: 'SHA384', 6: 'SHA512' };
const SCT_SIG = { 1: 'RSA', 3: 'ecdsa' };

const pad = (n, w = 2) => String(n).padStart(w, '0');
const algName = (oid) => OPENSSL[oidName(oid)] ?? oidName(oid) ?? oid;
const colons = (b) => Array.from(b, (x) => pad(x.toString(16))).join(':');
const ctx = (n, tag) => n.children.find((c) => c.cls === 2 && c.tag === tag);

function time(d, ms = false) {
  return `${MONTHS[d.getUTCMonth()]} ${String(d.getUTCDate()).padStart(2)} `
    + `${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}:${pad(d.getUTCSeconds())}${ms ? `.${pad(d.getUTCMilliseconds(), 3)}` : ''} `
    + `${d.getUTCFullYear()} GMT`;
}

// Colon-separated hex, `per` bytes to a line; every line but the last ends in a colon.
function dump(b, per, indent, upper = false) {
  const out = [];
  for (let o = 0; o < b.length; o += per) {
    const line = colons(b.subarray(o, o + per)) + (o + per < b.length ? ':' : '');
    out.push(indent + (upper ? line.toUpperCase() : line));
  }
  return out;
}

const dn = (node) => node.children.map((rdn) => rdn.children.map((atv) =>
  `${oidName(atv.children[0].oid) ?? atv.children[0].oid}=${atv.children[1].value}`).join(' + ')).join(', ');

const ip1 = (b) => (b.length === 4 ? b.join('.')
  : Array.from({ length: b.length / 2 }, (_, i) => uint(b, 2 * i, 2).toString(16).toUpperCase()).join(':'));
// An address, or in name constraints an address and mask.
const ip = (b) => (b.length === 8 || b.length === 32
  ? `${ip1(b.subarray(0, b.length / 2))}/${ip1(b.subarray(b.length / 2))}` : ip1(b));

function generalName(n) {
  const c = content(n);
  switch (n.tag) {
    case 0: return 'othername: <unsupported>';
    case 1: return `email:${text(c)}`;
    case 2: return `DNS:${text(c)}`;
    case 4: return `DirName:${dn(n.children[0])}`;
    case 6: return `URI:${text(c)}`;
    case 7: return `IP Address:${ip(c)}`;
    case 8: return `Registered ID:${decodeOid(c)}`;
    default: return `${n.type}:${hex(c)}`;
  }
}

// SignedCertificateTimestampList (RFC 6962), wrapped in an OCTET STRING.
function scts(v) {
  const b = content(v);
  const I = ' '.repeat(12);
  const out = [];
  for (let p = 2; p < b.length;) {
    const end = p + 2 + uint(b, p, 2);
    const version = b[p + 2];
    const ext = uint(b, p + 43, 2);
    const s = p + 45 + ext;
    out.push('Signed Certificate Timestamp:',
      `    Version   : ${version === 0 ? 'v1' : 'unknown'} (0x${version.toString(16)})`,
      ...dump(b.subarray(p + 3, p + 35), 16, I, true).map((l, i) => (i ? `    ${l}` : `    Log ID    : ${l.trim()}`)),
      `    Timestamp : ${time(new Date(uint(b, p + 35, 8)), true)}`,
      `    Extensions: ${ext ? colons(b.subarray(p + 45, s)).toUpperCase() : 'none'}`,
      `    Signature : ${SCT_SIG[b[s + 1]] ?? b[s + 1]}-with-${SCT_HASH[b[s]] ?? b[s]}`,
      ...dump(b.subarray(s + 4, end), 16, `    ${I}`, true));
    p = end;
  }
  return out;
}

// name in oids.js -> [OpenSSL's title, lines for the decoded extension value]
const EXTENSIONS = {
  keyUsage: ['X509v3 Key Usage', (v) => {
    const c = content(v);
    const bits = [];
    for (let i = 0; i < (c.length - 1) * 8; i++) if (c[1 + (i >> 3)] & (0x80 >> (i & 7))) bits.push(KEY_USAGE[i]);
    return [bits.join(', ')];
  }],
  extKeyUsage: ['X509v3 Extended Key Usage', (v) => [v.children.map((o) => EKU[oidName(o.oid)] ?? oidName(o.oid) ?? o.oid).join(', ')]],
  basicConstraints: ['X509v3 Basic Constraints', (v) => {
    const ca = v.children.find((c) => c.tag === 1);
    const len = v.children.find((c) => c.tag === 2);
    return [`CA:${ca?.value ?? 'FALSE'}${len ? `, pathlen:${len.int}` : ''}`];
  }],
  subjectAltName: ['X509v3 Subject Alternative Name', (v) => [v.children.map(generalName).join(', ')]],
  issuerAltName: ['X509v3 Issuer Alternative Name', (v) => [v.children.map(generalName).join(', ')]],
  subjectKeyIdentifier: ['X509v3 Subject Key Identifier', (v) => [colons(content(v)).toUpperCase()]],
  authorityKeyIdentifier: ['X509v3 Authority Key Identifier', (v) => v.children.map((c) => (
    c.tag === 0 ? colons(content(c)).toUpperCase()
      : c.tag === 1 ? c.children.map(generalName).join(', ')
        : `serial:${colons(content(c)).toUpperCase()}`))],
  authorityInfoAccess: ['Authority Information Access', (v) => v.children.map((ad) => {
    const name = oidName(ad.children[0].oid);
    return `${ACCESS[name] ?? name ?? ad.children[0].oid} - ${generalName(ad.children[1])}`;
  })],
  cRLDistributionPoints: ['X509v3 CRL Distribution Points', (v) => v.children.flatMap((dp) => {
    const full = ctx(ctx(dp, 0), 0);
    return ['Full Name:', ...full.children.map((g) => `  ${generalName(g)}`)];
  })],
  certificatePolicies: ['X509v3 Certificate Policies', (v) => v.children.flatMap((p) => [
    `Policy: ${p.children[0].oid}`,
    ...(p.children[1]?.children ?? []).filter((q) => oidName(q.children[0].oid) === 'cps').map((q) => `  CPS: ${q.children[1].value}`),
  ])],
  nameConstraints: ['X509v3 Name Constraints', (v) => v.children.flatMap((t) => [
    t.tag === 0 ? 'Permitted:' : 'Excluded:',
    ...t.children.map((s) => `  ${generalName(s.children[0]).replace('IP Address:', 'IP:')}`),
  ])],
  tlsFeature: ['TLS Feature', (v) => [v.children.map((i) => TLS_FEATURES[i.int] ?? i.int).join(', ')]],
  signedCertificateTimestampList: ['CT Precertificate SCTs', scts],
  ctPoison: ['CT Precertificate Poison', () => ['NULL']],
};

// info is the extension's entry in doc.info.extensions.
function extension(ext, info) {
  const value = ext.children.at(-1);
  const [title, lines] = EXTENSIONS[info.name] ?? [info.name];
  let body;
  try {
    body = lines?.(value.children[0]);
  } catch {
    // fall through
  }
  // With no decoder of its own or in x509.js, show the bytes as OpenSSL does.
  body ??= info.decoded ? info.lines
    : [Array.from(content(value), (b) => (b >= 0x20 && b < 0x7f ? String.fromCharCode(b) : '.')).join('')];
  return [`${title}: ${info.critical ? 'critical' : ''}`, ...body.map((l) => `    ${l}`)];
}

function publicKey(spki, bytes) {
  const [alg, key] = spki.children;
  const oid = alg.children[0].oid;
  const out = [`Public Key Algorithm: ${algName(oid)}`];
  const rsa = oid === RSA && key.children[0]?.children;
  if (rsa?.length === 2) {
    const [n, e] = rsa;
    out.push(`Public-Key: (${n.int.toString(2).length} bit)`, 'Modulus:', ...dump(content(n), 15, '    '),
      `Exponent: ${e.int} (0x${e.int.toString(16)})`);
  } else if (oid === EC) {
    const curve = alg.children[1]?.oid;
    const nist = oidName(curve);
    out.push(`Public-Key: (${CURVE_BITS[nist] ?? (bytes.length - 1) * 4} bit)`, 'pub:', ...dump(bytes, 15, '    '));
    if (curve) out.push(`ASN1 OID: ${OPENSSL[nist] ?? nist ?? curve}`);
    if (CURVE_BITS[nist]) out.push(`NIST CURVE: ${nist}`);
  } else {
    out.push(`${algName(oid)} Public-Key:`, 'pub:', ...dump(bytes, 15, '    '));
  }
  return out.map((l, i) => (i ? `    ${l}` : l));
}

export function certText(doc) {
  const { info, sigValue } = doc;
  const { f } = info;
  const out = [];
  const add = (depth, ...lines) => out.push(...lines.flat(Infinity).map((l) => ' '.repeat(depth * 4) + l));

  add(0, 'Certificate:');
  add(1, 'Data:');
  add(2, `Version: ${info.version} (0x${(info.version - 1).toString(16)})`);
  // On one line if it fits in an int64, as hex of the magnitude if not.
  const neg = info.serial < 0n ? '-' : '';
  const mag = neg ? -info.serial : info.serial;
  if (BigInt.asIntN(64, info.serial) === info.serial) add(2, `Serial Number: ${info.serial} (${neg}0x${mag.toString(16)})`);
  else add(2, `Serial Number:${neg && ' (Negative)'}`, `    ${mag.toString(16).replace(/^(?=(..)*.$)/, '0').match(/../g).join(':')}`);
  add(2, `Signature Algorithm: ${algName(f.signature.children[0].oid)}`,
    `Issuer: ${dn(f.issuer)}`,
    'Validity',
    `    Not Before: ${time(info.notBefore)}`,
    `    Not After : ${time(info.notAfter)}`,
    `Subject: ${dn(f.subject)}`,
    'Subject Public Key Info:');
  add(3, publicKey(f.subjectPublicKeyInfo, info.key.bytes));
  const exts = f.extensions?.children[0].children ?? [];
  if (exts.length) {
    add(2, 'X509v3 extensions:');
    add(3, exts.map((e, i) => extension(e, info.extensions[i])));
  }
  add(1, `Signature Algorithm: ${algName(info.sigAlg)}`, 'Signature Value:');
  add(2, dump(content(sigValue).subarray(1), 18, ''));
  return `${out.join('\n')}\n`;
}
