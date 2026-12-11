// Merkle Tree Certificates (draft-ietf-plants-merkle-tree-certs-09):
// MTCProof, MTCLogEntry, inclusion proof evaluation and cosignature checks.
import { concat, hex, sha256, short, u64, uint, utf8 } from './bytes.js';
import { decodeOid, parseDer, parseDerSeq, raw } from './der.js';
import { parseCertificate, tbsInfo } from './x509.js';

export const MTC_PROOF = '1.3.6.1.5.5.7.6.67';
const ML_DSA_44 = '2.16.840.1.101.3.4.3.17';
const HASH_SIZE = 32;
const ENTRY_TYPES = { 0: 'null_entry', 1: 'tbs_cert_entry' };

export const oidName = (taid) => `oid/1.3.6.1.4.1.${taid}`;

// A node for a TLS presentation language field; hlen is the length prefix.
const node = (buf, name, type, start, hlen, end, value, children = []) =>
  ({ buf, name, type, start, hlen, end, value, children });

// A variable-length vector with an n-byte length prefix at pos.
function vector(buf, pos, n, limit) {
  const start = pos + n;
  const end = start + uint(buf, pos, n);
  if (!(end <= limit)) throw new Error(`vector at offset ${pos} is truncated`);
  return { start, end };
}

function parseEntryExtensions(buf, pos, limit) {
  const list = vector(buf, pos, 2, limit);
  const kids = [];
  for (let p = list.start; p < list.end;) {
    const data = vector(buf, p + 2, 2, list.end);
    kids.push(node(buf, 'extension', 'MTCLogEntryExtension', p, 0, data.end, '', [
      node(buf, 'extension_type', 'uint16', p, 0, p + 2, String(uint(buf, p, 2))),
      node(buf, 'extension_data', 'opaque<0..2^16-1>', p + 2, 2, data.end, short(buf.subarray(data.start, data.end))),
    ]));
    p = data.end;
  }
  return node(buf, 'extensions', 'MTCLogEntryExtension<0..2^16-1>', pos, 2, list.end, `${kids.length} extensions`, kids);
}

export function parseMTCProof(buf, pos, limit) {
  const begin = pos;
  const extensions = parseEntryExtensions(buf, pos, limit);
  pos = extensions.end;
  const start = uint(buf, pos, 6);
  const end = uint(buf, pos + 6, 6);
  const fields = [
    extensions,
    node(buf, 'start', 'uint48', pos, 0, pos + 6, String(start)),
    node(buf, 'end', 'uint48', pos + 6, 0, pos + 12, String(end)),
  ];
  pos += 12;

  const proof = vector(buf, pos, 2, limit);
  if ((proof.end - proof.start) % HASH_SIZE) throw new Error('inclusion_proof is not a whole number of hashes');
  const hashes = [];
  for (let p = proof.start; p < proof.end; p += HASH_SIZE) hashes.push(buf.subarray(p, p + HASH_SIZE));
  fields.push(node(buf, 'inclusion_proof', 'opaque<0..2^16-1>', pos, 2, proof.end, `${hashes.length} hashes`,
    hashes.map((h, i) => node(buf, `[${i}]`, 'HashValue', h.byteOffset - buf.byteOffset, 0, h.byteOffset - buf.byteOffset + HASH_SIZE, hex(h)))));
  pos = proof.end;

  const list = vector(buf, pos, 3, limit);
  const sigs = [];
  const sigNodes = [];
  for (let p = list.start; p < list.end;) {
    const id = vector(buf, p, 1, list.end);
    const sig = vector(buf, id.end, 2, list.end);
    const taid = decodeOid(buf.subarray(id.start, id.end), true);
    sigs.push({ taid, sig: buf.subarray(sig.start, sig.end) });
    sigNodes.push(node(buf, 'cosignature', 'Cosignature', p, 0, sig.end, '', [
      node(buf, 'cosigner_id', 'TrustAnchorID', p, 1, id.end, taid),
      node(buf, 'signature', 'opaque<0..2^16-1>', id.end, 2, sig.end, `${sig.end - sig.start} bytes`),
    ]));
    p = sig.end;
  }
  fields.push(node(buf, 'signatures', 'Cosignature<0..2^24-1>', pos, 3, list.end, `${sigs.length} cosignatures`, sigNodes));
  if (list.end !== limit) throw new Error('trailing data after MTCProof');

  return {
    node: node(buf, 'MTCProof', 'struct', begin, 0, limit, '', fields),
    extensions: buf.subarray(extensions.start, extensions.end),
    start, end, hashes, sigs,
  };
}

// A certificate; if it is a Merkle Tree Certificate, doc.proof is its MTCProof.
export function parseCert(der) {
  const doc = parseCertificate(der);
  if (doc.info.sigAlg === MTC_PROOF) {
    try {
      const v = doc.sigValue;
      doc.proof = parseMTCProof(doc.buf, v.start + v.hlen + 1, v.end);
      v.children = [doc.proof.node];
    } catch (e) {
      doc.proofError = e.message;
    }
  }
  return doc;
}

// An MTCLogEntry as found in a log's entry bundle.
export function parseEntry(buf) {
  const extensions = parseEntryExtensions(buf, 0, buf.length);
  const type = uint(buf, extensions.end, 2);
  const typeName = ENTRY_TYPES[type] ?? 'unknown';
  const fields = [extensions, node(buf, 'type', 'MTCLogEntryType', extensions.end, 0, extensions.end + 2, `${typeName} (${type})`)];
  const doc = { kind: 'entry', buf, type, typeName };
  const pos = extensions.end + 2;
  if (type === 1) {
    const children = parseDerSeq(buf, pos, buf.length);
    doc.info = tbsInfo(children, true);
    fields.push(node(buf, 'tbs_cert_entry_data', 'TBSCertificateLogEntry contents', pos, 0, buf.length, '', children));
  } else if (pos < buf.length) {
    fields.push(node(buf, 'data', 'opaque', pos, 0, buf.length, short(buf.subarray(pos))));
  }
  doc.root = node(buf, 'MTCLogEntry', 'struct', 0, 0, buf.length, '', fields);
  return doc;
}

// A DER TBSCertificateLogEntry, as in a "TBS CERTIFICATE LOG ENTRY" PEM block.
export function parseTbsEntry(der) {
  const root = parseDer(der);
  root.name = 'TBSCertificateLogEntry';
  return { kind: 'entry', buf: der, root, type: 1, typeName: 'tbs_cert_entry', info: tbsInfo(root.children, true) };
}

// The MTCLogEntry that a certificate asserts (Section 7.2, steps 7 and 8).
export async function certEntry(doc) {
  const { f } = doc.info;
  const spki = f.subjectPublicKeyInfo;
  return concat(
    doc.proof.extensions,
    [0, 1],
    f.version ? raw(f.version) : [],
    raw(f.issuer), raw(f.validity), raw(f.subject),
    raw(spki.children[0]),
    [0x04, HASH_SIZE], await sha256(raw(spki)),
    doc.buf.subarray(spki.end, doc.tbs.end),
  );
}

export const leafHash = (entry) => sha256(concat([0], entry));
const nodeHash = (l, r) => sha256(concat([1], l, r));

export function validSubtree(start, end) {
  if (start > end) return false;
  let ceil = 1n;
  while (ceil < end - start) ceil <<= 1n;
  return start % ceil === 0n;
}

// Section 4.3.2. Returns the expected subtree hash or throws.
export async function evalInclusionProof(index, start, end, entryHash, hashes) {
  [index, start, end] = [BigInt(index), BigInt(start), BigInt(end)];
  if (!validSubtree(start, end)) throw new Error(`[${start}, ${end}) is not a valid subtree`);
  if (index < start || index >= end) throw new Error(`index ${index} is outside subtree [${start}, ${end})`);
  let fn = index - start;
  let sn = end - start - 1n;
  let r = entryHash;
  for (const p of hashes) {
    if (sn === 0n) throw new Error('inclusion proof is too long');
    if (fn & 1n || fn === sn) {
      r = await nodeHash(p, r);
      while (!(fn & 1n)) { fn >>= 1n; sn >>= 1n; }
    } else {
      r = await nodeHash(r, p);
    }
    fn >>= 1n; sn >>= 1n;
  }
  if (sn !== 0n) throw new Error('inclusion proof is too short');
  return r;
}

// The CosignedSubtree signature input (Section 5.3.1).
export function cosignedSubtree(cosigner, timestamp, origin, start, end, hash) {
  const name = utf8(cosigner);
  const log = utf8(origin);
  return concat(utf8('subtree/v1\n\0'), [name.length], name, u64(timestamp), [log.length], log, u64(start), u64(end), hash);
}

// Returns 'valid', 'invalid', or 'unsupported' if the browser lacks ML-DSA.
export async function verifyMlDsa44(publicKey, signature, message) {
  try {
    const key = await crypto.subtle.importKey('raw-public', publicKey, { name: 'ML-DSA-44' }, false, ['verify']);
    return (await crypto.subtle.verify({ name: 'ML-DSA-44' }, key, signature, message)) ? 'valid' : 'invalid';
  } catch (e) {
    return e.name === 'NotSupportedError' ? 'unsupported' : 'invalid';
  }
}

// If the certificate represents a Merkle Tree CA with an ML-DSA-44 cosigner
// key (Section 5.5), returns that key in the same shape as a parsed vkey.
export function caKey(doc) {
  const { subject, key } = doc.info;
  if (!subject.taid || key.oid !== ML_DSA_44) return null;
  return { name: oidName(subject.taid), type: 6, key: key.bytes, source: 'CA certificate' };
}

// Section 7.2: rebuilds the log entry, evaluates the inclusion proof, and
// checks each cosignature against `keys` ([{ name, type, key }]).
export async function verifyCert(doc, keys) {
  const { proof, info } = doc;
  if (!info.issuer.taid) throw new Error('issuer is not a trust anchor ID');
  const logNumber = info.serial >> 48n;
  const index = info.serial & 0xffffffffffffn;
  const origin = `${oidName(info.issuer.taid)}.0.${logNumber}`;
  const entry = await certEntry(doc);
  const entryHash = await leafHash(entry);
  const result = { logNumber, index, origin, entry, entryHash, sigs: [] };
  try {
    result.subtreeHash = await evalInclusionProof(index, proof.start, proof.end, entryHash, proof.hashes);
  } catch (e) {
    result.error = e.message;
    return result;
  }
  for (const { taid, sig } of proof.sigs) {
    const name = oidName(taid);
    const message = cosignedSubtree(name, 0, origin, proof.start, proof.end, result.subtreeHash);
    let status = 'unknown key';
    for (const k of keys.filter((k) => k.name === name && k.type === 6)) {
      status = await verifyMlDsa44(k.key, sig, message);
      if (status === 'valid') break;
    }
    result.sigs.push({ name, status });
  }
  return result;
}
