// Minimal DER parser. Every node records its byte range in the source buffer:
//   { buf, start, hlen, end, cls, tag, constructed, type, value, children, name }
// The same node shape is used for the TLS-syntax structures in mtcert.js.
import { hex, short, text } from './bytes.js';
import { oidLabel } from './oids.js';

const UNIVERSAL = {
  1: 'BOOLEAN', 2: 'INTEGER', 3: 'BIT STRING', 4: 'OCTET STRING', 5: 'NULL', 6: 'OBJECT IDENTIFIER',
  10: 'ENUMERATED', 12: 'UTF8String', 13: 'RELATIVE-OID', 16: 'SEQUENCE', 17: 'SET',
  18: 'NumericString', 19: 'PrintableString', 20: 'TeletexString', 22: 'IA5String', 23: 'UTCTime',
  24: 'GeneralizedTime', 26: 'VisibleString', 30: 'BMPString',
};
const STRINGS = new Set([12, 18, 19, 20, 22, 26]);

export const content = (n) => n.buf.subarray(n.start + n.hlen, n.end);
export const raw = (n) => n.buf.subarray(n.start, n.end);

export function parseDer(buf, pos = 0, limit = buf.length) {
  const start = pos;
  const b0 = buf[pos++];
  const cls = b0 >> 6;
  const constructed = (b0 & 0x20) !== 0;
  let tag = b0 & 0x1f;
  if (tag === 0x1f) {
    tag = 0;
    do tag = tag * 128 + (buf[pos] & 0x7f); while (buf[pos++] & 0x80);
  }
  let len = buf[pos++];
  if (len & 0x80) {
    const n = len & 0x7f;
    if (n === 0 || n > 4) throw new Error(`DER: unsupported length at offset ${start}`);
    len = 0;
    for (let i = 0; i < n; i++) len = len * 256 + buf[pos++];
  }
  const end = pos + len;
  if (!(end <= limit)) throw new Error(`DER: element at offset ${start} is truncated`);
  const type = cls === 0 ? UNIVERSAL[tag] ?? `UNIVERSAL ${tag}`
    : cls === 2 ? `[${tag}]` : `[${cls === 1 ? 'APPLICATION' : 'PRIVATE'} ${tag}]`;
  const node = { buf, start, hlen: pos - start, end, cls, tag, constructed, type, children: [] };
  if (constructed) node.children = parseDerSeq(buf, pos, end);
  else decode(node);
  return node;
}

export function parseDerSeq(buf, pos, end) {
  const out = [];
  while (pos < end) {
    const n = parseDer(buf, pos, end);
    out.push(n);
    pos = n.end;
  }
  return out;
}

// Parse DER nested inside a primitive (OCTET STRING, or BIT STRING with skip=1).
export function expand(node, skip = 0) {
  try {
    node.children = parseDerSeq(node.buf, node.start + node.hlen + skip, node.end);
  } catch {
    node.children = [];
  }
  return node.children;
}

export function decodeOid(b, relative = false) {
  const parts = [];
  let v = 0n;
  for (const x of b) {
    v = (v << 7n) | BigInt(x & 0x7f);
    if (!(x & 0x80)) { parts.push(v); v = 0n; }
  }
  if (!relative && parts.length) {
    const first = parts.shift();
    const a = first < 80n ? first / 40n : 2n;
    parts.unshift(a, first - a * 40n);
  }
  return parts.join('.');
}

export function toBigInt(b) {
  let v = 0n;
  for (const x of b) v = (v << 8n) | BigInt(x);
  return b.length && b[0] & 0x80 ? v - (1n << BigInt(8 * b.length)) : v;
}

function time(s, yearDigits) {
  let year = s.slice(0, yearDigits);
  if (yearDigits === 2) year = (year < '50' ? '20' : '19') + year;
  const r = s.slice(yearDigits);
  return new Date(`${year}-${r.slice(0, 2)}-${r.slice(2, 4)}T${r.slice(4, 6)}:${r.slice(6, 8)}:${r.slice(8, 10) || '00'}Z`);
}

export const isoTime = (d) => d.toISOString().replace('.000Z', 'Z').replace('T', ' ');

function decode(n) {
  const c = content(n);
  if (n.cls !== 0) {
    n.value = c.length && c.every((x) => x >= 0x20 && x < 0x7f) ? text(c) : short(c);
    return;
  }
  switch (n.tag) {
    case 1: n.value = c[0] ? 'TRUE' : 'FALSE'; break;
    case 2: case 10:
      n.int = toBigInt(c);
      n.value = c.length <= 8 ? `${n.int} (0x${hex(c)})` : short(c);
      break;
    case 3: n.value = `${Math.max(0, (c.length - 1) * 8 - (c[0] ?? 0))} bits`; break;
    case 5: n.value = ''; break;
    case 6: n.oid = decodeOid(c); n.value = oidLabel(n.oid); break;
    case 13: n.value = decodeOid(c, true); break;
    case 23: case 24: n.date = time(text(c), n.tag === 23 ? 2 : 4); n.value = isoTime(n.date); break;
    case 30: n.value = new TextDecoder('utf-16be').decode(c); break;
    default: n.value = STRINGS.has(n.tag) ? text(c) : short(c);
  }
}
