// Tiled transparency logs: checkpoints, signed notes, verifier keys, log lists,
// tiles and entry bundles (c2sp.org/tlog-tiles, tlog-checkpoint, signed-note).
import { concat, hex, sha256, uint, unb64, utf8 } from './bytes.js';
import * as store from './cache.js';
import { cosignedSubtree, verifyMlDsa44 } from './mtcert.js';

// <name>+<key id hex>+base64(type || key)
export function parseVkey(s) {
  const [name, id, ...rest] = s.trim().split('+');
  const key = rest.join('+'); // base64 may itself contain '+'
  if (!key) throw new Error(`malformed vkey: ${s.slice(0, 40)}`);
  const bytes = unb64(key);
  return { name, id, type: bytes[0], key: bytes.subarray(1) };
}

// The signed-note key ID: SHA-256(name || "\n" || type || key)[:4], in hex.
export const keyId = async (name, type, key) => hex((await sha256(concat(utf8(`${name}\n`), [type], key))).subarray(0, 4));

// witness-network.org/log-list-format. Lenient: header and qpd are ignored.
export function parseLogList(text, source) {
  const logs = [];
  for (const line of text.split('\n').map((l) => l.trim())) {
    if (!line || line.startsWith('#')) continue;
    const sp = line.indexOf(' ');
    const [k, v] = sp < 0 ? [line, ''] : [line.slice(0, sp), line.slice(sp + 1).trim()];
    if (k === 'vkey') {
      const key = parseVkey(v);
      logs.push({ ...key, origin: key.name, source });
    } else if (logs.length && (k === 'origin' || k === 'contact')) {
      logs.at(-1)[k] = v;
    }
  }
  return logs;
}

export function parseCheckpoint(text) {
  const split = text.indexOf('\n\n');
  if (split < 0) throw new Error('not a signed note');
  const body = text.slice(0, split + 1);
  const [origin, size, hash, ...extensions] = body.trimEnd().split('\n');
  const sigs = [];
  for (const line of text.slice(split + 2).split('\n')) {
    const m = line.match(/^— (\S+) (\S+)$/);
    if (!m) continue;
    const bytes = unb64(m[2]);
    sigs.push({ name: m[1], id: hex(bytes.subarray(0, 4)), sig: bytes.subarray(4) });
  }
  if (!/^\d+$/.test(size)) throw new Error('malformed checkpoint');
  return { body, origin, size: Number(size), hash: unb64(hash), extensions, sigs };
}

async function ed25519(key, sig, message) {
  try {
    const k = await crypto.subtle.importKey('raw', key, 'Ed25519', false, ['verify']);
    return (await crypto.subtle.verify('Ed25519', k, sig, message)) ? 'valid' : 'invalid';
  } catch {
    return 'invalid';
  }
}

// Checks each note signature against `keys`. Returns [{ name, id, status, time }].
export async function verifyCheckpoint(cp, keys) {
  const out = [];
  for (const { name, id, sig } of cp.sigs) {
    const key = keys.find((k) => k.name === name && k.id === id);
    const r = { name, id, status: 'unknown key' };
    const timestamp = () => {
      const t = uint(sig, 0, 8);
      if (t) r.time = new Date(t * 1000);
      return t;
    };
    if (key?.type === 6) {
      r.status = await verifyMlDsa44(key.key, sig.subarray(8), cosignedSubtree(name, timestamp(), cp.origin, 0, cp.size, cp.hash));
    } else if (key?.type === 4) {
      r.status = await ed25519(key.key, sig.subarray(8), utf8(`cosignature/v1\ntime ${timestamp()}\n${cp.body}`));
    } else if (key?.type === 1) {
      r.status = await ed25519(key.key, sig, utf8(cp.body));
    } else if (key) {
      r.status = `unsupported key type ${key.type}`;
    }
    out.push(r);
  }
  return out;
}

// Responses, including failures, are reused for a minute. A rate-limited
// (429) failure is reused until its retry time instead.
const cache = new Map();
const CACHE_MS = 60_000;
const TIMEOUT_MS = 10_000;

export function get(url, as = 'bytes') {
  const key = `${as} ${url}`;
  const hit = cache.get(key);
  if (hit && Date.now() < hit.until) return hit.promise;
  const entry = { until: Date.now() + CACHE_MS };
  entry.promise = (async () => {
    const r = await fetch(url, { signal: AbortSignal.timeout(TIMEOUT_MS) }).catch((e) => {
      throw new Error(`${url}: ${e.name === 'TimeoutError' ? `no answer in ${TIMEOUT_MS / 1000} s` : 'request failed (unreachable, or no CORS headers)'}`);
    });
    if (!r.ok) {
      // The body often says why, e.g. a rate limiter's instructions.
      const body = (await r.text().catch(() => '')).trim().slice(0, 200);
      const e = new Error(`${url}: HTTP ${r.status}${body && !body.startsWith('<') ? ` (${body})` : ''}`);
      e.status = r.status;
      if (r.status === 429) {
        // Readable cross-origin only if the server exposes the header.
        e.retryAfter = r.headers.get('retry-after');
        e.retryAt = retryTime(e.retryAfter) ?? Date.now() + CACHE_MS;
        entry.until = e.retryAt;
      }
      throw e;
    }
    return as === 'text' ? r.text() : new Uint8Array(await r.arrayBuffer());
  })();
  cache.set(key, entry);
  return entry.promise;
}

// A Retry-After value (seconds or an HTTP date) as a time in ms, or null.
export function retryTime(header, now = Date.now()) {
  if (!header) return null;
  const t = /^\d+$/.test(header.trim()) ? now + Number(header) * 1000 : Date.parse(header);
  return Number.isNaN(t) ? null : t;
}

export const fetchCheckpoint = async (prefix) => parseCheckpoint(await get(`${prefix}/checkpoint`, 'text'));

export const TILE_WIDTH = 256;

// Path of tile n at the given level ("entries" or 0..63) in a tree of `size`.
export function tilePath(level, n, size) {
  const parts = String(n).padStart(Math.ceil(String(n).length / 3) * 3, '0').match(/.{3}/g);
  const path = parts.map((p, i) => (i < parts.length - 1 ? `x${p}` : p)).join('/');
  const width = Math.floor(size / TILE_WIDTH ** (level === 'entries' ? 0 : level)) - n * TILE_WIDTH;
  return `tile/${level}/${path}${width < TILE_WIDTH ? `.p/${width}` : ''}`;
}

// Tiles and entry bundles never change, and are the same wherever a log is
// served from. They are cached by log origin and path, in memory and in
// Cache Storage, so a CA's log and a mirror of it share one copy.
const tiles = new Map();

function fetchTile(prefix, origin, path) {
  const key = `${origin} ${path}`;
  if (!tiles.has(key)) {
    tiles.set(key, (async () => {
      const stored = await store.read(key);
      if (stored) return stored;
      const b = await get(`${prefix}/${path}`);
      store.write(key, b);
      return b;
    })());
    tiles.get(key).catch(() => tiles.delete(key));
  }
  return tiles.get(key);
}

// The entries of bundle n: big-endian uint16 length-prefixed. `cp` is the
// log's checkpoint, for its origin and size.
export async function fetchEntries(prefix, cp, n) {
  const b = await fetchTile(prefix, cp.origin, tilePath('entries', n, cp.size));
  const out = [];
  for (let p = 0; p < b.length;) {
    const len = uint(b, p, 2);
    out.push(b.slice(p + 2, p + 2 + len));
    p += 2 + len;
  }
  return out;
}

// The hash of leaf `index`, read from its level 0 tile.
export async function fetchLeafHash(prefix, cp, index) {
  const b = await fetchTile(prefix, cp.origin, tilePath(0, Math.floor(index / TILE_WIDTH), cp.size));
  const o = (index % TILE_WIDTH) * 32;
  return b.subarray(o, o + 32);
}

// c2sp.org/mtc-tlog landmarks document -> [{ number, size, expiry }], newest first.
export function parseLandmarks(text) {
  const [latest, ...lines] = text.trimEnd().split('\n');
  return lines.map((l, i) => {
    const [size, expiry] = l.split(' ').map(Number);
    return { number: Number(latest) - i, size, expiry: new Date(expiry * 1000) };
  });
}

// A mirror serves each log at <prefix>/<hex sha256(origin)> (c2sp.org/tlog-mirror).
export const mirrorPath = async (origin) => hex(await sha256(utf8(origin)));

// The issuance log number from an MTC log origin (oid/1.3.6.1.4.1.<ca>.0.<n>).
export function logNumber(origin) {
  const m = origin.match(/^oid\/[\d.]+\.0\.(\d+)$/);
  return m ? BigInt(m[1]) : null;
}

