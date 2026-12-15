// Configuration is line-oriented text, edited on the Settings page:
//
//   cosigners <url>   a list of issuers and mirrors (cosigners.json format)
//   cosignerkeys <url>  PEM public keys for that list (cosigners.pem format)
//   loglist <url>     a witness-network.org log list: log keys and origins
//   cosigner <vkey>   a verifier key for a witness or mirror cosigner
//   cacert <url>      a PEM Merkle Tree CA certificate, for its cosigner key
//   ca <url>          a CA prefix URL; logs are at <url>/1, <url>/2, ...
//   log <url>         a single log's prefix URL
//   mirror <url>      a mirror's monitoring prefix
//   home logs         open the log list rather than the certificate viewer
//
// Log list lines (vkey, origin, ...) may also be given inline. URLs may be
// relative to the page, so "ca ." works when served from a CA's prefix.
import { concat, eq, hex, sha256, unb64, unhex } from './bytes.js';
import { caKey, oidName, parseCert } from './mtcert.js';
import { fetchCheckpoint, get, keyId, logNumber, mirrorPath, parseLogList, parseVkey } from './tlog.js';

export function parseConfig(text, base) {
  const cfg = { directories: [], keyfiles: [], loglists: [], cacerts: [], cosigners: [], sources: [], inline: '', home: '', errors: [] };
  const url = (v) => new URL(v, base).href.replace(/\/+$/, '');
  for (const line of text.split('\n').map((l) => l.trim())) {
    if (!line || line.startsWith('#')) continue;
    const sp = line.indexOf(' ');
    const [k, v] = sp < 0 ? [line, ''] : [line.slice(0, sp), line.slice(sp + 1).trim()];
    try {
      if (k === 'cosigners') cfg.directories.push(url(v));
      else if (k === 'cosignerkeys') cfg.keyfiles.push(url(v));
      else if (k === 'loglist') cfg.loglists.push(url(v));
      else if (k === 'cacert') cfg.cacerts.push(url(v));
      else if (k === 'cosigner') cfg.cosigners.push({ ...parseVkey(v), source: 'settings' });
      else if (k === 'ca' || k === 'log' || k === 'mirror') cfg.sources.push({ kind: k, url: url(v) });
      else if (k === 'home') cfg.home = v;
      else if (['logs/v0', 'vkey', 'origin', 'qpd', 'contact'].includes(k)) cfg.inline += `${line}\n`;
      else throw new Error('unknown keyword');
    } catch (e) {
      cfg.errors.push(`${line.slice(0, 60)}: ${e.message}`);
    }
  }
  return cfg;
}

export function pemBlocks(text) {
  const out = [];
  for (const m of text.matchAll(/-----BEGIN ([^-]+)-----([\s\S]*?)-----END \1-----/g)) {
    out.push({ label: m[1], der: unb64(m[2].replace(/\s+/g, '')) });
  }
  return out;
}

// The issuers and mirrors of a cosigners.json document, in the format of
// https://www.gstatic.com/mtcs/cosigners/v1/cosigners.json.
export function parseCosigners(doc, source) {
  const entry = (c) => ({ url: c.base_url.replace(/\/+$/, ''), id: c.base_id, name: c.friendly_name, keyHash: c.key_sha256, source });
  return {
    issuers: (doc.issuers ?? []).map((c) => ({ ...entry(c), min: c.min_log_number ?? 1 })),
    mirrors: (doc.mirrors ?? []).map(entry),
  };
}

// SHA-256 of an ML-DSA-44 key's SubjectPublicKeyInfo, as in key_sha256.
const ML_DSA_44_SPKI = unhex('30820532300b06096086480165030403110382052100');
const spkiHash = async (key) => hex(await sha256(concat(ML_DSA_44_SPKI, key)));

// The keys of a PEM file of SubjectPublicKeyInfos, in the format of
// https://www.gstatic.com/mtcs/cosigners/v1/cosigners.pem, for the `entries`
// of a cosigners list. A key belongs to the entry that gives its hash; keys
// of other algorithms, and keys that no entry lists, are left out.
export async function listedKeys(pem, entries, source) {
  const keys = [];
  for (const { label, der } of pemBlocks(pem)) {
    const n = ML_DSA_44_SPKI.length;
    if (label !== 'PUBLIC KEY' || der.length !== n + 1312 || !eq(der.subarray(0, n), ML_DSA_44_SPKI)) continue;
    const hash = hex(await sha256(der));
    for (const c of entries.filter((c) => c.id && c.keyHash === hash)) {
      const [name, key] = [oidName(c.id), der.subarray(n)];
      keys.push({ name, id: await keyId(name, 6, key), type: 6, key, source });
    }
  }
  return keys;
}

// Who signs as `name`, if a cosigners list says: { name, url, kind }.
export function cosignerInfo(dir, name) {
  for (const [kind, list] of [['issuer', dir.issuers], ['mirror', dir.mirrors]]) {
    const c = list.find((c) => c.id && oidName(c.id) === name);
    if (c) return { name: c.name, url: c.url, kind };
  }
  return null;
}

// Fetches everything that says who exists: cosigners lists, log lists and CA
// certificates. Returns { issuers, mirrors, logs, known, keys }, where known
// is the log list entries and keys is every verification key.
async function loadDirectory(cfg, errors) {
  const known = parseLogList(cfg.inline, 'settings');
  const keys = [...cfg.cosigners];
  const listed = { issuers: [], mirrors: [] };
  const keyfiles = [];
  await Promise.all([
    ...cfg.directories.map(async (u) => {
      try {
        const d = parseCosigners(JSON.parse(await get(u, 'text')), u);
        listed.issuers.push(...d.issuers);
        listed.mirrors.push(...d.mirrors);
      } catch (e) { errors.push(e.message); }
    }),
    ...cfg.keyfiles.map(async (u) => {
      try { keyfiles.push([await get(u, 'text'), u]); } catch (e) { errors.push(e.message); }
    }),
    ...cfg.loglists.map(async (u) => {
      try { known.push(...parseLogList(await get(u, 'text'), u)); } catch (e) { errors.push(e.message); }
    }),
    ...cfg.cacerts.map(async (u) => {
      try {
        for (const { der } of pemBlocks(await get(u, 'text'))) {
          const k = caKey(parseCert(der));
          if (k) keys.push({ ...k, id: await keyId(k.name, k.type, k.key), source: u });
        }
      } catch (e) { errors.push(`${u}: ${e.message}`); }
    }),
  ]);

  // Keys the settings give directly come first; a key file adds the rest.
  for (const [pem, u] of keyfiles) {
    for (const k of await listedKeys(pem, [...listed.issuers, ...listed.mirrors], u)) {
      if (!keys.some((x) => x.name === k.name && x.type === 6 && eq(x.key, k.key))) keys.push(k);
    }
  }
  // Listed entries first, then any from the settings that are not listed.
  const merge = (list, kind) => {
    for (const { url } of cfg.sources.filter((s) => s.kind === kind)) {
      if (!list.some((x) => x.url === url)) list.push({ url, name: new URL(url).host, source: 'settings' });
    }
    return list;
  };
  const dir = {
    issuers: merge(listed.issuers, 'ca'),
    mirrors: merge(listed.mirrors, 'mirror'),
    logs: cfg.sources.filter((s) => s.kind === 'log'),
    known,
    keys: [...keys, ...known],
  };

  // Compare each key with the hash the cosigners list gives for its owner.
  const hashes = new Map([...dir.issuers, ...dir.mirrors].filter((c) => c.id).map((c) => [oidName(c.id), c.keyHash]));
  for (const k of dir.keys) {
    if (k.type === 6 && hashes.has(k.name)) k.listed = (await spkiHash(k.key)) === hashes.get(k.name) ? 'matches' : 'differs';
  }
  return dir;
}

// Finds the logs: one row per log origin, with the issuer's own copy if we
// have a URL for it. Returns { rows: [{ origin, name, url, checkpoint, error }],
// errors }. Logs known only from a log list have no url.
async function discover(dir) {
  const rows = new Map();
  const errors = [];
  const row = (origin) => rows.get(origin) ?? rows.set(origin, { origin }).get(origin);
  for (const k of dir.known) row(k.origin);
  await Promise.all([
    ...dir.issuers.map(async (ca) => {
      const first = ca.min ?? 1;
      for (let n = first; ; n++) {
        const url = `${ca.url}/${n}`;
        const name = ca.id ? `${ca.name}, log ${n}` : '';
        try {
          const checkpoint = await fetchCheckpoint(url);
          Object.assign(row(checkpoint.origin), { name, url, checkpoint });
        } catch (error) {
          // A listed issuer's first log is shown even if we cannot reach it.
          if (n === first && ca.id) Object.assign(row(`${oidName(ca.id)}.0.${n}`), { name, url, error });
          else if (n === first || error.retryAt) errors.push(error);
          break;
        }
      }
    }),
    ...dir.logs.map(async ({ url }) => {
      try {
        const checkpoint = await fetchCheckpoint(url);
        Object.assign(row(checkpoint.origin), { url, checkpoint });
      } catch (error) { errors.push(error); }
    }),
  ]);
  const sorted = [...rows.values()].sort((a, b) => a.origin.localeCompare(b.origin, undefined, { numeric: true }));
  return { rows: sorted, errors };
}

// Every configured place that serves `origin`: [{ url, name, checkpoint }].
// Fetches at most one checkpoint per issuer, log and mirror.
async function locate(dir, origin) {
  const n = logNumber(origin);
  const candidates = [
    ...dir.issuers.filter((ca) => n != null && (!ca.id || origin === `${oidName(ca.id)}.0.${n}`)).map((ca) => ({ url: `${ca.url}/${n}`, name: ca.name })),
    ...dir.logs.map(({ url }) => ({ url, name: '' })),
    ...await Promise.all(dir.mirrors.map(async (m) => ({ url: `${m.url}/${await mirrorPath(origin)}`, name: m.name }))),
  ];
  const found = await Promise.all(candidates.map(async (c) => {
    try {
      const checkpoint = await fetchCheckpoint(c.url);
      return checkpoint.origin === origin ? { ...c, checkpoint } : null;
    } catch {
      return null;
    }
  }));
  return found.filter(Boolean);
}

// Starts loading. `keys` is a promise for the directory (issuers, mirrors,
// logs, known, keys); `logs` is a promise that starts discovery when first
// read, and again after resetLogs(); `errors` fills as the directory loads.
export function load(text, base) {
  const cfg = parseConfig(text, base);
  const errors = [...cfg.errors];
  const keys = loadDirectory(cfg, errors);
  let logs;
  return {
    cfg, errors, keys,
    get logs() { return (logs ??= keys.then(discover)); },
    resetLogs() { logs = undefined; },
    locate: async (origin) => locate(await keys, origin),
  };
}
