// Configuration is line-oriented text, edited on the Settings page:
//
//   loglist <url>     a witness-network.org log list: log keys and origins
//   cosigner <vkey>   a verifier key for a witness or mirror cosigner
//   cacert <url>      a PEM Merkle Tree CA certificate, for its cosigner key
//   ca <url>          a CA prefix URL; logs are at <url>/1, <url>/2, ...
//   log <url>         a single log's prefix URL
//   mirror <url>      a mirror's monitoring prefix; needs a log list
//   home logs         open the log list rather than the certificate viewer
//
// Log list lines (vkey, origin, ...) may also be given inline. URLs may be
// relative to the page, so "ca ." works when served from a CA's prefix.
import { unb64 } from './bytes.js';
import { caKey, parseCert } from './mtcert.js';
import { fetchCheckpoint, get, keyId, logNumber, mirrorPath, parseLogList, parseVkey } from './tlog.js';

export function parseConfig(text, base) {
  const cfg = { loglists: [], cacerts: [], cosigners: [], sources: [], inline: '', home: '', errors: [] };
  const url = (v) => new URL(v, base).href.replace(/\/+$/, '');
  for (const line of text.split('\n').map((l) => l.trim())) {
    if (!line || line.startsWith('#')) continue;
    const sp = line.indexOf(' ');
    const [k, v] = sp < 0 ? [line, ''] : [line.slice(0, sp), line.slice(sp + 1).trim()];
    try {
      if (k === 'loglist') cfg.loglists.push(url(v));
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

// Fetches log lists and CA certificates. Returns the known logs and all keys.
async function loadKeys(cfg, errors) {
  const known = parseLogList(cfg.inline, 'settings');
  const keys = [...cfg.cosigners];
  await Promise.all([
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
  return { known, keys: [...keys, ...known] };
}

// Finds the logs served by the configured sources. Returns
// { logs: [{ url, via, checkpoint }], errors: [Error] }.
async function discover(cfg, known) {
  const errors = [];
  const limited = (e) => { if (e.retryAt) errors.push(e); };
  const found = await Promise.all(cfg.sources.map(async ({ kind, url }) => {
    const logs = [];
    const add = async (u) => logs.push({ url: u, via: kind, checkpoint: await fetchCheckpoint(u) });
    try {
      if (kind === 'log') {
        await add(url);
      } else if (kind === 'ca') {
        for (let n = 1; ; n++) {
          try { await add(`${url}/${n}`); } catch (e) { if (n === 1) throw e; limited(e); break; }
        }
      } else {
        await Promise.all(known.map(async (k) => {
          try { await add(`${url}/${await mirrorPath(k.origin)}`); } catch (e) { limited(e); /* else not mirrored */ }
        }));
        logs.sort((a, b) => a.checkpoint.origin.localeCompare(b.checkpoint.origin, undefined, { numeric: true }));
      }
    } catch (e) {
      errors.push(e);
    }
    return logs;
  }));
  return { logs: found.flat(), errors };
}

// The configured logs that serve `origin`. Unlike discover, this fetches at
// most one checkpoint per source.
async function locate(cfg, origin) {
  const n = logNumber(origin);
  const found = await Promise.all(cfg.sources.map(async ({ kind, url }) => {
    if (kind === 'ca' && n == null) return null;
    const u = kind === 'log' ? url : kind === 'ca' ? `${url}/${n}` : `${url}/${await mirrorPath(origin)}`;
    try {
      const checkpoint = await fetchCheckpoint(u);
      return checkpoint.origin === origin ? { url: u, via: kind, checkpoint } : null;
    } catch (e) {
      if (e.retryAt) throw e;
      return null;
    }
  }));
  return found.filter(Boolean);
}

// Starts loading keys. `keys` is a promise; `logs` is a promise that starts
// discovery when first read, and again after resetLogs(); `errors` fills as
// the keys load.
export function load(text, base) {
  const cfg = parseConfig(text, base);
  const errors = [...cfg.errors];
  const keys = loadKeys(cfg, errors);
  let logs;
  return {
    cfg, errors, keys,
    get logs() { return (logs ??= keys.then(({ known }) => discover(cfg, known))); },
    resetLogs() { logs = undefined; },
    locate: (origin) => locate(cfg, origin),
  };
}
