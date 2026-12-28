import { eq, hex, sha256, unb64, unhex } from './bytes.js';
import { checkpointDoc } from './checkpoint.js';
import { cosignerInfo, load, pemBlocks } from './config.js';
import { isoTime, raw } from './der.js';
import { caKey, leafHash, parseCert, parseEntry, parseTbsEntry, verifyCert } from './mtcert.js';
import { oidLabel } from './oids.js';
import { certText } from './text.js';
import { TILE_WIDTH, fetchCheckpoint, fetchEntries, fetchLeafHash, get, logNumber, mirrorPath, parseLandmarks, tilePath, verifyCheckpoint } from './tlog.js';
import { errorView, h, later, status, summary, viewer } from './viewer.js';

const main = document.getElementById('main');
const CONFIG_KEY = 'mtcview.config';
const INPUT_KEY = 'mtcview.input';
const CHECKPOINT_INPUT_KEY = 'mtcview.checkpoint';
let defaultConfig = '';
let state;

const entryLink = (url, index) => `#log=${encodeURIComponent(url)}&entry=${index}`;
const checkpointLink = (url) => `#checkpoint=${encodeURIComponent(url)}`;
const logLink = (url, page) => `#log=${encodeURIComponent(url)}${page == null ? '' : `&page=${page}`}`;
const configText = () => localStorage.getItem(CONFIG_KEY) ?? defaultConfig;
const errorBox = (errors) => (errors.length ? h('div', { class: 'bad' }, errors.map((e) => h('div', {}, e))) : null);

// A cosigner's name, with who it is when the cosigners list says.
function cosignerName(dir, name) {
  const c = cosignerInfo(dir, name);
  return c ? [`${name} `, h('span', { class: 'dim', title: c.url }, `${c.name} (${c.kind}, ${c.url}) `)] : `${name} `;
}

// ---- Summaries -----------------------------------------------------------

function extensionLines(info, name) {
  return info.extensions.find((e) => e.name === name)?.lines;
}

function commonSections(info) {
  const expired = info.notAfter < new Date();
  return {
    subject: { title: 'Subject', rows: [
      ['Name', info.subject.text || '(empty)'],
      ...(extensionLines(info, 'subjectAltName') ? [['Alternative names', extensionLines(info, 'subjectAltName')]] : []),
    ] },
    issuer: { title: 'Issuer', rows: [
      ['Name', info.issuer.text],
      ...(info.issuer.taid ? [['CA ID', info.issuer.taid]] : []),
      ...(extensionLines(info, 'issuerAltName') ? [['Alternative name', extensionLines(info, 'issuerAltName')]] : []),
    ] },
    validity: { title: 'Validity', rows: [
      ['Not before', isoTime(info.notBefore)],
      ['Not after', [isoTime(info.notAfter) + (expired ? ' (expired)' : '')]],
    ] },
    extensions: { title: 'Extensions', rows: info.extensions.map((e) => [e.name + (e.critical ? ' (critical)' : ''), e.lines]) },
  };
}

// Looks for the certificate's entry in the configured logs and compares it.
async function findLogEntry(v) {
  const logs = await state.locate(v.origin);
  if (!logs.length) return h('span', { class: 'unk' }, 'log not found in the configured sources');
  const index = Number(v.index);
  return Promise.all(logs.map(async (log) => {
    const link = h('a', { href: entryLink(log.url, index), title: log.url }, `${log.name || log.url} entry ${index}`);
    try {
      const { size } = log.checkpoint;
      if (index >= size) return h('div', {}, link, ' ', status(`not yet in checkpoint of size ${size}`));
      const entries = await fetchEntries(log.url, log.checkpoint, Math.floor(index / TILE_WIDTH));
      return h('div', {}, link, ' ', status(eq(entries[index % TILE_WIDTH], v.entry) ? 'matches' : 'differs'));
    } catch (e) {
      if (e.retryAt) throw e;
      return h('div', {}, link, ' ', status(`error: ${e.message}`));
    }
  }));
}

async function certSections(doc, extraKeys) {
  const { info } = doc;
  const c = commonSections(info);
  const sections = [c.subject, c.issuer, c.validity,
    { title: 'Public key', rows: [
      ['Algorithm', `${info.key.desc} (${info.key.bytes.length} bytes)`],
      ['SPKI SHA-256', hex(await sha256(raw(info.f.subjectPublicKeyInfo)))],
    ] },
    { title: 'Certificate', rows: [
      ['Serial number', `0x${info.serial.toString(16)}`],
      ['Version', String(info.version)],
      ['Signature algorithm', oidLabel(info.sigAlg)],
      ['SHA-256 fingerprint', hex(await sha256(doc.buf))],
    ] }];

  if (doc.proofError) {
    sections.push({ title: 'Merkle Tree proof', rows: [['Error', status(`error: ${doc.proofError}`)]] });
  } else if (doc.proof) {
    const { proof } = doc;
    const rows = [];
    try {
      const dir = await state.keys;
      const v = await verifyCert(doc, [...extraKeys, ...dir.keys]);
      rows.push(
        ['Log', `${v.origin} (log number ${v.logNumber})`],
        ['Index', String(v.index)],
        ['Subtree', `[${proof.start}, ${proof.end})`],
        ['Inclusion proof', `${proof.hashes.length} hashes`],
        ['Entry hash', hex(v.entryHash)],
        ['Subtree hash', v.subtreeHash ? hex(v.subtreeHash) : status(`error: ${v.error}`)],
        ['Cosignatures', v.sigs.length
          ? v.sigs.map((s) => h('div', {}, cosignerName(dir, s.name), status(s.status)))
          : 'none (landmark-relative: needs a trusted subtree)'],
        ['Log entry', later(() => findLogEntry(v))],
      );
    } catch (e) {
      rows.push(['Error', status(`error: ${e.message}`)]);
    }
    sections.push({ title: 'Merkle Tree proof', rows });
  } else {
    sections.push({ title: 'Signature', rows: [['Status', h('span', { class: 'unk' }, 'not verified')]] });
  }
  sections.push(c.extensions);
  return sections;
}

function entrySections(doc, log) {
  const sections = [];
  if (log) sections.push(log);
  if (doc.info) {
    const c = commonSections(doc.info);
    sections.push(c.subject, c.issuer, c.validity,
      { title: 'Public key', rows: [['Algorithm', doc.info.key.desc], ['SPKI hash', hex(doc.info.keyHash)]] },
      c.extensions);
  }
  return sections;
}

// ---- Certificate page ----------------------------------------------------

function decodeInput(text) {
  let blocks = pemBlocks(text);
  if (!blocks.length) {
    const t = text.replace(/\s+/g, '');
    if (!t) return [];
    blocks = [{ label: 'CERTIFICATE', der: /^[0-9a-f]+$/i.test(t) ? unhex(t) : unb64(t) }];
  }
  return blocks.map(({ label, der }) => (label === 'TBS CERTIFICATE LOG ENTRY' ? parseTbsEntry(der) : parseCert(der)));
}

const docTitle = (doc) => extensionLines(doc.info, 'subjectAltName')?.join(', ') || doc.info.subject.text || '(empty subject)';

function certPage() {
  const out = h('div');
  const input = h('textarea', { rows: 6, spellcheck: 'false',
    placeholder: 'Paste a certificate, a chain, or a TBS CERTIFICATE LOG ENTRY: PEM, base64 or hex' });
  input.value = sessionStorage.getItem(INPUT_KEY) ?? '';

  async function show(docs, i) {
    const doc = docs[i];
    const extraKeys = docs.map((d) => d.kind === 'cert' && caKey(d)).filter(Boolean);
    const sections = doc.kind === 'cert' ? await certSections(doc, extraKeys) : entrySections(doc);
    out.replaceChildren(h('div', {},
      docs.length > 1 ? h('div', { class: 'bar' }, docs.map((d, j) =>
        h('button', { disabled: j === i, onclick: () => show(docs, j) }, `${j + 1}: ${docTitle(d)}`))) : null,
      h('h1', {}, docTitle(doc)),
      viewer(doc, sections, doc.kind === 'cert' ? () => certText(doc) : null)));
  }

  async function view() {
    sessionStorage.setItem(INPUT_KEY, input.value);
    try {
      const docs = decodeInput(input.value);
      if (docs.length) await show(docs, 0); else out.replaceChildren();
    } catch (e) {
      out.replaceChildren(h('p', { class: 'bad' }, `Could not parse: ${e.message}`));
    }
  }

  async function open(e) {
    const b = new Uint8Array(await e.target.files[0].arrayBuffer());
    input.value = b[0] === 0x30 ? hex(b) : new TextDecoder().decode(b);
    view();
  }

  if (input.value) view();
  return h('div', {}, input,
    h('div', { class: 'bar' },
      h('button', { onclick: view }, 'View'),
      h('input', { type: 'file', onchange: open })),
    out);
}

// ---- Checkpoint page -----------------------------------------------------

// Where else the checkpoint's log is served, and how this checkpoint compares
// with what each place serves now.
async function checkpointLogs(cp) {
  const logs = await state.locate(cp.origin);
  if (!logs.length) return h('span', { class: 'unk' }, 'log not found in the configured sources');
  return logs.map((log) => {
    const now = log.checkpoint;
    const same = now.size === cp.size;
    const note = same ? status(eq(now.hash, cp.hash) ? 'matches: same tree size and root hash' : 'differs: same tree size, different root hash')
      : h('span', { class: 'unk' }, now.size > cp.size ? `now at tree size ${now.size} (${now.size - cp.size} ahead)` : `at tree size ${now.size} (${cp.size - now.size} behind)`);
    return h('div', {}, h('a', { href: logLink(log.url), title: log.url }, log.name || log.url), ' ',
      h('a', { href: checkpointLink(log.url) }, 'checkpoint'), ' ', note);
  });
}

// A section per signature line: what it holds, and when the keys have
// loaded, who signed and whether it verifies.
function signatureSections(doc) {
  let checked;
  const check = () => (checked ??= state.keys.then(async (dir) => ({ dir, results: await verifyCheckpoint(doc.cp, dir.keys) })));
  return doc.sigs.map((sig, i) => ({ title: `Signature ${i + 1}`, rows: [
    ['Key name', sig.name],
    ['Signer', later(() => check().then(({ dir }) => {
      const c = cosignerInfo(dir, sig.name);
      return c ? `${c.name} (${c.kind}, ${c.url})` : h('span', { class: 'unk' }, 'not on the cosigners list');
    }))],
    ['Status', later(() => check().then(({ results }) => status(results[i].status)))],
    ['Key ID', sig.id],
    ['Type', sig.kind],
    ...(sig.timestamp == null ? [] : [['Timestamp', `${sig.timestamp}${sig.timestamp ? ` (${isoTime(new Date(sig.timestamp * 1000))})` : ' (none)'}`]]),
    ['Signature', h('details', {}, h('summary', {}, `${sig.signature.length} bytes`), hex(sig.signature))],
  ] }));
}

function checkpointSections(doc, source) {
  const { cp } = doc;
  const lines = cp.body.trimEnd().split('\n');
  return [
    { title: 'Checkpoint', rows: [
      ...(source ? [['Fetched from', h('a', { href: `${source}/checkpoint` }, `${source}/checkpoint`)]] : []),
      ['Origin', cp.origin],
      ['Tree size', String(cp.size)],
      ['Root hash', [lines[2], h('span', { class: 'unk' }, `hex ${hex(cp.hash)}`)]],
      ...cp.extensions.map((e, i) => [`Extension line ${i + 1}`, e]),
      ['Signed text', `${new TextEncoder().encode(cp.body).length} bytes, ${lines.length} lines`],
      ['Signature lines', String(doc.sigs.length)],
      ...doc.junk.map((line) => ['Not a signature', status(`error: ${line.slice(0, 80)}`)]),
    ] },
    ...signatureSections(doc),
    { title: 'Log', rows: [['Served by', later(() => checkpointLogs(cp))]] },
  ];
}

// Shows a pasted checkpoint, or with `source` (a log's prefix URL) the one
// that log serves now, which can then be edited like a pasted one.
async function checkpointPage(source) {
  const out = h('div');
  const input = h('textarea', { rows: 6, spellcheck: 'false', placeholder: 'Paste a checkpoint: origin, tree size, root hash, a blank line, and signature lines' });
  input.value = source ? await get(`${source}/checkpoint`, 'text') : sessionStorage.getItem(CHECKPOINT_INPUT_KEY) ?? '';
  let from = source;

  function view(save) {
    if (save) {
      sessionStorage.setItem(CHECKPOINT_INPUT_KEY, input.value);
      from = null; // an edited checkpoint is no longer the one fetched
    }
    if (!input.value.trim()) { out.replaceChildren(); return; }
    try {
      const doc = checkpointDoc(input.value);
      out.replaceChildren(h('h1', {}, `${doc.cp.origin} at tree size ${doc.cp.size}`), summary(checkpointSections(doc, from)));
    } catch (e) {
      out.replaceChildren(h('p', { class: 'bad' }, `Could not parse: ${e.message}`));
    }
  }

  view(false);
  return h('div', {}, input, h('div', { class: 'bar' }, h('button', { onclick: () => view(true) }, 'View')), out);
}

// ---- Log pages -----------------------------------------------------------

// A checkpoint as a table cell: its tree size, linked to the log, coloured by
// whether its signatures verify. `ahead` is the issuer's tree size, if known.
function sizeCell(url, cp, keys, ahead) {
  const link = h('a', { href: logLink(url) }, String(cp.size));
  verifyCheckpoint(cp, keys).then((sigs) => {
    link.className = sigs.some((s) => s.status === 'invalid') ? 'bad' : sigs.some((s) => s.status === 'valid') ? 'ok' : '';
    link.title = sigs.map((s) => `${s.name}: ${s.status}`).join('\n');
  });
  return ahead > cp.size ? [link, h('span', { class: 'unk' }, ` −${ahead - cp.size}`)] : link;
}

const failedCell = (e) => h('span', { class: 'bad', title: e.message }, e.status ? String(e.status) : '×');

// A mirror's copy of a log: { url, checkpoint }, { error }, or null if absent.
async function mirrorCopy(mirror, row) {
  const url = `${mirror.url}/${await mirrorPath(row.origin)}`;
  try {
    return { url, checkpoint: await fetchCheckpoint(url) };
  } catch (error) {
    return error.status === 404 ? null : { error };
  }
}

// A mirror's copy of every row's log. If the first request cannot reach the
// mirror at all (as opposed to an HTTP error), the rest are not sent.
async function mirrorCopies(mirror, rows) {
  if (!rows.length) return [];
  const first = await mirrorCopy(mirror, rows[0]);
  if (first?.error && !first.error.status) return rows.map(() => first);
  return [first, ...await Promise.all(rows.slice(1).map((r) => mirrorCopy(mirror, r)))];
}

// The last Logs page shown, kept so the next visit can draw at once:
// { rows: [{ origin, name, url, size }], mirrors: [{ url, name, cells: { origin: { url, size } } }] }
const LOGS_KEY = 'mtcview.logs';

function savedLogs() {
  try {
    return JSON.parse(localStorage.getItem(LOGS_KEY)) ?? { rows: [], mirrors: [] };
  } catch {
    return { rows: [], mirrors: [] };
  }
}

// One row per log, with the issuer's own copy and then a column per mirror.
// What was shown last time is drawn first, greyed out, and replaced as the
// issuers and then each mirror answer. Mirrors that turn out to have no log
// at all are listed underneath instead of getting a column.
function logsPage() {
  const box = h('div');
  const saved = savedLogs();
  // rows: [{ origin, name, url, size, checkpoint, error, stale }]
  // mirrors: [{ url, name, stale, cells: { origin: { url, size, checkpoint, error } } }]
  const model = {
    rows: saved.rows.map((r) => ({ ...r, stale: true })),
    mirrors: saved.mirrors.map((m) => ({ ...m, stale: true })),
    errors: [],
    keys: [],
  };
  const retry = () => { state.resetLogs(); render(); };

  const cell = (c, stale, ahead) => {
    if (c?.checkpoint) return sizeCell(c.url, c.checkpoint, model.keys, ahead);
    if (c?.size != null) return h('a', { href: logLink(c.url) }, String(c.size));
    return c?.error && !stale ? failedCell(c.error) : '';
  };
  const td = (stale, ...kids) => h('td', { class: stale ? 'stale' : null }, kids);
  // Marks a value whose request is still outstanding.
  const spinner = (stale) => (stale ? h('span', { class: 'spin', 'aria-hidden': 'true' }) : null);

  function draw() {
    const { rows, mirrors, errors } = model;
    const has = (m) => Object.values(m.cells ?? {}).some((c) => c.size != null);
    const shown = mirrors.filter(has);
    const empty = mirrors.filter((m) => !m.stale && !has(m));
    const waiting = mirrors.filter((m) => m.stale).map((m) => m.name);
    // Retry discovery once the last rate limit has passed.
    const last = errors.reduce((a, e) => ((e.retryAt ?? 0) > (a?.retryAt ?? 0) ? e : a), null);
    box.replaceChildren(h('div', {},
      errorBox(state.errors),
      errors.map((e) => h('div', {}, errorView(e, e === last ? retry : null))),
      h('table', { class: 'list matrix' },
        h('tr', {}, h('th', {}, 'Log'), h('th', {}, 'Issuer'),
          shown.map((m) => h('th', { class: `mirror${m.stale ? ' stale' : ''}`, title: m.url }, m.name))),
        rows.map((r) => h('tr', {},
          td(r.stale, r.size != null ? h('a', { href: logLink(r.url) }, r.origin) : r.origin,
            r.name ? h('div', { class: 'unk' }, r.name) : null,
            r.url ? h('div', { class: 'unk' }, r.url) : null),
          td(r.stale, cell(r, r.stale), spinner(r.stale)),
          shown.map((m) => td(m.stale, cell(m.cells[r.origin], m.stale, r.checkpoint?.size), spinner(m.stale)))))),
      model.loaded && !rows.length ? h('p', { class: 'unk' }, 'No logs found.') : null,
      waiting.length || !model.loaded ? h('p', { class: 'unk' }, `Waiting for ${model.loaded ? waiting.join(', ') : 'issuers'}…`) : null,
      empty.length ? [
        h('h2', {}, 'Mirrors with no logs'),
        h('table', { class: 'list matrix' }, empty.map((m) => h('tr', {}, h('td', {}, m.name), h('td', {}, m.url),
          h('td', {}, Object.values(m.cells).find((c) => c.error)?.error.message.replace(/^\S+: /, '') ?? '')))),
      ] : null));
  }

  function save() {
    const cells = (m) => Object.fromEntries(Object.entries(m.cells ?? {}).filter(([, c]) => c.size != null).map(([o, c]) => [o, { url: c.url, size: c.size }]));
    try {
      localStorage.setItem(LOGS_KEY, JSON.stringify({
        rows: model.rows.map(({ origin, name, url, size }) => ({ origin, name, url, size })),
        mirrors: model.mirrors.map((m) => ({ url: m.url, name: m.name, cells: cells(m) })),
      }));
    } catch {
      // no storage: the next visit just starts empty
    }
  }

  (async () => {
    const { rows, errors } = await state.logs;
    const { keys, mirrors } = await state.keys;
    Object.assign(model, { keys, errors, loaded: true });
    model.rows = rows.map((r) => ({ ...r, size: r.checkpoint?.size }));
    // Keep each mirror's saved column until that mirror answers.
    model.mirrors = mirrors.map((m) => ({ url: m.url, name: m.name, stale: true, cells: saved.mirrors.find((x) => x.url === m.url)?.cells ?? {} }));
    draw();
    save();
    mirrors.forEach(async (mirror, i) => {
      const copies = await mirrorCopies(mirror, rows);
      const cells = {};
      rows.forEach((r, j) => { if (copies[j]) cells[r.origin] = { ...copies[j], size: copies[j].checkpoint?.size }; });
      model.mirrors[i] = { url: mirror.url, name: mirror.name, stale: false, cells };
      draw();
      save();
    });
  })().catch((e) => box.replaceChildren(errorView(e, retry)));

  draw();
  return box;
}

const signatureLines = (dir, sigs) => sigs.map((s) =>
  h('div', {}, cosignerName(dir, s.name), status(s.status), s.time ? h('span', { class: 'unk' }, ` ${isoTime(s.time)}`) : null));

function entryRow(url, index, bytes) {
  let cells;
  try {
    const { info, typeName } = parseEntry(bytes);
    cells = info
      ? [typeName, extensionLines(info, 'subjectAltName')?.join(', ') || info.subject.text, isoTime(info.notBefore), isoTime(info.notAfter)]
      : [typeName, '', '', ''];
  } catch (e) {
    cells = [h('span', { class: 'bad' }, e.message), '', '', ''];
  }
  return h('tr', {}, h('td', {}, h('a', { href: entryLink(url, index) }, String(index))), cells.map((c) => h('td', {}, c)));
}

async function logPage(url, params) {
  const cp = await fetchCheckpoint(url);
  const dir = await state.keys;
  const { keys } = dir;
  const pages = Math.ceil(cp.size / TILE_WIDTH);
  const page = Math.min(Number(params.get('page') ?? pages - 1), pages - 1);

  const landmarks = () => get(`${url}/landmarks`, 'text').then((t) => {
    const lm = parseLandmarks(t);
    const table = h('table', {}, lm.map((l) => h('tr', {}, h('td', {}, `#${l.number}`), h('td', {}, `tree size ${l.size}`),
      h('td', {}, l.size ? `expires ${isoTime(l.expiry)}${l.expiry < new Date() ? ' (expired)' : ''}` : ''))));
    if (lm.length <= 2) return table;
    const brief = (l) => `#${l.number} (tree size ${l.size})`;
    return h('details', {}, h('summary', {}, `${brief(lm[0])} to ${brief(lm.at(-1))}, ${lm.length - 2} in between`), table);
  }, (e) => {
    if (e.retryAt) throw e;
    return h('span', { class: 'unk' }, 'none published');
  });

  const entries = cp.size === 0 ? h('p', { class: 'unk' }, 'The log is empty.')
    : later(() => fetchEntries(url, cp, page).then((list) => h('table', { class: 'list' },
      h('tr', {}, ['Index', 'Type', 'Names', 'Not before', 'Not after'].map((t) => h('th', {}, t))),
      list.map((b, i) => entryRow(url, page * TILE_WIDTH + i, b)))));

  const goto = h('input', { type: 'number', min: 0, max: cp.size - 1, placeholder: 'index' });
  const tileUrl = cp.size === 0 ? null : `${url}/${tilePath('entries', page, cp.size)}`;
  return h('div', {},
    h('h1', {}, cp.origin),
    h('table', { class: 'kv' },
      h('tr', {}, h('th', {}, 'URL'), h('td', {}, url)),
      h('tr', {}, h('th', {}, 'Tree size'), h('td', {}, String(cp.size), ' ', h('a', { href: checkpointLink(url) }, 'view checkpoint'))),
      h('tr', {}, h('th', {}, 'Root hash'), h('td', {}, hex(cp.hash))),
      h('tr', {}, h('th', {}, 'Signatures'), h('td', {}, later(() => verifyCheckpoint(cp, keys).then((sigs) => signatureLines(dir, sigs))))),
      h('tr', {}, h('th', {}, 'Landmarks'), h('td', {}, later(landmarks)))),
    h('h2', {}, 'Entries'),
    tileUrl ? h('div', { class: 'bar' }, h('span', { class: 'dim' }, 'Tile'), h('a', { class: 'mono', href: tileUrl }, tileUrl)) : null,
    h('div', { class: 'bar' },
      page > 0 ? h('a', { href: logLink(url, page - 1) }, '‹ older') : null,
      h('span', {}, `${page * TILE_WIDTH}–${Math.min(cp.size, (page + 1) * TILE_WIDTH) - 1} of ${cp.size}`),
      page < pages - 1 ? h('a', { href: logLink(url, page + 1) }, 'newer ›') : null),
    h('form', { class: 'bar', onsubmit: (e) => { e.preventDefault(); if (goto.value) location.hash = entryLink(url, goto.value); } },
      goto, h('button', {}, 'Go to entry')),
    entries);
}

async function entryPage(url, index) {
  const cp = await fetchCheckpoint(url);
  if (!(index >= 0 && index < cp.size)) throw new Error(`entry ${index} is not in the log (tree size ${cp.size})`);
  const bytes = (await fetchEntries(url, cp, Math.floor(index / TILE_WIDTH)))[index % TILE_WIDTH];
  const doc = parseEntry(bytes);
  const hash = await leafHash(bytes);
  const n = logNumber(cp.origin);
  const log = { title: 'Log entry', rows: [
    ['Log', h('a', { href: logLink(url, Math.floor(index / TILE_WIDTH)) }, cp.origin)],
    ['Index', String(index)],
    ['Type', `${doc.typeName} (${doc.type})`],
    ...(n != null && doc.type === 1 ? [['Certificate serial', `0x${((n << 48n) | BigInt(index)).toString(16)}`]] : []),
    ['Leaf hash', [hex(hash), later(() => fetchLeafHash(url, cp, index).then((t) =>
      status(eq(t, hash) ? 'matches the level 0 tile' : 'differs from the level 0 tile')))]],
  ] };
  return h('div', {},
    h('div', { class: 'bar' },
      index > 0 ? h('a', { href: entryLink(url, index - 1) }, '‹ previous') : null,
      index < cp.size - 1 ? h('a', { href: entryLink(url, index + 1) }, 'next ›') : null),
    h('h1', {}, `${cp.origin} entry ${index}`),
    viewer(doc, entrySections(doc, log)));
}

// ---- Settings ------------------------------------------------------------

async function settingsPage() {
  const input = h('textarea', { rows: 16, spellcheck: 'false', wrap: 'off' });
  input.value = configText();
  const apply = (text) => {
    if (text == null) localStorage.removeItem(CONFIG_KEY); else localStorage.setItem(CONFIG_KEY, text);
    state = load(configText(), location.href);
    render();
  };
  const { keys } = await state.keys;
  return h('div', {},
    h('p', {}, 'One item per line: ', h('code', {}, 'cosigners <url>'), ', ', h('code', {}, 'cosignerkeys <url>'), ', ', h('code', {}, 'loglist <url>'), ', ', h('code', {}, 'cosigner <vkey>'), ', ',
      h('code', {}, 'cacert <url>'), ', ', h('code', {}, 'ca <url>'), ', ', h('code', {}, 'log <url>'), ', ',
      h('code', {}, 'mirror <url>'), ', ', h('code', {}, 'home logs'), '. Log list lines may be pasted directly. Saved in this browser.'),
    input,
    h('div', { class: 'bar' },
      h('button', { onclick: () => apply(input.value) }, 'Save'),
      h('button', { onclick: () => apply(null) }, 'Reset to default')),
    errorBox(state.errors),
    h('h2', {}, `Keys (${keys.length})`),
    h('table', { class: 'list' },
      h('tr', {}, ['Name', 'Key ID', 'Type', 'Log origin', 'Source', 'Cosigners list'].map((t) => h('th', {}, t))),
      keys.map((k) => h('tr', {}, [k.name, k.id ?? '', { 1: 'Ed25519', 4: 'Ed25519 cosignature', 6: 'ML-DSA-44' }[k.type] ?? String(k.type),
        k.origin ?? '', k.source ?? '', k.listed ? status(k.listed === 'matches' ? 'matches key hash' : 'differs from key hash') : ''].map((c) => h('td', {}, c))))));
}

// ---- Routing -------------------------------------------------------------

let generation = 0;
async function render() {
  const mine = ++generation;
  const p = new URLSearchParams(location.hash.slice(1));
  main.replaceChildren(h('p', { class: 'unk' }, 'Loading…'));
  let page;
  try {
    if (p.has('log')) page = p.has('entry') ? await entryPage(p.get('log'), Number(p.get('entry'))) : await logPage(p.get('log'), p);
    else if (p.has('logs') || (!location.hash.slice(1) && state.cfg.home === 'logs')) page = logsPage();
    else if (p.has('settings')) page = await settingsPage();
    else if (p.has('checkpoint')) page = await checkpointPage(p.get('checkpoint') || null);
    else page = certPage();
  } catch (e) {
    page = h('p', {}, errorView(e, render));
  }
  if (mine === generation) main.replaceChildren(page);
}

async function start() {
  defaultConfig = document.getElementById('default-config').textContent.trim();
  for (const link of document.querySelectorAll('link[rel="mtcview-config"]')) {
    defaultConfig += `\n${await get(link.href, 'text').catch(() => '')}`;
  }
  state = load(configText(), location.href);
  window.addEventListener('hashchange', render);
  render();
}

start();
