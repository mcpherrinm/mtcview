// The document viewer: a summary tab, a structure tab with the parsed tree
// beside a hex dump (selecting in one highlights the other), and for
// certificates a plain text tab.
import { hex } from './bytes.js';

export function h(tag, attrs = {}, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k.startsWith('on')) e.addEventListener(k.slice(2), v);
    else if (v != null && v !== false) e.setAttribute(k, v);
  }
  e.append(...kids.flat(Infinity).filter((k) => k != null));
  return e;
}

// A status word, coloured by outcome.
export function status(s) {
  const cls = /^(valid|matches)/.test(s) ? 'ok' : /^(invalid|differs|error)/.test(s) ? 'bad' : 'unk';
  return h('span', { class: cls }, s);
}

// An error message. For a rate-limited request (err.retryAt is set) it counts
// down and then calls retry, unless it has been removed from the page.
export function errorView(err, retry) {
  const e = h('span', {}, status(`error: ${err.message}`));
  if (!err.retryAt || !retry) return e;
  const note = h('span', { class: 'unk' });
  e.append(' ', note);
  const said = err.retryAfter ? `Retry-After: ${err.retryAfter}.` : 'No Retry-After header visible.';
  const tick = (first) => {
    if (!first && !e.isConnected) return;
    const left = Math.ceil((err.retryAt - Date.now()) / 1000);
    if (left <= 0) { retry(); return; }
    note.textContent = `${said} Retrying in ${left} s.`;
    setTimeout(tick, 1000);
  };
  tick(true);
  return e;
}

// A placeholder that fills in when make()'s promise settles. A rate-limited
// failure calls make() again when its retry time comes.
export function later(make) {
  const slot = h('div', { class: 'unk' }, '…');
  const run = () => make().then(
    (v) => { slot.className = ''; slot.replaceChildren(...[v].flat(Infinity)); },
    (err) => { slot.className = ''; slot.replaceChildren(errorView(err, () => { slot.replaceChildren('…'); run(); })); });
  run();
  return slot;
}

// sections: [{ title, rows: [[label, value]] }]; a value is text, an element, or a list of them.
export function summary(sections) {
  return h('div', {}, sections.filter((s) => s.rows.length).map((s) => h('section', {},
    h('h2', {}, s.title),
    h('table', { class: 'kv' }, s.rows.map(([k, v]) => h('tr', {},
      h('th', {}, k),
      h('td', {}, Array.isArray(v) ? v.map((x) => h('div', {}, x)) : v)))))));
}

function structure(doc) {
  const { buf, root } = doc;
  const info = h('div', { class: 'sel-info' }, 'Select a field or a byte.');

  // Hex dump: one span per byte.
  const cells = [];
  const dump = h('div', { class: 'hex' });
  for (let o = 0; o < buf.length; o += 16) {
    const row = buf.subarray(o, o + 16);
    const bs = h('span', { class: 'bytes' });
    row.forEach((b, i) => {
      const c = h('span', { 'data-o': o + i }, hex([b]));
      cells.push(c);
      bs.append(c);
    });
    dump.append(h('div', {},
      h('span', { class: 'off' }, o.toString(16).padStart(6, '0')), bs,
      h('span', { class: 'ascii' }, Array.from(row, (b) => (b >= 0x20 && b < 0x7f ? String.fromCharCode(b) : '.')).join(''))));
  }

  // Tree: one row per node.
  const rows = new Map();
  const build = (n, depth, parent) => {
    const kids = h('div', {}, n.children.map((c) => build(c, depth + 1, n)));
    const caret = h('span', { class: 'caret' }, n.children.length ? '▾' : '');
    caret.addEventListener('click', (e) => {
      e.stopPropagation();
      kids.hidden = !kids.hidden;
      caret.textContent = kids.hidden ? '▸' : '▾';
    });
    const row = h('div', { class: 'row', style: `padding-left:${depth * 1.2}em`, onclick: () => select(n, 'tree') },
      caret, n.name ? h('span', { class: 'name' }, n.name) : null, h('span', { class: 'type' }, n.type),
      n.value ? h('span', { class: 'value' }, n.value) : null);
    rows.set(n, { row, kids, parent });
    return h('div', {}, row, kids);
  };
  const tree = h('div', { class: 'tree' }, build(root, 0, null));

  let selected = null;
  function select(n, from) {
    if (selected) {
      for (let i = selected.start; i < selected.end; i++) cells[i].className = '';
      rows.get(selected).row.classList.remove('selected');
    }
    selected = n;
    for (let i = n.start; i < n.end; i++) cells[i].className = i < n.start + n.hlen ? 'hd' : 'on';
    const r = rows.get(n);
    r.row.classList.add('selected');
    info.textContent = `${n.name ? `${n.name} · ` : ''}${n.type} · offset ${n.start} (0x${n.start.toString(16)}) · `
      + `${n.hlen ? `header ${n.hlen} + ` : ''}${n.end - n.start - n.hlen} bytes`;
    if (from === 'hex') {
      for (let p = r.parent; p; p = rows.get(p).parent) rows.get(p).kids.hidden = false;
      r.row.scrollIntoView({ block: 'nearest' });
    } else {
      cells[n.start]?.scrollIntoView({ block: 'nearest' });
    }
  }

  dump.addEventListener('click', (e) => {
    if (e.target.dataset.o == null) return;
    const o = Number(e.target.dataset.o);
    let n = root;
    for (let c; (c = n.children.find((k) => k.start <= o && o < k.end));) n = c;
    select(n, 'hex');
  });

  return h('div', {}, info, h('div', { class: 'panes' }, tree, dump));
}

// text, if given, returns the document as plain text for a "Text" tab.
export function viewer(doc, sections, text) {
  const sum = summary(sections);
  let struct = null;
  let pre = null;
  const body = h('div', {}, sum);
  const tab = (label, show) => h('button', { onclick: (e) => {
    for (const b of e.target.parentNode.children) b.classList.toggle('active', b === e.target);
    body.replaceChildren(show());
  } }, label);
  const tabs = h('div', { class: 'tabs' }, tab('Summary', () => sum), tab('Structure and bytes', () => (struct ??= structure(doc))),
    text ? tab('Text', () => (pre ??= h('pre', { class: 'text' }, text()))) : null);
  tabs.firstChild.classList.add('active');
  return h('div', {}, tabs, body);
}
