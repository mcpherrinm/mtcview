// A small persistent cache for immutable log data, in localStorage. Entries
// are stored as "<time written>:<base64>" and the oldest are dropped to stay
// within the budget. Does nothing where localStorage is unavailable.
import { b64, unb64 } from './bytes.js';

const PREFIX = 'mtcview.tile ';
const BUDGET = 2_000_000; // characters stored, about 1.5 MB of data

export function read(key) {
  try {
    const v = localStorage.getItem(PREFIX + key);
    return v ? unb64(v.slice(v.indexOf(':') + 1)) : null;
  } catch {
    return null;
  }
}

export function write(key, bytes) {
  try {
    const value = `${Date.now()}:${b64(bytes)}`;
    if (value.length > BUDGET / 2) return;
    const others = [];
    let total = value.length;
    for (let i = 0; i < localStorage.length; i++) {
      const k = localStorage.key(i);
      if (!k.startsWith(PREFIX) || k === PREFIX + key) continue;
      const v = localStorage.getItem(k);
      others.push({ k, time: parseInt(v, 10), size: v.length });
      total += v.length;
    }
    others.sort((a, b) => a.time - b.time);
    while (total > BUDGET) {
      const oldest = others.shift();
      localStorage.removeItem(oldest.k);
      total -= oldest.size;
    }
    localStorage.setItem(PREFIX + key, value);
  } catch {
    // no storage, or over quota: carry on without it
  }
}
