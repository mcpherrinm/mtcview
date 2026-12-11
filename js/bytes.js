export const hex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
export const unhex = (s) => Uint8Array.from(s.match(/../g) ?? [], (x) => parseInt(x, 16));
export const unb64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
export function b64(b) {
  let s = '';
  for (let i = 0; i < b.length; i += 0x8000) s += String.fromCharCode(...b.subarray(i, i + 0x8000));
  return btoa(s);
}
export const utf8 = (s) => new TextEncoder().encode(s);
export const text = (b) => new TextDecoder().decode(b);

export function concat(...parts) {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}

export const eq = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);

export async function sha256(b) {
  return new Uint8Array(await crypto.subtle.digest('SHA-256', b));
}

// Big-endian unsigned integer of n bytes (n <= 6 is exact; 8 is fine below 2^53).
export function uint(b, off, n) {
  let v = 0;
  for (let i = 0; i < n; i++) v = v * 256 + b[off + i];
  if (Number.isNaN(v)) throw new Error('truncated');
  return v;
}

export function u64(v) {
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigUint64(0, BigInt(v));
  return out;
}

// Hex of at most n bytes, for display.
export const short = (b, n = 32) => (b.length <= n ? hex(b) : `${hex(b.subarray(0, n))}… (${b.length} bytes)`);
