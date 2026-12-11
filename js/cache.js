// A small persistent cache for immutable log data, using the Cache API.
// Entries are keyed by a synthetic URL and record their size and write time
// in headers; the oldest are dropped to stay within the budget. Does nothing
// where the Cache API is unavailable (it needs HTTPS or localhost).
const NAME = 'mtcview-tiles';
const BUDGET = 2_000_000; // bytes

const url = (key) => `https://mtcview.invalid/${encodeURIComponent(key)}`;

export async function read(key) {
  try {
    const r = await (await caches.open(NAME)).match(url(key));
    return r ? new Uint8Array(await r.arrayBuffer()) : null;
  } catch {
    return null;
  }
}

export async function write(key, bytes) {
  try {
    if (bytes.length > BUDGET / 2) return;
    const cache = await caches.open(NAME);
    const others = [];
    let total = bytes.length;
    for (const req of await cache.keys()) {
      if (req.url === url(key)) continue;
      const { headers } = await cache.match(req);
      others.push({ req, time: Number(headers.get('x-written')), size: Number(headers.get('x-size')) });
      total += others.at(-1).size;
    }
    others.sort((a, b) => a.time - b.time);
    while (total > BUDGET) {
      const oldest = others.shift();
      await cache.delete(oldest.req);
      total -= oldest.size;
    }
    await cache.put(url(key), new Response(bytes, { headers: { 'x-size': bytes.length, 'x-written': Date.now() } }));
  } catch {
    // no cache storage, or over quota: carry on without it
  }
}
