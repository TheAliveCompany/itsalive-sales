// R2 fixture binding.
// Implements: get(key), put(key, body, opts?), list(opts?), delete(key)
// Each createR2() returns an isolated in-memory bucket.

function asBuffer(body) {
  if (body == null) return Buffer.alloc(0);
  if (Buffer.isBuffer(body)) return body;
  if (body instanceof Uint8Array) return Buffer.from(body);
  if (typeof body === 'string') return Buffer.from(body, 'utf8');
  if (body instanceof ArrayBuffer) return Buffer.from(body);
  if (typeof body.text === 'function') {
    // ReadableStream or Response — we don't fully drain; fixture
    // callers pass strings/buffers in tests.
  }
  return Buffer.from(String(body));
}

function makeObject(key, value, httpMetadata) {
  const buf = asBuffer(value);
  return {
    key,
    size: buf.length,
    httpMetadata: httpMetadata || {},
    body: buf, // workers code reads `body` directly when responding
    async arrayBuffer() {
      return buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength);
    },
    async text() {
      return buf.toString('utf8');
    },
  };
}

export function createR2(initial = {}) {
  const store = new Map();
  for (const [k, v] of Object.entries(initial)) {
    const value = typeof v === 'object' && v && 'body' in v ? v.body : v;
    const meta = typeof v === 'object' && v && 'httpMetadata' in v ? v.httpMetadata : undefined;
    store.set(k, makeObject(k, value, meta));
  }
  return {
    async get(key) {
      return store.get(key) || null;
    },
    async put(key, body, opts = {}) {
      const obj = makeObject(key, body, opts.httpMetadata);
      store.set(key, obj);
      return { key, size: obj.size };
    },
    async delete(key) {
      store.delete(key);
    },
    async list(opts = {}) {
      const prefix = opts.prefix || '';
      const objects = [];
      for (const [k, v] of store.entries()) {
        if (k.startsWith(prefix)) objects.push({ key: k, size: v.size });
      }
      return { objects, truncated: false };
    },
    _store: store,
  };
}
