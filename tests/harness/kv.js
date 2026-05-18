// KV fixture binding.
// Implements: get(key, type?), put(key, value, opts?), delete(key), list(opts?)

export function createKV(initial = {}) {
  const store = new Map(Object.entries(initial));
  return {
    async get(key, type) {
      const v = store.get(key);
      if (v == null) return null;
      if (type === 'json') return JSON.parse(v);
      return v;
    },
    async put(key, value, _opts = {}) {
      store.set(key, typeof value === 'string' ? value : JSON.stringify(value));
    },
    async delete(key) {
      store.delete(key);
    },
    async list({ prefix = '' } = {}) {
      const keys = [];
      for (const k of store.keys()) if (k.startsWith(prefix)) keys.push({ name: k });
      return { keys, list_complete: true };
    },
    _store: store,
  };
}
