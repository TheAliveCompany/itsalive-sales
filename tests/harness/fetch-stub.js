// Provider fetch stub.
// All outbound HTTP from the worker should land here in tests. The default
// stub returns 200 OK for known providers (Resend, Cloudflare zones, Stripe)
// and 599 + a descriptive error for unknown hosts — so an unmocked call is
// loud rather than silent.

const PROVIDER_PATTERNS = [
  { name: 'resend',      match: /^https:\/\/api\.resend\.com\// },
  { name: 'cloudflare',  match: /^https:\/\/api\.cloudflare\.com\// },
  { name: 'stripe',      match: /^https:\/\/api\.stripe\.com\// },
];

function jsonResponse(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json' },
  });
}

export function createFetchStub({ handlers = {}, defaults = true } = {}) {
  const calls = [];

  async function stub(input, init = {}) {
    const url = typeof input === 'string' ? input : input.url;
    const method = (init.method || (typeof input === 'object' && input.method) || 'GET').toUpperCase();
    let body = init.body;
    if (body && typeof body !== 'string' && typeof body.text === 'function') {
      try { body = await body.text(); } catch { /* ignore */ }
    }
    calls.push({ url, method, body });

    // Exact-URL handler wins.
    const exactKey = `${method} ${url}`;
    if (handlers[exactKey]) return handlers[exactKey]({ url, method, body, init });
    if (handlers[url]) return handlers[url]({ url, method, body, init });

    // Provider-prefix handler.
    for (const provider of PROVIDER_PATTERNS) {
      if (provider.match.test(url)) {
        if (handlers[provider.name]) {
          return handlers[provider.name]({ url, method, body, init });
        }
        if (defaults) {
          // Sensible default — 200 OK, empty body. Tests that care about
          // provider response shape should register a handler.
          return jsonResponse({ ok: true, provider: provider.name });
        }
      }
    }

    return jsonResponse(
      { error: `unmocked fetch in harness: ${method} ${url}` },
      599,
    );
  }

  stub.calls = calls;
  stub.reset = () => { calls.length = 0; };
  return stub;
}
