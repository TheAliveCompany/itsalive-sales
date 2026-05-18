// Testable deploy protocol used by `cli/src/index.js`.
//
// All side effects — HTTP, file reads, sleeping — are injected, so the
// smoke harness can exercise the full deploy_init → status → upload →
// finalize sequence with deterministic responses.

export const DEFAULT_API_URL = 'https://api.itsalive.co';

function pickContentType(path) {
  const ext = path.split('.').pop().toLowerCase();
  const types = {
    html: 'text/html', css: 'text/css', js: 'application/javascript',
    json: 'application/json', svg: 'image/svg+xml', png: 'image/png',
  };
  return types[ext] || 'application/octet-stream';
}

export async function runFirstDeploy({
  apiUrl = DEFAULT_API_URL,
  subdomain,
  email,
  files,
  fetchImpl = globalThis.fetch,
  readFile = async () => Buffer.alloc(0),
  sleep = (ms) => new Promise((r) => setTimeout(r, ms)),
  pollIntervalMs = 2000,
  maxPolls = 300,
  onEvent = () => {},
} = {}) {
  if (!subdomain) throw new Error('subdomain is required');
  if (!email) throw new Error('email is required');
  if (!Array.isArray(files)) throw new Error('files must be an array');

  onEvent({ kind: 'init:start', subdomain, email, fileCount: files.length });
  const initRes = await fetchImpl(`${apiUrl}/deploy/init`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ subdomain, email, files }),
  });
  const initData = await initRes.json();
  if (initData.error) {
    onEvent({ kind: 'init:error', error: initData.error });
    throw new Error(initData.error);
  }
  const deployId = initData.deploy_id;
  onEvent({ kind: 'init:ok', deployId, preVerified: !!initData.pre_verified });

  if (!initData.pre_verified) {
    let verified = false;
    for (let polls = 1; polls <= maxPolls; polls++) {
      await sleep(pollIntervalMs);
      const statusRes = await fetchImpl(`${apiUrl}/deploy/${deployId}/status`);
      const statusData = await statusRes.json();
      if (statusData.error) {
        onEvent({ kind: 'status:error', error: statusData.error });
        throw new Error(statusData.error);
      }
      onEvent({ kind: 'status:poll', poll: polls, verified: !!statusData.verified });
      if (statusData.verified) { verified = true; break; }
    }
    if (!verified) {
      throw new Error('Timed out waiting for email verification');
    }
  }

  let uploaded = 0;
  for (const file of files) {
    const body = await readFile(file);
    const uploadRes = await fetchImpl(
      `${apiUrl}/deploy/${deployId}/upload?file=${encodeURIComponent(file)}`,
      {
        method: 'PUT',
        body,
        headers: { 'Content-Type': pickContentType(file) },
      },
    );
    if (!uploadRes.ok) {
      throw new Error(`Upload failed for ${file}: ${uploadRes.status}`);
    }
    uploaded++;
    onEvent({ kind: 'upload', file, uploaded, total: files.length });
  }

  const finalizeRes = await fetchImpl(`${apiUrl}/deploy/${deployId}/finalize`, {
    method: 'POST',
  });
  const finalizeData = await finalizeRes.json();
  if (finalizeData.error) {
    onEvent({ kind: 'finalize:error', error: finalizeData.error });
    throw new Error(finalizeData.error);
  }
  onEvent({ kind: 'finalize:ok', subdomain: finalizeData.subdomain });

  return {
    deployId,
    subdomain: finalizeData.subdomain || subdomain,
    domain: finalizeData.subdomain ? `${finalizeData.subdomain}.itsalive.co` : `${subdomain}.itsalive.co`,
    email: finalizeData.email || email,
    deployToken: finalizeData.deployToken,
    uploadedCount: uploaded,
  };
}
