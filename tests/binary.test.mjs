// Binary management tests (offline). Uses a stub "binary" (a node script
// speaking the same HTTP surface) instead of the real Go binary.
import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'geminiweb-binary-'));
const STUB_PORT = 18083;
process.env.GEMINIWEB_DATA_DIR = tmpDir;
process.env.GEMINIWEB_BACKEND_PORT = String(STUB_PORT);
process.env.STUB_PORT = String(STUB_PORT);

// Stub binary: serves /v1/models and / like the real backend.
const stubPath = path.join(tmpDir, 'stub-binary.mjs');
fs.writeFileSync(stubPath, `
import http from 'node:http';
const port = Number(process.env.STUB_PORT || 18083);
http.createServer((req, res) => {
  if (req.url === '/v1/models') {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ data: [{ id: 'gemini-3.6-flash' }, { id: 'gemini-4-hydrogen' }] }));
    return;
  }
  if (req.url === '/') {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ version: 'stub-1.0', capabilities: { account_proxy_binding: true }, models: ['gemini-3.6-flash'] }));
    return;
  }
  res.writeHead(404);
  res.end();
}).listen(port, '127.0.0.1');
`);
process.env.GEMINIWEB_BINARY_PATH = stubPath;

const binary = await import('../src/binary.mjs');

test('installBinaryFile verifies SHA-256 and refuses a mismatch', () => {
  const dest = path.join(tmpDir, 'bin', 'installed-binary');
  const good = path.join(tmpDir, 'good.bin');
  const content = Buffer.from('fake-binary-bytes');
  fs.writeFileSync(good, content);
  const sha = crypto.createHash('sha256').update(content).digest('hex');
  const result = binary.installBinaryFile(good, sha, dest);
  assert.equal(result.ok, true);
  assert.equal(result.sha256, sha);
  assert.equal(result.path, dest);
  assert.ok(fs.existsSync(dest));
  assert.equal(fs.statSync(dest).mode & 0o777, 0o700);

  const bad = path.join(tmpDir, 'bad.bin');
  fs.writeFileSync(bad, Buffer.from('other-bytes'));
  assert.throws(() => binary.installBinaryFile(bad, sha, dest), /SHA256 checksum mismatch/);
});

test('ensureDataFiles creates config + secrets with safe modes', () => {
  const { config, secrets } = binary.ensureDataFiles();
  assert.equal(config.host, '127.0.0.1');
  assert.equal(config.port, STUB_PORT);
  assert.equal(config.temporary_chat, true);
  assert.ok(secrets.apiKey.startsWith('gw_'));
  assert.equal(typeof secrets.adminToken, 'string');
  assert.equal(secrets.adminToken.length, 64);
  const mode = fs.statSync(path.join(tmpDir, 'secrets.json')).mode & 0o777;
  assert.equal(mode, 0o600);
  // Second call keeps the existing secrets (does not regenerate).
  const again = binary.ensureDataFiles();
  assert.equal(again.secrets.apiKey, secrets.apiKey);
});

test('ensureBackend starts the stub binary and reports up', async () => {
  const setup = await binary.ensureBackend();
  assert.equal(setup.origin, `http://127.0.0.1:${STUB_PORT}`);
  assert.equal(setup.baseURL, `http://127.0.0.1:${STUB_PORT}/v1`);
  const state = await binary.backendState(setup);
  assert.equal(state, 'up');
  const models = await binary.listBackendModels();
  assert.deepEqual(models.map((m) => m.id), ['gemini-3.6-flash', 'gemini-4-hydrogen']);
  const status = await binary.backendStatus();
  assert.equal(status.status, 'ok');
  assert.equal(status.version, 'stub-1.0');
  binary.stopBackend();
  // Give the stub a moment to die, then confirm it is down.
  await new Promise((r) => setTimeout(r, 800));
  const after = await binary.backendState(setup);
  assert.equal(after, 'down');
});
