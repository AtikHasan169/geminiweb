// Deploy-survival regression tests: stored cookie must reach a fresh
// backend pool after redeploy without re-paste, even when boot sync and
// Admin-status sync race, and even when the backend check call fails.
import test, { after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'geminiweb-deploy-'));
const PORT = 18088;
process.env.GEMINIWEB_DATA_DIR = tmpDir;
process.env.GEMINIWEB_BACKEND_PORT = String(PORT);
for (const k of ['MONGODB_URI', 'MONGO_URI', 'MONGODB_URL', 'MONGO_URL', 'MONGO_PUBLIC_URL']) delete process.env[k];

const FULL = ['SID=x', 'HSID=x', 'SSID=x', 'APISID=x', 'SAPISID=x', '__Secure-1PSID=psid', 'OSID=x'].join('; ');
let pool = [];
let nextId = 1;
let checkOk = true;
let adds = 0;
let lastAddBody = null;
const deleted = [];
const server = http.createServer((req, res) => {
  const chunks = [];
  req.on('data', (c) => chunks.push(c));
  req.on('end', () => { req.rawBody = Buffer.concat(chunks).toString('utf8'); handle(req, res); });
});
function handle(req, res) {
  const send = (code, obj) => { res.writeHead(code, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(obj)); };
  if (req.url === '/') return send(200, { capabilities: { account_proxy_binding: true } });
  if (req.url === '/admin/api/cookies' && req.method === 'GET') {
    return send(200, { enabled: pool.filter((e) => e.status !== 'disabled').length, total: pool.length, items: pool });
  }
  if (req.url === '/admin/api/cookies' && req.method === 'POST') {
    adds += 1;
    try { lastAddBody = JSON.parse(req.rawBody || '{}'); } catch { lastAddBody = null; }
    const id = nextId++;
    pool.push({ id });
    return send(200, { id });
  }
  const del = req.url.match(/^\/admin\/api\/cookies\/(\d+)$/);
  if (del && req.method === 'DELETE') {
    deleted.push(Number(del[1]));
    pool = pool.filter((e) => e.id !== Number(del[1]));
    return send(200, { ok: true });
  }
  if (/^\/admin\/api\/cookies\/\d+\/check$/.test(req.url)) {
    // Slow check widens the race window between concurrent syncs.
    return setTimeout(() => send(200, checkOk ? { ok: true, detail: 'in' } : { ok: false, detail: 'check failed' }), 30);
  }
  if (req.url === '/v1/models') return send(200, { data: [{ id: 'gemini-3.6-flash' }] });
  res.writeHead(404); res.end();
}
await new Promise((r) => server.listen(PORT, '127.0.0.1', r));
after(() => new Promise((r) => server.close(r)));

const binary = await import('../src/binary.mjs');
binary.ensureDataFiles();
const cookies = await import('../src/cookies.mjs');

const env = { MONGODB_URI: 'mongodb://x', APP_PASSWORD: 'test-secret' };
function mockStore(initial = null) {
  const state = { doc: initial, saves: [] };
  return {
    state,
    async loadDoc() { return state.doc; },
    async saveDoc(id, doc) { state.saves.push(doc); state.doc = doc; },
    async deleteDoc() { state.doc = null; },
  };
}
function storedRecord() {
  return {
    configured: true, mode: 'header', authUser: '', fingerprint: 'fp1', cookieId: 99,
    updatedAt: '2026-12-02T00:00:00.000Z', lastRefreshedAt: '2026-12-02T00:00:00.000Z',
    cookie_header: FULL, secure_1psid: 'psid', secure_1psidts: '',
  };
}
function resetDeploy(storeDoc) {
  cookies.resetCookieCacheForTests();
  fs.rmSync(path.join(tmpDir, 'cookie-status.json'), { force: true });
  pool = []; nextId = 1; adds = 0; lastAddBody = null; deleted.length = 0; checkOk = true;
  return mockStore(storeDoc);
}

test('cold start: concurrent boot+admin syncs restore Pool 1, no mutual prune', async () => {
  const store = resetDeploy(cookies.encodeCookieDoc(storedRecord(), 'test-secret'));
  const results = await Promise.all([
    cookies.syncCookieToBackend({ store, env }),
    cookies.syncCookieToBackend({ store, env }),
    cookies.syncCookieToBackend({ store, env }),
  ]);
  assert.equal(pool.length, 1);
  assert.equal(adds, 1);
  assert.deepEqual(deleted, []);
  assert.ok(results.some((r) => r.synced));
  const status = cookies.cookieStatus(await cookies.cookiePoolStatus());
  assert.equal(status.poolCount, 1);
  assert.equal(status.storedInMongo, true);
  assert.equal(status.decryptOk, true);
});

test('sync check failure keeps pool entry instead of deleting it', async () => {
  const store = resetDeploy(cookies.encodeCookieDoc(storedRecord(), 'test-secret'));
  checkOk = false;
  const out = await cookies.syncCookieToBackend({ store, env });
  assert.equal(pool.length, 1);
  assert.equal(out.synced, true);
  assert.ok(cookies.cookieStatus().lastSyncError);
});

test('paste persists to Mongo before success; deploy (fresh pool+cache) restores it', async () => {
  const store = resetDeploy(null);
  const out = await cookies.importCookie({ mode: 'header', cookie_header: FULL, auth_user: '' }, { store, env });
  assert.equal(out.configured, true);
  assert.ok(store.state.doc?.blob, 'mongo doc written before import resolved');
  // Simulate deploy: cache gone, pool gone, file gone. Only Mongo remains.
  const store2 = resetDeploy(store.state.doc);
  const sync = await cookies.syncCookieToBackend({ store: store2, env });
  assert.equal(sync.synced, true);
  assert.equal(pool.length, 1);
});

test('decrypt failure: status says stored-but-undecryptable, doc untouched', async () => {
  const doc = cookies.encodeCookieDoc(storedRecord(), 'other-secret');
  const store = resetDeploy(doc);
  const status = await cookies.initCookieStore({ store, env, force: true });
  assert.equal(status.storedInMongo, true);
  assert.equal(status.decryptOk, false);
  assert.equal(status.mongoConnected, true);
  assert.equal(store.state.doc, doc);
  assert.equal(store.state.saves.length, 0);
});

test('no MongoDB: ephemeral storage is flagged truthfully', async () => {
  resetDeploy(null);
  const status = await cookies.initCookieStore({ env: {}, force: true });
  assert.equal(status.ephemeralStorage, true);
  assert.equal(status.storedInMongo, false);
});

test('disabled pool entry is not trusted as synced; stored cookie is re-added', async () => {
  const store = resetDeploy(cookies.encodeCookieDoc(storedRecord(), 'test-secret'));
  pool = [{ id: 99, status: 'disabled' }];
  nextId = 100;
  const out = await cookies.syncCookieToBackend({ store, env });
  assert.equal(out.synced, true);
  assert.equal(adds, 1, 'disabled entry must trigger a fresh add');
  assert.deepEqual(pool, [{ id: 100 }], 'disabled entry pruned, enabled entry kept');
});

test('check-failed sync is retried after the retry window, not synced forever', async () => {
  const store = resetDeploy(cookies.encodeCookieDoc(storedRecord(), 'test-secret'));
  process.env.GEMINIWEB_COOKIE_CHECK_RETRY_MS = '60';
  try {
    checkOk = false;
    const first = await cookies.syncCookieToBackend({ store, env });
    assert.equal(first.synced, true);
    assert.equal(adds, 1);
    const immediate = await cookies.syncCookieToBackend({ store, env });
    assert.equal(immediate.synced, false, 'recent check failure must not re-add on every call');
    assert.equal(adds, 1);
    await new Promise((r) => setTimeout(r, 90));
    checkOk = true;
    const retried = await cookies.syncCookieToBackend({ store, env });
    assert.equal(retried.synced, true);
    assert.equal(adds, 2, 'after the window the stored cookie is re-added and re-checked');
    assert.equal(pool.length, 1);
  } finally {
    delete process.env.GEMINIWEB_COOKIE_CHECK_RETRY_MS;
  }
});

test('authuser survives Mongo encode/decode and sync re-add (blank=0 rule kept)', async () => {
  const record = { ...storedRecord(), authUser: '2' };
  const store = resetDeploy(cookies.encodeCookieDoc(record, 'test-secret'));
  const out = await cookies.syncCookieToBackend({ store, env });
  assert.equal(out.synced, true);
  assert.equal(lastAddBody.authuser, 2, 'sync must re-add with the stored authuser, not default 0');
  assert.equal(cookies.cookieStatus().authUser, '2');
});
