// Cookie import tests (offline). The real gemini-web2api-go backend returns
// the added account DIRECTLY ({id, ...}) from POST /admin/api/cookies —
// regression test for the "The backend rejected the cookie (HTTP 200):
// unknown error" bug, where the code expected a {added: {id}} wrapper that
// does not exist (the magpie base reads added.id at top level).
import test, { after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'geminiweb-cookies-'));
const PORT = 18084;
process.env.GEMINIWEB_DATA_DIR = tmpDir;
process.env.GEMINIWEB_BACKEND_PORT = String(PORT);

const FULL_COOKIE = [
  'SID=x', 'HSID=x', 'SSID=x', 'APISID=x', 'SAPISID=x',
  '__Secure-1PSID=x', 'OSID=x',
].join('; ');

// The stub answers like the real binary. `addShape` switches the
// POST /admin/api/cookies body between the real top-level shape and the
// wrapped shape.
let addShape = 'top';
const deletedIds = [];
const server = http.createServer((req, res) => {
  const send = (code, obj) => {
    res.writeHead(code, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify(obj));
  };
  if (req.url === '/' && req.method === 'GET') {
    send(200, { version: 'stub-1.0', capabilities: { account_proxy_binding: true } });
    return;
  }
  if (req.url === '/admin/api/cookies' && req.method === 'GET') {
    // Real binary shape: {enabled, total, items:[{id, ...}]} — includes a
    // stale entry (3) that import must prune.
    send(200, { enabled: 2, total: 2, items: [{ id: 3 }, { id: 7 }] });
    return;
  }
  const delMatch = req.url.match(/^\/admin\/api\/cookies\/(\d+)$/);
  if (delMatch && req.method === 'DELETE') {
    deletedIds.push(Number(delMatch[1]));
    send(200, { ok: true });
    return;
  }
  if (req.url === '/admin/api/cookies' && req.method === 'POST') {
    if (addShape === 'top') send(200, { id: 7, label: 'GeminiWeb 2026-12-02' });
    else if (addShape === 'wrapped') send(200, { added: { id: 8, label: 'GeminiWeb 2026-12-02' } });
    else send(200, {});
    return;
  }
  if (/^\/admin\/api\/cookies\/\d+\/check$/.test(req.url) && req.method === 'POST') {
    send(200, { ok: true, detail: 'signed in' });
    return;
  }
  if (req.url === '/v1/models' && req.method === 'GET') {
    send(200, { data: [{ id: 'gemini-3.6-flash' }] });
    return;
  }
  res.writeHead(404);
  res.end();
});
await new Promise((r) => server.listen(PORT, '127.0.0.1', r));
after(() => new Promise((r) => server.close(r)));

const binary = await import('../src/binary.mjs');
binary.ensureDataFiles();
const cookies = await import('../src/cookies.mjs');

test('importCookie accepts the backend top-level id shape', async () => {
  addShape = 'top';
  const out = await cookies.importCookie({ mode: 'header', cookie_header: FULL_COOKIE, auth_user: '' });
  assert.equal(out.configured, true);
  assert.deepEqual(out.availableModels.map((m) => m.id), ['gemini-3.6-flash', 'gemini-auto']);
  assert.equal(out.availableModels[0].displayName, 'Gemini 3.6 Flash');
  assert.equal(out.authUser, '');
  const stored = JSON.parse(fs.readFileSync(path.join(tmpDir, 'cookie-status.json'), 'utf8'));
  assert.equal(stored.cookieId, 7);
  // Stale pool entry pruned, ours kept.
  assert.deepEqual(deletedIds, [3]);
});

test('backendPoolIds parses the real binary items shape', () => {
  assert.deepEqual(cookies.backendPoolIds({ enabled: 1, total: 1, items: [{ id: 5 }] }), [5]);
  assert.deepEqual(cookies.backendPoolIds({ enabled: 0, total: 0, items: [] }), []);
  assert.equal(cookies.backendPoolIds({ nope: true }), null);
});

test('syncCookieToBackend sees our cookie in the items pool', async () => {
  // Record from the import test above has cookieId 7, present in items.
  const out = await cookies.syncCookieToBackend();
  assert.deepEqual(out, { synced: false, reason: 'already-in-pool' });
  const pool = await cookies.cookiePoolStatus();
  assert.equal(pool.poolConfigured, true);
  assert.equal(pool.poolCookieId, 7);
});

test('importCookie accepts the wrapped {added:{id}} shape too', async () => {
  addShape = 'wrapped';
  const out = await cookies.importCookie({ mode: 'header', cookie_header: FULL_COOKIE, auth_user: '' });
  assert.equal(out.configured, true);
  const stored = JSON.parse(fs.readFileSync(path.join(tmpDir, 'cookie-status.json'), 'utf8'));
  assert.equal(stored.cookieId, 8);
});

test('importCookie on a 200 with no id reports the body, not bare unknown error', async () => {
  addShape = 'empty';
  await assert.rejects(
    () => cookies.importCookie({ mode: 'header', cookie_header: FULL_COOKIE, auth_user: '' }),
    /HTTP 200\): \{\}/,
  );
});

test('importCookie rejects a cookie missing OSID', async () => {
  await assert.rejects(
    () => cookies.importCookie({ mode: 'header', cookie_header: 'SID=x; HSID=x; __Secure-1PSID=x', auth_user: '' }),
    /missing.*OSID/,
  );
});
