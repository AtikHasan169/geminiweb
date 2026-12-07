// Admin/API password separation: ADMIN_PASSWORD opens Admin only,
// APP_PASSWORD is the API/panel key and must never open Admin.
import test, { after, before } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const rootDir = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const API_KEY = 'api-key-for-panel-users';
const ADMIN_PASS = 'admin-only-password';

async function startServer(port, env) {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'geminiweb-adminpass-'));
  const stubBinary = path.join(tmpDir, 'stub-binary.mjs');
  fs.writeFileSync(stubBinary, '// stub\n');
  const proc = spawn(process.execPath, [path.join(rootDir, 'server.mjs')], {
    env: {
      ...process.env,
      PORT: String(port),
      GEMINIWEB_DATA_DIR: tmpDir,
      GEMINIWEB_BACKEND_PORT: String(port + 1000),
      GEMINIWEB_BINARY_PATH: stubBinary,
      MONGODB_URI: '',
      MONGO_URL: '',
      MONGO_PUBLIC_URL: '',
      APP_PASSWORD: '',
      ADMIN_PASSWORD: '',
      GATEWAY_PASSWORD: '',
      VITE_APP_PASSWORD: '',
      ...env,
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  const base = `http://127.0.0.1:${port}`;
  const deadline = Date.now() + 15000;
  while (Date.now() < deadline) {
    try {
      const res = await fetch(`${base}/api/health`);
      if (res.ok) return { proc, base };
    } catch { /* not up yet */ }
    await new Promise((r) => setTimeout(r, 200));
  }
  proc.kill('SIGTERM');
  throw new Error(`server on ${port} did not start`);
}

let separate;
let unset;
let equal;
before(async () => {
  separate = await startServer(18110, { APP_PASSWORD: API_KEY, ADMIN_PASSWORD: ADMIN_PASS });
  unset = await startServer(18111, { APP_PASSWORD: API_KEY });
  equal = await startServer(18112, { APP_PASSWORD: API_KEY, ADMIN_PASSWORD: API_KEY });
});
after(() => {
  for (const s of [separate, unset, equal]) s?.proc.kill('SIGTERM');
});

const bearer = (v) => ({ Authorization: `Bearer ${v}` });
const login = (base, password) => fetch(`${base}/api/login`, {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ password }),
});

test('separate: API key works for API but cannot open Admin routes', async () => {
  for (const headers of [bearer(API_KEY), { 'x-api-key': API_KEY }, { 'x-goog-api-key': API_KEY }]) {
    const admin = await fetch(`${separate.base}/api/admin/usage`, { headers });
    assert.equal(admin.status, 401);
  }
  const adminViaKey = await fetch(`${separate.base}/api/admin/usage?key=${API_KEY}`);
  assert.equal(adminViaKey.status, 401);
  const devices = await fetch(`${separate.base}/api/admin/devices`, { headers: bearer(API_KEY) });
  assert.equal(devices.status, 401);
  const models = await fetch(`${separate.base}/v1/models`, { headers: bearer(API_KEY) });
  assert.equal(models.status, 200);
});

test('separate: login accepts ADMIN_PASSWORD only, session opens Admin + API', async () => {
  const badLogin = await login(separate.base, API_KEY);
  assert.equal(badLogin.status, 401);

  const res = await login(separate.base, ADMIN_PASS);
  assert.equal(res.status, 200);
  const body = await res.json();
  assert.ok(body.adminToken);

  const admin = await fetch(`${separate.base}/api/admin/usage`, { headers: bearer(body.adminToken) });
  assert.equal(admin.status, 200);
  const models = await fetch(`${separate.base}/v1/models`, { headers: bearer(body.adminToken) });
  assert.equal(models.status, 200);
});

test('separate: identity endpoints need admin session or device token, not API key', async () => {
  const identityPaths = [
    ['GET', '/api/nid/health'],
    ['GET', '/api/brn/health'],
    ['POST', '/api/nid/start'],
    ['POST', '/api/brn/start'],
    ['POST', '/api/nid/guess'],
    ['POST', '/api/brn/guess'],
    ['POST', '/api/nid/validate'],
    ['POST', '/api/brn/validate'],
    ['POST', '/api/nid/epassport'],
  ];
  const call = (method, path, headers = {}) => fetch(`${separate.base}${path}`, {
    method,
    headers: { 'Content-Type': 'application/json', ...headers },
    body: method === 'POST' ? '{}' : undefined,
  });

  for (const [method, path] of identityPaths) {
    assert.equal((await call(method, path)).status, 401, `unauth ${path}`);
    assert.equal((await call(method, path, bearer(API_KEY))).status, 401, `API key ${path}`);
    assert.equal((await call(method, path, { 'x-api-key': API_KEY })).status, 401, `x-api-key ${path}`);
    assert.equal((await call(method, path, bearer(ADMIN_PASS))).status, 401,
      `admin password without session ${path}`);
    assert.equal((await call(method, path, bearer('FCP-AAAA-AAAA-AAAA'))).status, 401,
      `activation key ${path}`);
  }

  const res = await login(separate.base, ADMIN_PASS);
  assert.equal(res.status, 200);
  const { adminToken } = await res.json();
  assert.equal((await call('GET', '/api/nid/health', bearer(adminToken))).status, 200);
  assert.equal((await call('GET', '/api/brn/health', bearer(adminToken))).status, 200);
  const epassport = await call('POST', '/api/nid/epassport', bearer(adminToken));
  assert.notEqual(epassport.status, 401, 'admin session passes identity gate');
});

test('separate: e-Passport login needs admin session only, rate limited', async () => {
  const call = (headers = {}) => fetch(`${separate.base}/api/admin/epassport/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', ...headers },
    body: '{}',
  });
  assert.equal((await call()).status, 401, 'unauth');
  assert.equal((await call(bearer(API_KEY))).status, 401, 'API key');
  assert.equal((await call({ 'x-api-key': API_KEY })).status, 401, 'x-api-key');
  assert.equal((await call(bearer(ADMIN_PASS))).status, 401,
    'admin password without session');
  for (const path of ['/api/admin/epassport/credentials', '/api/admin/epassport/credentials/remove']) {
    const credCall = (headers = {}) => fetch(`${separate.base}${path}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...headers },
      body: '{}',
    });
    assert.equal((await credCall()).status, 401, `unauth ${path}`);
    assert.equal((await credCall(bearer(API_KEY))).status, 401, `API key ${path}`);
    assert.equal((await credCall(bearer(ADMIN_PASS))).status, 401,
      `admin password without session ${path}`);
  }

  const res = await login(separate.base, ADMIN_PASS);
  assert.equal(res.status, 200);
  const { adminToken } = await res.json();
  // Session passes the gate; empty body fails validation (400) before
  // any MongoDB/upstream work. Ten attempts per window, then 429.
  for (let i = 0; i < 10; i++) {
    assert.equal((await call(bearer(adminToken))).status, 400, `attempt ${i + 1}`);
  }
  const limited = await call(bearer(adminToken));
  assert.equal(limited.status, 429);
  assert.ok(Number(limited.headers.get('retry-after')) > 0);
});

test('separate: auth/status reports separate admin, no warning, unauth admin 401', async () => {
  const status = await (await fetch(`${separate.base}/api/auth/status`)).json();
  assert.equal(status.authRequired, true);
  assert.equal(status.authenticated, false);
  assert.equal(status.adminPasswordSeparate, true);
  assert.equal(status.adminPasswordWarning, null);

  const apiStatus = await (await fetch(`${separate.base}/api/auth/status`, {
    headers: bearer(API_KEY),
  })).json();
  assert.equal(apiStatus.authenticated, false);
  assert.equal(apiStatus.adminToken, undefined);

  const admin = await fetch(`${separate.base}/api/admin/usage`);
  assert.equal(admin.status, 401);
});

test('unset ADMIN_PASSWORD: current behaviour kept, status warns', async () => {
  const status = await (await fetch(`${unset.base}/api/auth/status`)).json();
  assert.equal(status.authRequired, true);
  assert.equal(status.adminPasswordSeparate, false);
  assert.match(status.adminPasswordWarning, /Set ADMIN_PASSWORD in Railway/);

  const res = await login(unset.base, API_KEY);
  assert.equal(res.status, 200);
  const admin = await fetch(`${unset.base}/api/admin/usage`, { headers: bearer(API_KEY) });
  assert.equal(admin.status, 200);
});

test('equal passwords: status warns they must differ', async () => {
  const status = await (await fetch(`${equal.base}/api/auth/status`)).json();
  assert.equal(status.adminPasswordSeparate, false);
  assert.match(status.adminPasswordWarning, /different/);
});

test('wrong password rejected; logout clears cookie, refresh then prompts', async () => {
  const wrong = await login(separate.base, 'totally-wrong');
  assert.equal(wrong.status, 401);

  const res = await login(separate.base, ADMIN_PASS);
  assert.equal(res.status, 200);
  const cookie = res.headers.get('set-cookie');
  assert.match(cookie, /gateway_session=[^;]+/);
  const sessionCookie = cookie.split(';')[0];

  const authed = await (await fetch(`${separate.base}/api/auth/status`, {
    headers: { Cookie: sessionCookie },
  })).json();
  assert.equal(authed.authenticated, true);

  const out = await fetch(`${separate.base}/api/logout`, {
    method: 'POST',
    headers: { Cookie: sessionCookie },
  });
  assert.equal(out.status, 200);
  assert.match(out.headers.get('set-cookie'), /gateway_session=;.*Max-Age=0/);

  // After sign-out the browser holds no cookie/token: status says locked
  // and Admin routes 401, so a refresh shows the login prompt.
  const afterOut = await (await fetch(`${separate.base}/api/auth/status`)).json();
  assert.equal(afterOut.authRequired, true);
  assert.equal(afterOut.authenticated, false);
  const admin = await fetch(`${separate.base}/api/admin/devices`);
  assert.equal(admin.status, 401);
});
