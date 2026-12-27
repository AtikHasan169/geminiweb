// Route inventory regression: the AI socket is an ADDITION. Every
// pre-existing API stays — HTTP generate/fast/stream, OpenAI/Claude/
// Gemini protocol, models/health/usage, NID e-Passport, BRN, the
// number-belongs-to check (POST /api/nid/mobile), identity/admin/
// device routes and the device socket — with the same auth guards.
// Source inventory pins the router + knownPaths; a spawned server
// pins the live guard answers (401/403/404/405 shapes).
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
const serverSource = fs.readFileSync(path.join(ROOT, 'server.mjs'), 'utf8');
assert.equal(serverSource.includes('family-card-submissions'), false, 'held Family Card submissions backend stays out of deployed server');

// Paths that must stay in knownPaths (wrong method -> 405, not 404).
const KNOWN_PATHS = [
  '/api/health', '/api/auth/status', '/api/login', '/api/logout',
  '/api/usage', '/api/admin/usage', '/api/admin/usage/config',
  '/api/admin/usage/reset', '/api/models', '/v1/models',
  '/claude/v1/models', '/api/admin/cookies', '/api/admin/cookies/refresh',
  '/api/admin/epassport', '/api/admin/epassport/reset',
  '/api/admin/epassport/login', '/api/admin/epassport/credentials',
  '/api/admin/epassport/credentials/remove',
  '/api/generate', '/api/generate/fast', '/v1/chat/completions',
  '/v1/messages', '/v1/messages/count_tokens', '/v1beta/models',
  '/gemini/v1beta/models', '/api/nid/health', '/api/brn/health',
  '/api/nid/start', '/api/brn/start', '/api/nid/guess', '/api/brn/guess',
  '/api/nid/validate', '/api/brn/validate', '/api/brn/verify', '/api/brn/search',
  '/api/brn/search/start', '/api/brn/search/guess', '/api/brn/search/submit',
  '/api/nid/epassport', '/api/brn/epassport',
  '/api/nid/epassport/session', '/api/nid/epassport/login',
  '/api/nid/mobile', '/api/nid/benefit', '/api/device/activate', '/api/device/status',
  '/api/device/event', '/api/device/heartbeat', '/api/device/socket',
  '/api/ai/socket', '/api/admin/devices',
];

// Router/upgrade snippets that must stay (searched with the
// knownPaths block removed, so a path listed there alone cannot
// satisfy the inventory).
const ROUTER_SNIPPETS = [
  "pathname === '/api/health'",
  "pathname === '/api/auth/status'",
  "pathname === '/api/login'",
  "pathname === '/api/logout'",
  "pathname === '/api/usage'",
  "pathname === '/api/admin/usage'",
  "pathname === '/api/admin/usage/config'",
  "pathname === '/api/admin/usage/reset'",
  "pathname === '/api/models'",
  "pathname === '/v1/models'",
  "pathname === '/claude/v1/models'",
  "pathname === '/api/admin/cookies'",
  "pathname === '/api/admin/cookies/refresh'",
  "pathname === '/api/admin/epassport'",
  "pathname === '/api/admin/epassport/reset'",
  "pathname === '/api/admin/epassport/login'",
  "pathname === '/api/admin/epassport/credentials'",
  'epassportAdminLogin(body)',
  'epassportAdminSaveCredentials(body)',
  'epassportAdminRemoveCredentials()',
  'EPASSPORT_LOGIN_LIMIT',
  "pathname === '/api/backend/status'",
  "pathname === '/api/device/activate'",
  "pathname === '/api/device/status'",
  "pathname === '/api/device/heartbeat'",
  "pathname === '/api/device/event'",
  "pathname === '/api/admin/devices'",
  'adminDeviceMatch',
  "pathname === '/api/generate' || pathname === '/api/generate/fast'",
  "pathname === '/v1/chat/completions'",
  "pathname === '/v1/messages/count_tokens'",
  "pathname === '/v1/messages'",
  "pathname === '/v1beta/models' || pathname === '/gemini/v1beta/models'",
  'geminiGetMatch',
  'geminiPostMatch',
  "pathname === '/api/nid/health'",
  "pathname === '/api/brn/health'",
  "pathname === '/api/nid/start' || pathname === '/api/brn/start'",
  "pathname === '/api/nid/guess'",
  "pathname === '/api/brn/guess'",
  "pathname === '/api/nid/validate'",
  "pathname === '/api/brn/validate'",
  // BDRIS e-Verify (ALTCHA + PDF OCR) sits beside the legacy flow.
  "pathname === '/api/brn/verify'",
  "pathname === '/api/brn/search'",
  "pathname === '/api/brn/search/start'",
  "pathname === '/api/brn/search/guess'",
  "pathname === '/api/brn/search/submit'",
  'bdrisVerify(body)',
  'bdrisSearch(body)',
  'bdrisSearchStart()',
  'bdrisSearchGuess(body)',
  'bdrisSearchSubmit(body)',
  "pathname === '/api/nid/epassport'",
  "pathname === '/api/brn/epassport'",
  'epassportBrnCheck',
  // Panel saved-credentials session/login stays, rate limited per actor.
  "pathname === '/api/nid/epassport/session'",
  "pathname === '/api/nid/epassport/login'",
  'epassportPanelSession()',
  'epassportPanelLogin(body)',
  'EPASSPORT_PANEL_LOGIN_LIMIT',
  'EPASSPORT_SESSION_LIMIT',
  // Number-belongs-to check stays.
  "pathname === '/api/nid/mobile'",
  'mobileNidCheck(body)',
  'epassportNidCheck',
  "pathname === '/api/device/socket'",
  'deviceSocketHub.handleUpgrade(req, socket, head)',
  "pathname === '/api/ai/socket'",
  'aiSocketHub.handleUpgrade(req, socket, head)',
];

test('route inventory: knownPaths and router keep every API', () => {
  const knownBlock = serverSource.match(/const knownPaths = new Set\(\[([\s\S]*?)\]\);/);
  assert.ok(knownBlock, 'knownPaths set exists');
  for (const knownPath of KNOWN_PATHS) {
    assert.ok(knownBlock[1].includes(`'${knownPath}'`), `knownPaths keeps ${knownPath}`);
  }
  const routerOnly = serverSource.replace(knownBlock[0], '');
  for (const snippet of ROUTER_SNIPPETS) {
    assert.ok(routerOnly.includes(snippet), `router keeps ${snippet}`);
  }
});

test('auth guards: generate/protocol, admin, identity/device unchanged', () => {
  // API-auth guard on generate/fast, protocol endpoints and model
  // lists (9 call sites today; never fewer).
  const apiGuards = serverSource.match(/!isAuthenticated\(req, url\)/g) || [];
  assert.ok(apiGuards.length >= 9, `api guards: ${apiGuards.length}`);
  // Admin guard on admin routes (13 call sites today; never fewer).
  const adminGuards = serverSource.match(/!isAdminAuthenticated\(req, url\)/g) || [];
  assert.ok(adminGuards.length >= 13, `admin guards: ${adminGuards.length}`);
  // Identity routes (NID/BRN/e-Passport/mobile): admin session or a
  // valid active panel device token only.
  assert.match(serverSource, /const identityPath = \/\^\\\/api\\\/\(\?:nid\|brn\)/);
  assert.match(serverSource, /if \(!hasAdminSession\(req\)\)/);
  assert.match(serverSource, /deviceValidateToken\(deviceToken\)/);
  // Device-token guard still covers every generate/protocol route.
  const guarded = serverSource.match(/const guardedPath =[\s\S]*?\);\n/);
  assert.ok(guarded, 'guardedPath exists');
  for (const snippet of [
    "pathname === '/api/generate'",
    "pathname === '/api/generate/fast'",
    "pathname === '/v1/chat/completions'",
    "pathname === '/v1/messages'",
    "pathname === '/v1/messages/count_tokens'",
  ]) {
    assert.ok(guarded[0].includes(snippet), `guardedPath keeps ${snippet}`);
  }
  assert.match(guarded[0], /v1beta/);
});

async function withServer(fn) {
  const port = 19300 + Math.floor(Math.random() * 400);
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'geminiweb-inventory-'));
  const env = { ...process.env };
  for (const key of Object.keys(env)) {
    if (/MONGO/.test(key)) delete env[key];
  }
  delete env.GATEWAY_PASSWORD;
  delete env.SESSION_SECRET;
  const child = spawn(process.execPath, ['server.mjs'], {
    cwd: ROOT,
    env: {
      ...env,
      PORT: String(port),
      APP_PASSWORD: 'api-key-test',
      ADMIN_PASSWORD: 'admin-pass-test',
      GEMINIWEB_DATA_DIR: dataDir,
      GEMINIWEB_BACKEND_PORT: String(port + 1000),
      GEMINIWEB_DIST_DIR: path.join(dataDir, 'no-dist'),
    },
    stdio: 'ignore',
  });
  const base = `http://127.0.0.1:${port}`;
  try {
    let up = false;
    for (let i = 0; i < 50 && !up; i++) {
      try {
        const res = await fetch(`${base}/api/health`);
        up = res.ok;
      } catch { /* not up yet */ }
      if (!up) await new Promise((r) => setTimeout(r, 100));
    }
    assert.ok(up, 'server came up');
    await fn(base);
  } finally {
    child.kill('SIGKILL');
    fs.rmSync(dataDir, { recursive: true, force: true });
  }
}

test('live guards: existing APIs answer with the same auth shapes', async () => {
  await withServer(async (base) => {
    const call = async (method, pathname, { headers = {}, body } = {}) => {
      const res = await fetch(`${base}${pathname}`, {
        method,
        headers: body !== undefined
          ? { 'Content-Type': 'application/json', ...headers } : headers,
        body: body !== undefined ? JSON.stringify(body) : undefined,
      });
      const text = await res.text();
      let json = null;
      try { json = JSON.parse(text); } catch { /* keep null */ }
      return { status: res.status, json, text };
    };

    // Open basics stay open.
    assert.equal((await call('GET', '/api/health')).status, 200);
    assert.equal((await call('GET', '/api/usage')).status, 401); // detailed usage is authenticated now
    const authStatus = await call('GET', '/api/auth/status');
    assert.equal(authStatus.status, 200);
    assert.equal(authStatus.json.authRequired, true);
    assert.equal(authStatus.json.authenticated, false);

    // Generate + protocol endpoints still require API auth.
    for (const [method, pathname] of [
      ['POST', '/api/generate'],
      ['POST', '/api/generate/fast'],
      ['POST', '/v1/chat/completions'],
      ['POST', '/v1/messages'],
      ['POST', '/v1/messages/count_tokens'],
      ['POST', '/v1beta/models/gemini-3.6-flash:generateContent'],
      ['GET', '/v1/models'],
      ['GET', '/claude/v1/models'],
      ['GET', '/v1beta/models'],
    ]) {
      const res = await call(method, pathname, { body: method === 'POST' ? {} : undefined });
      assert.equal(res.status, 401, `${method} ${pathname} unauthenticated`);
    }

    // Admin routes: neither anonymous nor the API key opens them
    // while ADMIN_PASSWORD is separate.
    for (const pathname of [
      '/api/admin/usage', '/api/admin/cookies',
      '/api/admin/epassport', '/api/admin/devices', '/api/backend/status',
    ]) {
      assert.equal((await call('GET', pathname)).status, 401, `${pathname} anonymous`);
      const withApiKey = await call('GET', pathname, {
        headers: { Authorization: 'Bearer api-key-test' },
      });
      assert.equal(withApiKey.status, 401, `${pathname} API key is not admin`);
    }

    // Identity routes (incl. number-belongs-to + e-Passport + BRN):
    // API key alone never counts; admin session or device token only.
    for (const pathname of [
      '/api/nid/mobile', '/api/nid/benefit', '/api/nid/epassport', '/api/brn/epassport',
      '/api/nid/start', '/api/brn/start',
      '/api/nid/validate', '/api/brn/validate', '/api/brn/verify', '/api/brn/search',
    ]) {
      const anon = await call('POST', pathname, { body: {} });
      assert.equal(anon.status, 401, `${pathname} anonymous`);
      const withApiKey = await call('POST', pathname, {
        headers: { Authorization: 'Bearer api-key-test' },
        body: {},
      });
      assert.equal(withApiKey.status, 401, `${pathname} API key alone`);
    }
    // Panel e-Passport session/login: same identity guard, API key
    // alone never counts.
    assert.equal((await call('GET', '/api/nid/epassport/session')).status, 401);
    assert.equal((await call('GET', '/api/nid/epassport/session', {
      headers: { Authorization: 'Bearer app-pass-test' },
    })).status, 401);
    assert.equal((await call('POST', '/api/nid/epassport/login', {
      body: { captcha_token: 'fake-captcha-token' },
    })).status, 401);
    assert.equal((await call('POST', '/api/nid/epassport/login', {
      headers: { Authorization: 'Bearer app-pass-test' },
      body: { captcha_token: 'fake-captcha-token' },
    })).status, 401);
    // Identity health probes sit behind the same identity guard.
    assert.equal((await call('GET', '/api/nid/health')).status, 401);
    assert.equal((await call('GET', '/api/brn/health')).status, 401);

    // Device routes still exist with their own validation.
    assert.equal((await call('GET', '/api/device/status')).status, 401);
    assert.equal((await call('POST', '/api/device/activate', { body: {} })).status, 400);

    // Admin login still issues a session; it passes the identity
    // guard (validation error, not 401/404) on number-belongs-to.
    assert.equal(
      (await call('POST', '/api/login', { body: { password: 'wrong' } })).status, 401);
    const login = await call('POST', '/api/login', { body: { password: 'admin-pass-test' } });
    assert.equal(login.status, 200);
    assert.ok(login.json.adminToken);
    const adminHeaders = { Authorization: `Bearer ${login.json.adminToken}` };
    assert.equal((await call('GET', '/api/admin/usage', { headers: adminHeaders })).status, 200);
    assert.equal((await call('GET', '/api/nid/health', { headers: adminHeaders })).status, 200);
    assert.equal((await call('GET', '/api/brn/health', { headers: adminHeaders })).status, 200);
    const mobile = await call('POST', '/api/nid/mobile', { headers: adminHeaders, body: {} });
    assert.equal(mobile.status, 400, 'number-belongs-to route exists past the guard');
    const benefit = await call('POST', '/api/nid/benefit', { headers: adminHeaders, body: {} });
    assert.equal(benefit.status, 400, 'benefit route exists past the guard');
    // BDRIS e-Verify past the guard: validation error, not 401/404;
    // wrong method past the guard is 405.
    const bdris = await call('POST', '/api/brn/verify', { headers: adminHeaders, body: {} });
    assert.equal(bdris.status, 400, 'bdris verify route exists past the guard');
    assert.equal(bdris.json.code, 'bad_request');
    assert.equal(
      (await call('GET', '/api/brn/verify', { headers: adminHeaders })).status, 405);
    const bdrisSearch = await call('POST', '/api/brn/search',
      { headers: adminHeaders, body: {} });
    assert.equal(bdrisSearch.status, 400, 'bdris search route exists past the guard');
    assert.equal(bdrisSearch.json.code, 'bad_request');
    assert.equal(
      (await call('GET', '/api/brn/search', { headers: adminHeaders })).status, 405);
    // Visible-captcha session trio: anonymous 401, admin past the
    // guard (bad_session on guess/submit, no upstream call), 405s.
    for (const sub of ['start', 'guess', 'submit']) {
      assert.equal(
        (await call('POST', `/api/brn/search/${sub}`, { body: {} })).status, 401,
        `search/${sub} anonymous is 401`);
      assert.equal(
        (await call('GET', `/api/brn/search/${sub}`,
          { headers: adminHeaders })).status, 405);
    }
    for (const sub of ['guess', 'submit']) {
      const past = await call('POST', `/api/brn/search/${sub}`,
        { headers: adminHeaders, body: {} });
      assert.equal(past.status, 400, `search/${sub} exists past the guard`);
      assert.equal(past.json.code, 'bad_session');
    }

    // Panel e-Passport session/login past the guard (no MongoDB in
    // this server): exact not_configured contract, username/password
    // rejected and never echoed, wrong methods are 405.
    const panelSession = await call('GET', '/api/nid/epassport/session', {
      headers: adminHeaders,
    });
    assert.equal(panelSession.status, 500);
    assert.equal(panelSession.json.code, 'not_configured');
    assert.equal(panelSession.json.login_needed, false);
    assert.equal(panelSession.json.credentials_saved, false);
    assert.equal(panelSession.json.verification_required, false);
    assert.ok(panelSession.json.sitekey);
    const panelLogin = await call('POST', '/api/nid/epassport/login', {
      headers: adminHeaders, body: { captcha_token: 'fake-captcha-token' },
    });
    assert.equal(panelLogin.status, 500);
    assert.equal(panelLogin.json.code, 'not_configured');
    assert.equal(panelLogin.json.login_needed, false);
    assert.equal(panelLogin.json.credentials_saved, false);
    assert.equal(panelLogin.json.verification_required, false);
    assert.equal(panelLogin.json.sitekey, panelSession.json.sitekey);
    const panelLoginCreds = await call('POST', '/api/nid/epassport/login', {
      headers: adminHeaders,
      body: {
        username: 'someone@example.com',
        password: 'supplied-password-marker',
        captcha_token: 'fake-captcha-token',
      },
    });
    assert.equal(panelLoginCreds.status, 400);
    assert.equal(panelLoginCreds.json.code, 'bad_request');
    assert.ok(!panelLoginCreds.text.includes('supplied-password-marker'));
    assert.ok(!panelLoginCreds.text.includes('someone@example.com'));
    assert.equal((await call('POST', '/api/nid/epassport/session', {
      headers: adminHeaders, body: {},
    })).status, 405);
    assert.equal((await call('GET', '/api/nid/epassport/login', {
      headers: adminHeaders,
    })).status, 405);
    // Panel login is rate limited per actor (10 per 10 minutes; the
    // attempts above already count, so a short burst must hit 429).
    let rateLimited = null;
    for (let i = 0; i < 12 && !rateLimited; i++) {
      const attempt = await call('POST', '/api/nid/epassport/login', {
        headers: adminHeaders, body: { captcha_token: 'fake-captcha-token' },
      });
      if (attempt.status === 429) rateLimited = attempt;
    }
    assert.ok(rateLimited, 'panel login rate limit hits');
    assert.equal(rateLimited.json.code, 'rate_limited');
    assert.equal(rateLimited.json.login_needed, true);
    assert.equal(rateLimited.json.sitekey, panelSession.json.sitekey);
    assert.ok(rateLimited.json.retry_after > 0);

    // Known paths with the wrong method are 405 (both sockets
    // included); unknown API paths stay 404.
    assert.equal((await call('GET', '/api/device/socket')).status, 405);
    assert.equal((await call('GET', '/api/ai/socket')).status, 405);
    assert.equal((await call('GET', '/api/generate')).status, 405);
    // Family Card registry (v4.9.455): guard answers 401 anonymously;
    // past the guard unknown family-card paths stay 404, and
    // check/save without Mongo configured answer exact 503.
    assert.equal((await call('GET', '/api/family-card/submissions')).status, 401);
    assert.equal((await call('GET', '/api/family-card/submissions',
      { headers: adminHeaders })).status, 404);
    assert.equal((await call('POST', '/api/family-card/check',
      { body: {} })).status, 401);
    const fcCheck = await call('POST', '/api/family-card/check', {
      headers: adminHeaders,
      body: { head_nid: '19901234567890123', head_dob: '1990-01-02' },
    });
    assert.ok([200, 503].includes(fcCheck.status));
    if (fcCheck.status === 503) {
      assert.equal(fcCheck.json.code, 'store_unavailable');
    }
    // Saved-family list/Profile/JSON: issued Admin session only,
    // exact JSON auth reason (never a misleading empty list).
    const fcListAnon = await call('GET', '/api/admin/family-card?limit=100');
    assert.equal(fcListAnon.status, 401);
    assert.equal(fcListAnon.json.code, 'unauthorized');
    assert.match(fcListAnon.json.error, /Admin login session/);
    const fcListAdmin = await call('GET', '/api/admin/family-card?limit=100',
      { headers: adminHeaders });
    assert.ok([200, 503].includes(fcListAdmin.status),
      'admin family-card list reaches registry');
    if (fcListAdmin.status === 200) {
      assert.ok(Array.isArray(fcListAdmin.json.families));
      assert.equal(fcListAdmin.json.count, fcListAdmin.json.families.length);
    }
    // Saved-family Profile/JSON: issued Admin session only.
    const fcId = 'fcfam_' + 'a'.repeat(64);
    for (const suffix of ['', '/json']) {
      assert.equal((await call('GET',
        `/api/admin/family-card/${fcId}${suffix}`)).status, 401);
      const adminRead = await call('GET',
        `/api/admin/family-card/${fcId}${suffix}`,
        { headers: adminHeaders });
      assert.ok([404, 503].includes(adminRead.status),
        `admin family-card${suffix} reaches registry`);
    }
    assert.equal((await call('POST',
      `/api/admin/family-card/${fcId}/json`,
      { headers: adminHeaders })).status, 405);
    // Identity guard answers before the 405 fallback anonymously;
    // past the guard the known path is 405.
    assert.equal((await call('GET', '/api/nid/mobile')).status, 401);
    assert.equal(
      (await call('GET', '/api/nid/mobile', { headers: adminHeaders })).status, 405);
    assert.equal((await call('GET', '/api/nope')).status, 404);
  });
});
