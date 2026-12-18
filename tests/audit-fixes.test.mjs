// Audit-fix regressions (P1-P3): SSRF, login throttle, public
// usage/models, identity rate limits, CORS narrowing, device-off
// panel guard, ?key= deprecation, encrypted identity blobs,
// one-attempt OCR guess, bounded e-Passport queue, protocol error
// shapes, /admin routing, docs and UI accessibility/polling wins.
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
const read = (...parts) => fs.readFileSync(path.join(ROOT, ...parts), 'utf8');

process.env.GEMINIWEB_DATA_DIR = fs.mkdtempSync(
  path.join(os.tmpdir(), 'geminiweb-audit-unit-'),
);
process.env.APP_PASSWORD = 'api-key-audit';
process.env.ADMIN_PASSWORD = 'admin-pass-audit';
process.env.IDENTITY_SESSION_SECRET = 'identity-secret-audit';
delete process.env.SESSION_SECRET;

const images = await import('../src/images.mjs');
const httpHelpers = await import('../src/http.mjs');
const auth = await import('../src/auth.mjs');
const identity = await import('../src/identity.mjs');
const epassport = await import('../src/epassport.mjs');
const rateLimit = await import('../src/rate-limit.mjs');

const PNG_1X1 = Buffer.from(
  'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==',
  'base64',
);

test('SSRF: private/localhost/link-local/metadata IPs and hostnames blocked', async () => {
  for (const ip of [
    '127.0.0.1', '10.0.0.5', '172.16.1.1', '172.31.255.255', '192.168.1.1',
    '169.254.169.254', '100.64.0.1', '0.0.0.0', '224.0.0.1', '::1', '::',
    'fe80::1', 'fd00::1', 'ff02::1', '::ffff:127.0.0.1', '::ffff:169.254.169.254',
  ]) {
    assert.equal(images.isBlockedIp(ip), true, ip);
  }
  for (const ip of ['8.8.8.8', '1.1.1.1', '172.32.0.1', '2606:4700:4700::1111']) {
    assert.equal(images.isBlockedIp(ip), false, ip);
  }
  let fetchCalls = 0;
  const fetchImpl = async () => { fetchCalls += 1; return new Response(PNG_1X1); };
  for (const url of [
    'http://127.0.0.1/x.png',
    'http://2130706433/x.png',
    'http://[::1]/x.png',
    'http://169.254.169.254/latest/meta-data/',
    'http://localhost/x.png',
    'http://foo.localhost/x.png',
    'http://metadata.google.internal/x.png',
    'http://printer.local/x.png',
    'https://user:pass@example.com/x.png',
  ]) {
    await assert.rejects(
      () => images.stageImageUrl(url, 1, { fetchImpl }),
      /not allowed/i,
      url,
    );
  }
  assert.equal(fetchCalls, 0, 'blocked URLs never reach fetch');
});

test('SSRF: DNS resolving private and redirect-to-private are revalidated', async () => {
  const publicLookup = async () => [{ address: '93.184.216.34', family: 4 }];
  const privateLookup = async () => [{ address: '10.1.2.3', family: 4 }];
  await assert.rejects(
    () => images.stageImageUrl('https://example.com/x.png', 1, {
      lookupImpl: privateLookup,
      fetchImpl: async () => new Response(PNG_1X1),
    }),
    /not allowed/i,
  );
  let calls = 0;
  await assert.rejects(
    () => images.stageImageUrl('https://example.com/x.png', 1, {
      lookupImpl: publicLookup,
      fetchImpl: async () => {
        calls += 1;
        return new Response(null, {
          status: 302,
          headers: { Location: 'http://127.0.0.1/admin' },
        });
      },
    }),
    /not allowed/i,
  );
  assert.equal(calls, 1);
  const ok = await images.stageImageUrl('https://example.com/x.png', 1, {
    lookupImpl: publicLookup,
    fetchImpl: async () => new Response(PNG_1X1, {
      headers: { 'Content-Type': 'image/png' },
    }),
  });
  assert.equal(ok.mime, 'image/png');
});

test('SSRF: remote image size cap enforced while streaming', async () => {
  const publicLookup = async () => [{ address: '93.184.216.34', family: 4 }];
  // Declared length over the cap: rejected without reading the body.
  await assert.rejects(
    () => images.stageImageUrl('https://example.com/big.png', 1, {
      lookupImpl: publicLookup,
      maxBytes: 10,
      fetchImpl: async () => new Response(PNG_1X1, {
        headers: { 'Content-Length': '99999999' },
      }),
    }),
    /exceeds/i,
  );
  // Chunked body crossing the cap mid-stream: cancelled, not buffered whole.
  let cancelled = false;
  const stream = new ReadableStream({
    start(controller) {
      controller.enqueue(PNG_1X1);
      controller.enqueue(Buffer.alloc(64, 1));
    },
    cancel() { cancelled = true; },
  });
  await assert.rejects(
    () => images.stageImageUrl('https://example.com/big.png', 1, {
      lookupImpl: publicLookup,
      maxBytes: 10,
      fetchImpl: async () => new Response(stream),
    }),
    /exceeds/i,
  );
  assert.equal(cancelled, true);
});

test('CORS: credentialed CORS narrowed to known origins', () => {
  const req = (origin, host = 'gateway.example.com') => ({
    headers: { ...(origin ? { origin } : {}), host },
  });
  for (const origin of [
    'https://atikhasan169.github.io',
    'https://fc.bhata.gov.bd',
    'https://bhata.gov.bd',
    'http://localhost:5173',
    'http://127.0.0.1:8080',
    'https://gateway.example.com',
  ]) {
    const headers = httpHelpers.corsHeaders(req(origin));
    assert.equal(headers['Access-Control-Allow-Origin'], origin, origin);
    assert.equal(headers['Access-Control-Allow-Credentials'], 'true', origin);
  }
  for (const origin of [
    'https://evil.example.com',
    'https://bhata.gov.bd.evil.example.com',
    'https://notbhata.gov.bd',
    'null',
  ]) {
    const headers = httpHelpers.corsHeaders(req(origin));
    assert.equal(headers['Access-Control-Allow-Origin'], undefined, origin);
    assert.equal(headers['Access-Control-Allow-Credentials'], undefined, origin);
  }
  const noOrigin = httpHelpers.corsHeaders(req(null));
  assert.equal(noOrigin['Access-Control-Allow-Origin'], undefined);
  assert.equal(httpHelpers.isPanelOrigin('https://fc.bhata.gov.bd'), true);
  assert.equal(httpHelpers.isPanelOrigin('https://atikhasan169.github.io'), true);
  assert.equal(httpHelpers.isPanelOrigin('https://gateway.example.com'), false);
  assert.equal(httpHelpers.isPanelOrigin('http://localhost:5173'), false);
});

test('auth: ?key= is API-key-only deprecation, never Admin', () => {
  const req = (query) => ({
    headers: {},
    url: new URL(`http://x.test/api/usage?${query}`),
  });
  const viaApiKey = auth.authenticate(req('key=api-key-audit'));
  assert.equal(viaApiKey.authenticated, true);
  assert.equal(viaApiKey.admin, false);
  const viaAdmin = auth.authenticate(req('key=admin-pass-audit'));
  assert.equal(viaAdmin.authenticated, false);
  assert.equal(viaAdmin.admin, false);
  // Header credentials unchanged.
  assert.equal(auth.adminPasswordMatches(' admin-pass-audit '), true);
  assert.equal(auth.adminPasswordMatches('admin-pass-audiu'), false);
  assert.equal(auth.apiKeyMatches('api-key-audit'), true);
});

test('auth: login throttle is per-IP and temporary; logout revokes token', () => {
  let now = 1_000_000;
  const throttle = auth.createLoginThrottle({
    maxFailures: 3, windowMs: 60_000, blockMs: 30_000, now: () => now,
  });
  assert.equal(throttle.check('1.2.3.4').blocked, false);
  throttle.recordFailure('1.2.3.4');
  throttle.recordFailure('1.2.3.4');
  assert.equal(throttle.check('1.2.3.4').blocked, false);
  throttle.recordFailure('1.2.3.4');
  const blocked = throttle.check('1.2.3.4');
  assert.equal(blocked.blocked, true);
  assert.ok(blocked.retryAfter >= 1 && blocked.retryAfter <= 30);
  assert.equal(throttle.check('5.6.7.8').blocked, false, 'other IPs unaffected');
  now += 31_000;
  assert.equal(throttle.check('1.2.3.4').blocked, false, 'no permanent lockout');
  throttle.recordFailure('1.2.3.4');
  throttle.recordSuccess('1.2.3.4');
  assert.equal(throttle.check('1.2.3.4').blocked, false);

  const token = auth.issueSessionToken();
  assert.equal(auth.verifySessionToken(token), true);
  auth.revokeSessionToken(token);
  assert.equal(auth.verifySessionToken(token), false, 'revoked on logout');
  const fresh = auth.issueSessionToken();
  assert.equal(auth.verifySessionToken(fresh), true, 'remembered login still works');
});

test('rate limiter: fixed window with retry-after', () => {
  let now = 0;
  const limiter = rateLimit.createRateLimiter({
    limit: 2, windowMs: 60_000, now: () => now,
  });
  assert.equal(limiter.hit('device:1').allowed, true);
  assert.equal(limiter.hit('device:1').allowed, true);
  const denied = limiter.hit('device:1');
  assert.equal(denied.allowed, false);
  assert.ok(denied.retryAfter >= 1);
  assert.equal(limiter.hit('device:2').allowed, true);
  now += 61_000;
  assert.equal(limiter.hit('device:1').allowed, true);
});

test('identity blob is encrypted, legacy signed blob rejected', () => {
  const blob = identity.issueSessionBlob({
    kind: 'nid', csrf: 'CSRF-SECRET-VALUE', cookies: [{ name: 'SID', value: 'cookie-secret' }],
    image_b64: 'aW1hZ2U=', mime: 'image/png',
  });
  assert.ok(!blob.includes('CSRF-SECRET-VALUE'));
  assert.ok(!blob.includes(Buffer.from('CSRF-SECRET-VALUE').toString('base64url')));
  assert.ok(!blob.includes('cookie-secret'));
  const payload = identity.verifySessionBlob(blob, 'nid');
  assert.equal(payload.csrf, 'CSRF-SECRET-VALUE');
  assert.ok(payload.jti, 'blob carries a one-attempt binding id');
  const parts = blob.split('.');
  const tampered = [...parts.slice(0, -1), `${parts.at(-1).slice(0, -2)}xx`].join('.');
  assert.throws(() => identity.verifySessionBlob(tampered, 'nid'), /session expired/);
  // Legacy plaintext signed format no longer accepted.
  const legacyBody = Buffer.from(JSON.stringify({
    kind: 'nid', csrf: 'x', exp: Math.floor(Date.now() / 1000) + 600,
  })).toString('base64url');
  assert.throws(
    () => identity.verifySessionBlob(`${legacyBody}.AAAA`, 'nid'),
    /session expired/,
  );
});

test('identity OCR guess is bound to one attempt per session', async () => {
  const blob = identity.issueSessionBlob({
    kind: 'nid', csrf: 'x', cookies: [], image_b64: 'aW1hZ2U=', mime: 'image/png',
  });
  let ocrCalls = 0;
  const ocrImpl = async () => { ocrCalls += 1; return '{"captcha":"AB12"}'; };
  const first = await identity.nidGuess(blob, ocrImpl);
  assert.equal(first.captcha_guess, 'AB12');
  assert.equal(first.ocr_ok, true);
  const second = await identity.nidGuess(blob, ocrImpl);
  assert.equal(second.ocr_ok, false);
  assert.equal(second.ocr_error, 'already_guessed');
  assert.equal(ocrCalls, 1, 'second guess never burns OCR again');
});

test('e-Passport queue is bounded with a busy signal', async () => {
  const queue = epassport.createBoundedCheckQueue(2);
  let release;
  const gate = new Promise((resolve) => { release = resolve; });
  const first = queue.enqueue(async () => { await gate; return 'one'; });
  const second = queue.enqueue(async () => 'two');
  assert.ok(first && second);
  assert.equal(queue.enqueue(async () => 'three'), null, 'over capacity is busy');
  release();
  assert.equal(await first, 'one');
  assert.equal(await second, 'two');
  const third = queue.enqueue(async () => 'three');
  assert.equal(await third, 'three');
  const server = read('server.mjs');
  assert.match(server, /epassportNidCheck/);
  const src = read('src', 'epassport.mjs');
  assert.match(src, /code: 'busy'|"busy"|'busy'/);
});

test('docs: no ?key= password, current models/APIs/timeouts', () => {
  const docs = read('ui', 'src', 'components', 'DocsView.tsx');
  assert.doesNotMatch(docs, /\?key=/);
  assert.match(docs, /22/);
  assert.match(docs, /240/);
  assert.match(docs, /\/api\/ai\/socket/);
  assert.match(docs, /\/api\/nid\/mobile/);
  assert.match(docs, /identity/i);
  const readme = read('README.md');
  assert.match(readme, /22/);
  assert.match(readme, /240/);
  assert.match(readme, /\/api\/ai\/socket/);
  assert.match(readme, /\/api\/nid\/mobile/);
  assert.match(readme, /deprecated/i);
  assert.doesNotMatch(readme, /12 h HMAC/);
});

test('ui: reduced motion, aria-current, theme flash, /admin, polling, lazy views', () => {
  assert.match(read('ui', 'src', 'index.css'), /prefers-reduced-motion/);
  assert.match(read('ui', 'src', 'components', 'TopBar.tsx'), /aria-current/);
  const html = read('ui', 'index.html');
  assert.match(html, /gemini_gateway_theme/);
  assert.ok(
    html.indexOf('gemini_gateway_theme') < html.indexOf('id="root"'),
    'theme script runs before first paint',
  );
  const app = read('ui', 'src', 'App.tsx');
  assert.match(app, /pathname/);
  assert.match(app, /['"]\/admin['"]/);
  assert.match(app, /lazy\(/);
  // Usage polling only when authenticated and on a view that shows it:
  // Models view, or Admin with the usage section expanded.
  assert.match(
    app,
    /activeView === 'models' \|\| \(activeView === 'admin' && Boolean\(openAdminSections\.usage\)\)/,
  );
  assert.doesNotMatch(app, /fetch\('\/api\/usage'\)/);
  assert.doesNotMatch(app, /fetch\(\s*forceRefresh \? `\/api\/models\?refresh=1[^)]*\)\s*\)/);
});

async function withServer(fn) {
  const port = 19400 + Math.floor(Math.random() * 300);
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'geminiweb-audit-'));
  const stubBinary = path.join(dataDir, 'stub-binary.mjs');
  fs.writeFileSync(stubBinary, `
import fs from 'node:fs';
import http from 'node:http';
const args = process.argv.slice(2);
const configPath = args[args.indexOf('--config') + 1];
const config = JSON.parse(fs.readFileSync(configPath, 'utf8'));
http.createServer((req, res) => {
  if (req.url === '/v1/models') {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ data: [{ id: 'gemini-3.6-flash' }] }));
    return;
  }
  res.writeHead(404, { 'Content-Type': 'application/json' });
  res.end('{}');
}).listen(config.port, '127.0.0.1');
`);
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
      APP_PASSWORD: 'api-key-audit',
      ADMIN_PASSWORD: 'admin-pass-audit',
      GEMINIWEB_DATA_DIR: dataDir,
      GEMINIWEB_BACKEND_PORT: String(port + 1000),
      GEMINIWEB_BINARY_PATH: stubBinary,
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

test('live: usage/models auth, CORS, panel device guard, error shapes', async () => {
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
      return { status: res.status, json, text, headers: res.headers };
    };
    const apiKey = { Authorization: 'Bearer api-key-audit' };

    // Health + auth status stay minimal/public.
    assert.equal((await call('GET', '/api/health')).status, 200);
    const status = await call('GET', '/api/auth/status');
    assert.equal(status.status, 200);
    assert.equal(status.json.authenticated, false);

    // Detailed usage requires auth; API key (Playground) still works.
    assert.equal((await call('GET', '/api/usage')).status, 401);
    assert.equal((await call('GET', '/api/usage', { headers: apiKey })).status, 200);

    // Models list public without detailed usage; refresh requires auth.
    const models = await call('GET', '/api/models');
    assert.equal(models.status, 200);
    assert.equal(models.json.usage, undefined);
    assert.equal(models.json.accountSlot, '');
    assert.ok(models.json.models.every((m) => m.usage === undefined));
    assert.equal((await call('GET', '/api/models?refresh=1')).status, 401);
    const refreshed = await call('GET', '/api/models?refresh=1', { headers: apiKey });
    assert.equal(refreshed.status, 200);
    assert.ok(refreshed.json.usage, 'authenticated models carry usage');

    // CORS narrowing.
    const evil = await call('GET', '/api/health', {
      headers: { Origin: 'https://evil.example.com' },
    });
    assert.equal(evil.headers.get('access-control-allow-origin'), null);
    const bhata = await call('GET', '/api/health', {
      headers: { Origin: 'https://fc.bhata.gov.bd' },
    });
    assert.equal(bhata.headers.get('access-control-allow-origin'), 'https://fc.bhata.gov.bd');
    assert.equal(bhata.headers.get('access-control-allow-credentials'), 'true');

    // Device-off bypass closed for panel origins; non-panel API-key
    // and Playground (same-origin) generation are not device-gated.
    const panelGen = await call('POST', '/api/generate', {
      headers: { ...apiKey, Origin: 'https://fc.bhata.gov.bd' },
      body: {},
    });
    assert.equal(panelGen.status, 403);
    assert.equal(panelGen.json.code, 'device_required');
    const panelGithub = await call('POST', '/v1/chat/completions', {
      headers: { ...apiKey, Origin: 'https://atikhasan169.github.io' },
      body: { messages: [{ role: 'user', content: 'hi' }] },
    });
    assert.equal(panelGithub.status, 403);
    const directGen = await call('POST', '/api/generate', {
      headers: apiKey,
      body: {},
    });
    assert.equal(directGen.status, 400, 'non-browser API client reaches validation');
    const playgroundGen = await call('POST', '/api/generate', {
      headers: { ...apiKey, Origin: base },
      body: {},
    });
    assert.equal(playgroundGen.status, 400, 'Playground same-origin not device-gated');

    // Device status accepts POST body (PII out of query); GET query
    // compat fallback still answers (both 401 without a token).
    const statusPost = await call('POST', '/api/device/status', {
      body: { bhataUser: { id: '1', name: 'Test' }, sidebarCounts: { draftNew: 1 } },
    });
    assert.equal(statusPost.status, 401);
    assert.equal((await call('GET', '/api/device/status?bhataUserId=1')).status, 401);

    // /admin opens the SPA (public fallback here).
    const adminPage = await call('GET', '/admin');
    assert.equal(adminPage.status, 200);
    assert.match(adminPage.text, /Gemini Gateway/);

    // Protocol error shapes.
    const openai = await call('POST', '/v1/chat/completions', { body: {} });
    assert.equal(openai.status, 401);
    assert.equal(openai.json.error.type, 'authentication_error');
    const claude = await call('POST', '/v1/messages', { body: {} });
    assert.equal(claude.status, 401);
    assert.equal(claude.json.type, 'error');
    assert.equal(claude.json.error.type, 'authentication_error');
    const gemini = await call(
      'POST', '/v1beta/models/gemini-3.6-flash:generateContent', { body: {} },
    );
    assert.equal(gemini.status, 401);
    assert.equal(gemini.json.error.code, 401);
    assert.equal(gemini.json.error.status, 'UNAUTHENTICATED');
    const openaiBad = await call('POST', '/v1/chat/completions', {
      headers: apiKey, body: {},
    });
    assert.equal(openaiBad.status, 400);
    assert.equal(openaiBad.json.error.type, 'invalid_request_error');
    const geminiBad = await call(
      'POST', '/v1beta/models/gemini-3.6-flash:generateContent',
      { headers: apiKey, body: { contents: [] } },
    );
    assert.equal(geminiBad.status, 400);
    assert.equal(geminiBad.json.error.status, 'INVALID_ARGUMENT');
  });
});

test('live: login throttle, logout revocation, identity rate limit', async () => {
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
      return { status: res.status, json, headers: res.headers };
    };

    // Brute-force throttle: 10 failures from one IP, then even the
    // correct password is temporarily refused from that IP only.
    const attacker = { 'X-Forwarded-For': '203.0.113.9' };
    for (let i = 0; i < 10; i++) {
      const res = await call('POST', '/api/login', {
        headers: attacker, body: { password: 'wrong' },
      });
      assert.equal(res.status, 401, `failure ${i + 1}`);
    }
    const blocked = await call('POST', '/api/login', {
      headers: attacker, body: { password: 'admin-pass-audit' },
    });
    assert.equal(blocked.status, 429);
    assert.ok(Number(blocked.headers.get('retry-after')) >= 1);
    const owner = await call('POST', '/api/login', {
      headers: { 'X-Forwarded-For': '198.51.100.7' },
      body: { password: 'admin-pass-audit' },
    });
    assert.equal(owner.status, 200, 'no global lockout DoS');
    const token = owner.json.adminToken;
    assert.ok(token);
    const adminHeaders = { Authorization: `Bearer ${token}` };
    assert.equal(
      (await call('GET', '/api/admin/usage', { headers: adminHeaders })).status, 200,
    );

    // Identity/mobile rate limit per admin actor (invalid body never
    // reaches upstream; the 31st in a minute is refused).
    let last = null;
    for (let i = 0; i < 31; i++) {
      last = await call('POST', '/api/nid/mobile', {
        headers: adminHeaders, body: {},
      });
      if (i < 30) assert.equal(last.status, 400, `mobile ${i + 1}`);
    }
    assert.equal(last.status, 429);
    assert.equal(last.json.code, 'rate_limited');

    // Logout revokes the presented session token server-side.
    assert.equal(
      (await call('POST', '/api/logout', { headers: adminHeaders, body: {} })).status,
      200,
    );
    assert.equal(
      (await call('GET', '/api/admin/usage', { headers: adminHeaders })).status,
      401,
      'revoked token no longer opens Admin',
    );
    const relogin = await call('POST', '/api/login', {
      body: { password: 'admin-pass-audit' },
    });
    assert.equal(relogin.status, 200, 'remembered-login flow still works');
  });
});
