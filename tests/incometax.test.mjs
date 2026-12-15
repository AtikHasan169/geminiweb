// Income Tax login/refresh/mobile-check tests. Synthetic values only.
import test from 'node:test';
import assert from 'node:assert/strict';
import * as tax from '../src/incometax.mjs';

const ENV = { SESSION_SECRET: 'synthetic-secret' };

function memStore() {
  const docs = new Map();
  return {
    docs,
    loadDoc: async (id) => docs.get(id) || null,
    saveDoc: async (id, doc) => { docs.set(id, doc); },
    deleteDoc: async (id) => { docs.delete(id); },
    acquireLease: async (id, owner, ttlMs) => {
      const cur = docs.get(id);
      if (cur && cur.expires_at_ms > Date.now() && cur.owner !== owner) return false;
      docs.set(id, { _id: id, owner, expires_at_ms: Date.now() + ttlMs });
      return true;
    },
    releaseLease: async (id, owner) => {
      const cur = docs.get(id);
      if (cur && cur.owner === owner) docs.set(id, { ...cur, expires_at_ms: 0 });
    },
  };
}

function jsonRes(status, payload) {
  return new Response(JSON.stringify(payload),
    { status, headers: { 'Content-Type': 'application/json' } });
}

function bundle(access = 'access-1', refresh = 'refresh-1', expiresAt) {
  return {
    status: 'SUCCESS',
    data: {
      accessToken: access,
      refreshToken: refresh,
      ...(expiresAt ? { expiresAt } : {}),
      type: 4,
      userName: '01712345678',
    },
  };
}

test('save credentials encrypted, status never returns password', async () => {
  const store = memStore();
  const out = await tax.incometaxAdminSaveCredentials(
    { mobile: '01712345678', password: 'synthetic-pass' }, { store, env: ENV });
  assert.equal(out.status, 200);
  assert.equal(out.payload.has_credentials, true);
  assert.equal(JSON.stringify(out.payload).includes('synthetic-pass'), false);
  const doc = store.docs.get('active_session');
  assert.equal(JSON.stringify(doc).includes('synthetic-pass'), false);
  assert.equal(JSON.stringify(doc).includes('01712345678'), false);
});

test('login with number+password saves tokens, 90min fallback expiry', async () => {
  const store = memStore();
  const calls = [];
  const fetchImpl = async (url, init) => {
    calls.push({ url: String(url), body: JSON.parse(init.body) });
    return jsonRes(200, bundle());
  };
  const before = Date.now();
  const out = await tax.incometaxAdminLogin(
    { mobile: '01712345678', password: 'synthetic-pass' },
    { store, env: ENV, fetchImpl });
  assert.equal(out.status, 200);
  assert.equal(out.payload.login_ok, true);
  assert.ok(calls[0].url.endsWith('/api/auth-service/open-api/public-login'));
  assert.deepEqual(calls[0].body,
    { mobile: '01712345678', countryCode: '+88', password: 'synthetic-pass' });
  const expires = Date.parse(out.payload.access_expires_at);
  assert.ok(expires - before >= 89 * 60_000 && expires - before <= 91 * 60_000);
  assert.equal(out.payload.token_lifetime_minutes, 90);
  assert.equal(JSON.stringify(out.payload).includes('access-1'), false);
});

test('login OTP flow: otp_required then verify-otp saves session', async () => {
  const store = memStore();
  const calls = [];
  const fetchImpl = async (url, init) => {
    calls.push({ url: String(url), body: JSON.parse(init.body) });
    if (String(url).endsWith('/public-login')) {
      return jsonRes(200, { status: 'SUCCESS', data: { userName: '01712345678', otpMessage: 'OTP sent' } });
    }
    return jsonRes(200, bundle('access-otp', 'refresh-otp'));
  };
  const login = await tax.incometaxAdminLogin(
    { mobile: '01712345678', password: 'synthetic-pass' }, { store, env: ENV, fetchImpl });
  assert.equal(login.payload.otp_required, true);
  const verify = await tax.incometaxAdminVerifyOtp({ otp: '123456' }, { store, env: ENV, fetchImpl });
  assert.equal(verify.payload.login_ok, true);
  assert.ok(calls[1].url.endsWith('/api/auth-service/open-api/register/verify-otp'));
  assert.deepEqual(calls[1].body, { userName: '01712345678', otp: '123456' });
});

test('captcha-blocked login surfaces exact needs-admin-login', async () => {
  const store = memStore();
  const fetchImpl = async () => jsonRes(400,
    { status: 'FAILED', message: 'Captcha verification failed' });
  const out = await tax.incometaxAdminLogin(
    { mobile: '01712345678', password: 'synthetic-pass' }, { store, env: ENV, fetchImpl });
  assert.equal(out.status, 502);
  assert.equal(out.payload.code, 'captcha_required');
  assert.equal(out.payload.needs_admin_login, true);
  const status = await tax.incometaxAdminStatus({ store, env: ENV });
  assert.equal(status.payload.needs_admin_login, true);
  assert.match(status.payload.last_error, /captcha/i);
});

test('refresh rotates tokens and persists before expiry', async () => {
  const store = memStore();
  const soon = new Date(Date.now() + 60_000).toISOString();
  let fetchImpl = async () => jsonRes(200, bundle('access-old', 'refresh-old', soon));
  await tax.incometaxAdminLogin(
    { mobile: '01712345678', password: 'synthetic-pass' }, { store, env: ENV, fetchImpl });
  const calls = [];
  fetchImpl = async (url, init) => {
    calls.push({ url: String(url), body: JSON.parse(init.body) });
    return jsonRes(200, bundle('access-new', 'refresh-new',
      new Date(Date.now() + 90 * 60_000).toISOString()));
  };
  const token = await tax.incometaxAccessToken({ store, env: ENV, fetchImpl });
  assert.equal(token, 'access-new');
  assert.ok(calls[0].url.endsWith('/api/auth-service/refresh-token'));
  assert.deepEqual(calls[0].body, { refreshToken: 'refresh-old' });
  // Next call uses the fresh token without another refresh.
  const token2 = await tax.incometaxAccessToken({
    store, env: ENV,
    fetchImpl: async () => { throw new Error('must not fetch'); },
  });
  assert.equal(token2, 'access-new');
});

test('refresh failure re-logs in with stored number/password', async () => {
  const store = memStore();
  const soon = new Date(Date.now() + 60_000).toISOString();
  await tax.incometaxAdminLogin(
    { mobile: '01712345678', password: 'synthetic-pass' },
    { store, env: ENV, fetchImpl: async () => jsonRes(200, bundle('a1', 'r1', soon)) });
  const calls = [];
  const fetchImpl = async (url) => {
    calls.push(String(url));
    if (String(url).endsWith('/refresh-token')) {
      return jsonRes(401, { status: 'FAILED', message: 'Refresh token expired' });
    }
    return jsonRes(200, bundle('access-relogin', 'refresh-relogin'));
  };
  const token = await tax.incometaxAccessToken({ store, env: ENV, fetchImpl });
  assert.equal(token, 'access-relogin');
  assert.equal(calls.length, 2);
  assert.ok(calls[1].endsWith('/public-login'));
});

test('refresh+relogin captcha wall marks needs-admin-login, backoff holds', async () => {
  const store = memStore();
  const soon = new Date(Date.now() + 60_000).toISOString();
  await tax.incometaxAdminLogin(
    { mobile: '01712345678', password: 'synthetic-pass' },
    { store, env: ENV, fetchImpl: async () => jsonRes(200, bundle('a1', 'r1', soon)) });
  let loginAttempts = 0;
  const fetchImpl = async (url) => {
    if (String(url).endsWith('/refresh-token')) {
      return jsonRes(401, { status: 'FAILED', message: 'Refresh token expired' });
    }
    loginAttempts += 1;
    return jsonRes(400, { status: 'FAILED', message: 'Captcha required' });
  };
  await assert.rejects(
    () => tax.incometaxAccessToken({ store, env: ENV, fetchImpl }),
    (err) => err.code === 'needs_admin_login' && /captcha/i.test(err.message));
  await assert.rejects(
    () => tax.incometaxAccessToken({ store, env: ENV, fetchImpl }),
    (err) => err.code === 'needs_admin_login');
  assert.equal(loginAttempts, 1);
});

test('seed refresh token validated by immediate refresh', async () => {
  const store = memStore();
  const fetchImpl = async (url, init) => {
    assert.ok(String(url).endsWith('/refresh-token'));
    assert.deepEqual(JSON.parse(init.body), { refreshToken: 'seed-refresh' });
    return jsonRes(200, bundle('access-seed', 'refresh-seed'));
  };
  const out = await tax.incometaxAdminSeedRefreshToken(
    { refresh_token: 'seed-refresh' }, { store, env: ENV, fetchImpl });
  assert.equal(out.status, 200);
  assert.equal(out.payload.seed_saved, true);
  assert.equal(JSON.stringify(out.payload).includes('seed-refresh'), false);
});

test('mobile check panel verdict minimal; Admin gets full profile + photo', async () => {
  const store = memStore();
  await tax.incometaxAdminLogin(
    { mobile: '01712345678', password: 'synthetic-pass' },
    { store, env: ENV, fetchImpl: async () => jsonRes(200, bundle()) });
  const calls = [];
  const fetchImpl = async (url, init) => {
    calls.push({ url: String(url), init, body: JSON.parse(init.body) });
    return jsonRes(200, {
      status: 'SUCCESS',
      message: 'NID and phone verified successfully. OTP has been sent.',
      data: {
        name: 'SYNTHETIC PERSON', nameEn: 'SYNTHETIC PERSON',
        pin: '00000000000000000', photo: 'base64photo',
        permanentAddress: { district: 'X' }, father: 'F', mother: 'M',
      },
    });
  };
  const out = await tax.incometaxMobileCheck(
    { nid: '123456789012', dob: '1990-01-15', mobile: '01712345678' },
    { store, env: ENV, fetchImpl });
  assert.deepEqual(out, {
    success: true, belongs: true, name: 'SYNTHETIC PERSON',
    source: 'income-tax', otp_sent: true,
  });
  assert.ok(calls[0].url.endsWith(
    '/api/public-service/tin-application/individual/verify-nid-and-phone'));
  assert.deepEqual(calls[0].body, {
    nationalId: '123456789012',
    nidDateOfBirth: '1990-01-15',
    mobileNumber: '+8801712345678',
  });
  assert.equal(calls[0].init.headers.Authorization, 'Bearer access-1');
  const adminOut = await tax.incometaxMobileCheck(
    { nid: '123456789012', dob: '1990-01-15', mobile: '01712345678' },
    { store, env: ENV, fetchImpl, includeProfile: true });
  assert.equal(adminOut.profile.photo, 'base64photo');
  assert.equal(adminOut.profile.pin, '00000000000000000');
  assert.equal(adminOut.profile.father, 'F');
  assert.deepEqual(adminOut.profile.permanentAddress, { district: 'X' });
});

test('mobile check mismatch and 401 renew-retry once', async () => {
  const store = memStore();
  await tax.incometaxAdminLogin(
    { mobile: '01712345678', password: 'synthetic-pass' },
    { store, env: ENV, fetchImpl: async () => jsonRes(200, bundle()) });
  let verifyCalls = 0;
  const fetchImpl = async (url) => {
    if (String(url).endsWith('/refresh-token')) {
      return jsonRes(200, bundle('access-2', 'refresh-2'));
    }
    verifyCalls += 1;
    if (verifyCalls === 1) return jsonRes(401, { status: 'FAILED', message: 'Unauthorized' });
    return jsonRes(200, { status: 'FAILED', message: 'Phone number does not match NID' });
  };
  const out = await tax.incometaxMobileCheck(
    { nid: '1234567890', dob: '1990-01-15', mobile: '01712345678' },
    { store, env: ENV, fetchImpl });
  assert.equal(out.success, false);
  assert.equal(out.belongs, false);
  assert.match(out.error, /does not match/);
  assert.equal(verifyCalls, 2);
});

test('reset clears credentials and session', async () => {
  const store = memStore();
  await tax.incometaxAdminSaveCredentials(
    { mobile: '01712345678', password: 'synthetic-pass' }, { store, env: ENV });
  const out = await tax.incometaxAdminReset({ store, env: ENV });
  assert.equal(out.payload.configured, false);
  assert.equal(await tax.incometaxConfigured({ store, env: ENV }), false);
});

test('successful verify saved encrypted in Mongo, dedupe + history, Admin read', async () => {
  const store = memStore();
  const profileStore = memStore();
  profileStore.listDocs = async () => [...profileStore.docs.values()];
  await tax.incometaxAdminLogin(
    { mobile: '01712345678', password: 'synthetic-pass' },
    { store, env: ENV, fetchImpl: async () => jsonRes(200, bundle()) });
  const fetchImpl = async () => jsonRes(200, {
    status: 'SUCCESS',
    message: 'NID and phone verified successfully. OTP has been sent.',
    data: {
      name: 'SYNTHETIC PERSON', nameEn: 'SYNTHETIC PERSON',
      dateOfBirth: '1990-01-15',
      nationalId: '123456789012', pin: '19901234567890123',
      photo: 'base64photo', father: 'F', mother: 'M',
      permanentAddress: { district: 'X' },
    },
  });
  const opts = { store, profileStore, env: ENV, fetchImpl };
  const first = await tax.incometaxMobileCheck(
    { nid: '123456789012', dob: '1990-01-15', mobile: '01712345678' }, opts);
  assert.equal(first.source, 'income-tax');
  assert.equal(first.otp_sent, true);
  // Same NID+DOB+mobile: MongoDB answer, no upstream call, no OTP.
  const cached = await tax.incometaxMobileCheck(
    { nid: '123456789012', dob: '1990-01-15', mobile: '01712345678' },
    { ...opts, fetchImpl: async () => { throw new Error('must not call upstream'); } });
  assert.equal(cached.source, 'database');
  assert.equal(cached.cached, true);
  assert.equal(cached.otp_sent, false);
  // Different mobile: upstream verify again, same record updated.
  const other = await tax.incometaxMobileCheck(
    { nid: '123456789012', dob: '1990-01-15', mobile: '01812345678' }, opts);
  assert.equal(other.source, 'income-tax');
  assert.equal(profileStore.docs.size, 1);
  const doc = [...profileStore.docs.values()][0];
  assert.equal(doc.check_count, 3);
  assert.match(doc.nid_hash, /^[a-f0-9]{64}$/);
  assert.equal(JSON.stringify(doc).includes('123456789012'), false);
  assert.equal(JSON.stringify(doc).includes('base64photo'), false);
  const list = await tax.incometaxAdminProfiles(
    { profileStore, profileCollection: { find: () => ({ sort: () => ({ limit: () => ({ toArray: async () => [...profileStore.docs.values()] }) }) }) }, env: ENV });
  assert.equal(list.payload.profiles.length, 1);
  assert.equal(list.payload.profiles[0].check_count, 3);
  assert.equal(list.payload.profiles[0].has_photo, true);
  const one = await tax.incometaxAdminProfile(doc._id, { profileStore, env: ENV });
  assert.equal(one.payload.profile.photo, 'base64photo');
  assert.equal(one.payload.history.length, 3);
  assert.equal(one.payload.history[1].source, 'database');
  assert.equal(one.payload.checked_mobile, '+8801812345678');
});

test('upstream network failure shows step and cause, HTTP error shows status/message', async () => {
  const store = memStore();
  const down = async () => {
    throw Object.assign(new TypeError('fetch failed'),
      { cause: Object.assign(new Error('read ECONNRESET'), { code: 'ECONNRESET' }) });
  };
  const out = await tax.incometaxAdminLogin(
    { mobile: '01712345678', password: 'synthetic-pass' },
    { store, env: ENV, fetchImpl: down });
  assert.match(out.payload.error, /login failed: site unreachable via direct egress, attempted secure\.incometax\.gov\.bd:443 \(ECONNRESET: read ECONNRESET\)/);
  assert.equal(out.payload.upstream.step, 'login');
  assert.equal(out.payload.upstream.attempted, 'secure.incometax.gov.bd:443');
  assert.equal(out.payload.upstream.transport.mode, 'direct');
  const http = await tax.incometaxAdminLogin(
    { mobile: '01712345678', password: 'synthetic-pass' },
    { store, env: ENV, fetchImpl: async () => jsonRes(503, { errorMessage: 'Service unavailable' }) });
  assert.match(http.payload.error, /HTTP 503: Service unavailable/);
  assert.equal(http.payload.upstream.step, 'login');
  assert.equal(http.payload.upstream.status, 503);
});

test('proxy config/status exact, credentials never returned', async () => {
  const store = memStore();
  const env = { ...ENV, INCOMETAX_PROXY_URL: 'socks5://user:secret@proxy.example:1080' };
  assert.deepEqual(
    (({ configured, mode, protocol, host, port, valid }) => ({ configured, mode, protocol, host, port, valid }))(tax.incometaxProxyConfig({ env })),
    { configured: true, mode: 'proxy', protocol: 'socks5', host: 'proxy.example', port: 1080, valid: true });
  const status = await tax.incometaxAdminStatus({ store, env });
  assert.equal(status.payload.transport.mode, 'proxy');
  assert.equal(JSON.stringify(status.payload).includes('secret'), false);
  const bad = await tax.incometaxAdminStatus({ store, env: { ...ENV, INCOMETAX_PROXY_URL: 'ftp://x' } });
  assert.equal(bad.payload.transport.valid, false);
});

test('Admin proxy saved encrypted, wins over env, clear falls back to env', async () => {
  const store = memStore();
  const env = { ...ENV, INCOMETAX_PROXY_URL: 'http://env.example:8080' };
  const saved = await tax.incometaxAdminSaveProxy(
    { proxy_url: 'proxy.example:1088@synthetic-user:synthetic-pass' },
    { store, env });
  assert.equal(saved.status, 200);
  assert.equal(saved.payload.proxy_saved, true);
  assert.equal(saved.payload.transport.source, 'admin');
  assert.equal(saved.payload.transport.protocol, 'socks5');
  assert.equal(saved.payload.transport.host, 'proxy.example');
  assert.equal(saved.payload.transport.port, 1088);
  assert.equal(saved.payload.transport.has_stored_proxy, true);
  assert.equal(JSON.stringify(saved.payload).includes('synthetic-pass'), false);
  assert.equal(JSON.stringify(saved.payload).includes('synthetic-user'), false);
  const doc = store.docs.get('active_session');
  assert.equal(JSON.stringify(doc).includes('synthetic-pass'), false);
  assert.equal(JSON.stringify(doc).includes('proxy.example'), false);
  const status = await tax.incometaxAdminStatus({ store, env });
  assert.equal(status.payload.transport.source, 'admin');
  const replaced = await tax.incometaxAdminSaveProxy(
    { proxy_url: 'socks5://other.example:1080' }, { store, env });
  assert.equal(replaced.payload.transport.host, 'other.example');
  const cleared = await tax.incometaxAdminClearProxy({ store, env });
  assert.equal(cleared.payload.proxy_cleared, true);
  assert.equal(cleared.payload.transport.source, 'env');
  assert.equal(cleared.payload.transport.host, 'env.example');
  assert.equal(cleared.payload.transport.has_stored_proxy, false);
  const invalid = await tax.incometaxAdminSaveProxy(
    { proxy_url: 'ftp://proxy.example:21' }, { store, env });
  assert.equal(invalid.status, 400);
});

test('proxy test shows exact target result and exit country, entered proxy not saved', async () => {
  const store = memStore();
  const calls = [];
  const fetchImpl = async (url) => {
    calls.push(String(url));
    if (String(url).includes('ipwho.is')) {
      return jsonRes(200, {
        success: true, ip: '203.0.113.10', country: 'Bangladesh',
        country_code: 'BD', city: 'Dhaka',
      });
    }
    return new Response('<html>eTIN</html>', { status: 200 });
  };
  const out = await tax.incometaxAdminTestProxy(
    { proxy_url: 'socks5://synthetic-user:synthetic-pass@proxy.example:1088' },
    { store, env: ENV, fetchImpl });
  assert.equal(out.status, 200);
  assert.equal(out.payload.proxy_test.reachable, true);
  assert.equal(out.payload.proxy_test.http_status, 200);
  assert.equal(out.payload.proxy_test.transport.source, 'entered');
  assert.equal(out.payload.proxy_test.exit.country, 'Bangladesh');
  assert.equal(out.payload.proxy_test.exit.country_code, 'BD');
  assert.match(out.payload.message, /Income Tax reachable via socks5 proxy proxy\.example:1088 \(entered\): HTTP 200/);
  assert.equal(JSON.stringify(out.payload).includes('synthetic-pass'), false);
  const status = await tax.incometaxAdminStatus({ store, env: ENV });
  assert.equal(status.payload.transport.has_stored_proxy, false);
  assert.equal(calls.length, 2);
  const failed = await tax.incometaxAdminTestProxy(
    { proxy_url: 'socks5://proxy.example:1088' },
    {
      store, env: ENV,
      fetchImpl: async () => {
        throw Object.assign(new TypeError('fetch failed'),
          { cause: Object.assign(new Error('connect timeout'), { code: 'UND_ERR_CONNECT_TIMEOUT' }) });
      },
    });
  assert.equal(failed.status, 502);
  assert.match(failed.payload.error, /proxy test failed via socks5 proxy proxy\.example:1088 \(entered\), attempted secure\.incometax\.gov\.bd:443 \(UND_ERR_CONNECT_TIMEOUT: connect timeout\)/);
  assert.equal(failed.payload.proxy_test.reachable, false);
});

test('proxy parser: host:port@user:pass and socks5://user:pass@host:port both normalize', () => {
  const expected = 'socks5://alice:secret@203.0.113.9:1088';
  assert.equal(tax.normalizeProxyUrl('203.0.113.9:1088@alice:secret'), expected);
  assert.equal(tax.normalizeProxyUrl('socks5://alice:secret@203.0.113.9:1088'), expected);
  // Scheme added to the pasted form must not swap host and username
  // (previously produced host=<username>, ENOTFOUND).
  assert.equal(tax.normalizeProxyUrl('socks5://203.0.113.9:1088@alice:secret'), expected);
  assert.equal(
    tax.normalizeProxyUrl('proxy.example:1088@alice:secret'),
    'socks5://alice:secret@proxy.example:1088');
  assert.equal(
    tax.normalizeProxyUrl('socks5://proxy.example:1088@alice:secret'),
    'socks5://alice:secret@proxy.example:1088');
  const cfg = tax.incometaxProxyConfig(
    { env: { ...ENV, INCOMETAX_PROXY_URL: '203.0.113.9:1088@alice:secret' } });
  assert.equal(cfg.valid, true);
  assert.equal(cfg.host, '203.0.113.9');
  assert.equal(cfg.port, 1088);
});

test('proxy parser: bare-word host, missing password, ambiguous form give exact errors', async () => {
  for (const bad of [
    'socks5://alice:secret@test:1080',
    'test:1080',
    'test:1088@alice:secret',
  ]) {
    const parsed = tax.parseProxyUrl(bad);
    assert.equal(parsed.url, null, bad);
    assert.match(parsed.error, /not an IP address or domain name/);
    assert.equal(tax.normalizeProxyUrl(bad), null);
  }
  for (const missing of ['203.0.113.9:1088@alice', 'socks5://203.0.113.9:1088@alice']) {
    assert.match(tax.parseProxyUrl(missing).error, /Proxy password is missing/);
  }
  for (const ambiguous of [
    'proxy.example:1088@other.example:9999',
    'socks5://proxy.example:1088@other.example:9999',
  ]) {
    assert.match(tax.parseProxyUrl(ambiguous).error, /ambiguous/);
  }
  // Save/test surface the exact reason, never ENOTFOUND on a username.
  const store = memStore();
  const saved = await tax.incometaxAdminSaveProxy(
    { proxy_url: 'socks5://alice:secret@test:1080' }, { store, env: ENV });
  assert.equal(saved.status, 400);
  assert.match(saved.payload.error, /not an IP address or domain name/);
  assert.equal(JSON.stringify(saved.payload).includes('secret'), false);
  const tested = await tax.incometaxAdminTestProxy(
    { proxy_url: '203.0.113.9:1088@alice' }, { store, env: ENV });
  assert.equal(tested.status, 400);
  assert.match(tested.payload.error, /Proxy password is missing/);
  // A previously stored malformed proxy reports invalid with exact reason.
  const status = await tax.incometaxAdminStatus({
    store, env: { ...ENV, INCOMETAX_PROXY_URL: 'socks5://alice:secret@test:1080' },
  });
  assert.equal(status.payload.transport.valid, false);
  assert.match(status.payload.transport.error, /not an IP address or domain name/);
  assert.match(status.payload.transport.hint, /not an IP address or domain name/);
});
