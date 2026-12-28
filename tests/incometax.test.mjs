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

// Cap captcha stub: challenge/redeem answered here, solver stubbed,
// so login mocks below only see the login/refresh calls.
const capSolveStub = async () => ({
  solutions: [{ nonce: '1' }, { nonce: '2' }, { nonce: '3' }, { nonce: '4' },
    { instr: { i: 'x', state: 'y', d: {}, vp: [412, 915] } }],
  hashes: 10, durationMs: 5,
});
function capAware(fetchImpl) {
  return async (url, init) => {
    const u = String(url);
    if (u.endsWith('/checkhomosepense/challenge')) {
      return jsonRes(200, {
        token: 'synthetic-challenge', format: 2, behavior: true,
        expires: Date.now() + 120_000,
        challenges: [{ protocol: 'hashwx', payload: { c: 'a'.repeat(64), d: 2, n: 16 } }],
      });
    }
    if (u.endsWith('/checkhomosepense/redeem')) {
      const body = JSON.parse(init.body);
      assert.equal(body.token, 'synthetic-challenge');
      assert.equal(body.solutions.length, 5);
      return jsonRes(200, { success: true, token: 'synthetic-cap-token', expires: Date.now() + 120_000 });
    }
    return fetchImpl(url, init);
  };
}
const CAP_OPTS = { solveCapChallenge: capSolveStub };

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
    calls.push({ url: String(url), body: JSON.parse(init.body), headers: init.headers });
    return jsonRes(200, bundle());
  };
  const before = Date.now();
  const out = await tax.incometaxAdminLogin(
    { mobile: '01712345678', password: 'synthetic-pass' },
    { store, env: ENV, fetchImpl: capAware(fetchImpl), ...CAP_OPTS });
  assert.equal(out.status, 200);
  assert.equal(out.payload.login_ok, true);
  assert.ok(calls[0].url.endsWith('/api/auth-service/open-api/public-login'));
  assert.deepEqual(calls[0].body, {
    mobile: true, tin: false, userId: false,
    value: '01712345678', password: 'synthetic-pass', countryCode: '+88',
  });
  assert.equal(calls[0].headers.Origin, 'https://secure.incometax.gov.bd');
  assert.equal(calls[0].headers.Referer, 'https://secure.incometax.gov.bd/');
  assert.equal(calls[0].headers['Sec-Fetch-Site'], 'same-origin');
  assert.equal(calls[0].headers['Sec-Fetch-Mode'], 'cors');
  assert.equal(calls[0].headers['Sec-Fetch-Dest'], 'empty');
  assert.equal(calls[0].headers['X-Cap-Token'], 'synthetic-cap-token');
  const expires = Date.parse(out.payload.access_expires_at);
  assert.ok(expires - before >= 89 * 60_000 && expires - before <= 91 * 60_000);
  assert.equal(out.payload.token_lifetime_minutes, 90);
  assert.equal(JSON.stringify(out.payload).includes('access-1'), false);
});

test('login follows same-host 308 redirect with same POST body', async () => {
  const store = memStore();
  const calls = [];
  const fetchImpl = async (url, init) => {
    calls.push({
      url: String(url), method: init.method, redirect: init.redirect,
      body: JSON.parse(init.body),
    });
    if (calls.length === 1) {
      return new Response(null, {
        status: 308,
        headers: { Location: '/api/auth-service/open-api/public-login/' },
      });
    }
    return jsonRes(200, bundle());
  };
  const out = await tax.incometaxAdminLogin(
    { mobile: '01712345678', password: 'synthetic-pass' },
    { store, env: ENV, fetchImpl: capAware(fetchImpl), ...CAP_OPTS });
  assert.equal(out.status, 200);
  assert.equal(out.payload.login_ok, true);
  assert.equal(calls.length, 2);
  assert.ok(calls[0].url.endsWith('/api/auth-service/open-api/public-login'));
  assert.ok(calls[1].url.endsWith('/api/auth-service/open-api/public-login/'));
  assert.equal(calls[0].method, 'POST');
  assert.equal(calls[1].method, 'POST');
  assert.equal(calls[0].redirect, 'manual');
  assert.deepEqual(calls[1].body, calls[0].body);
});

test('login cross-host 308 redirect is rejected with safe Location', async () => {
  const store = memStore();
  let calls = 0;
  const fetchImpl = async () => {
    calls += 1;
    return new Response(null, {
      status: 308,
      headers: { Location: 'https://example.com/login?token=synthetic-secret' },
    });
  };
  const out = await tax.incometaxAdminLogin(
    { mobile: '01712345678', password: 'synthetic-pass' },
    { store, env: ENV, fetchImpl: capAware(fetchImpl), ...CAP_OPTS });
  assert.equal(calls, 1);
  assert.equal(out.status, 502);
  assert.equal(out.payload.code, 'upstream_redirect');
  assert.match(out.payload.error, /HTTP 308: redirect not followed/);
  assert.match(out.payload.error, /Location: https:\/\/example\.com\/login/);
  assert.equal(out.payload.upstream.location, 'https://example.com/login');
  assert.equal(JSON.stringify(out.payload).includes('synthetic-secret'), false);
  assert.equal(JSON.stringify(out.payload).includes('synthetic-pass'), false);
});

test('login follows trusted secure to apex Income Tax 308 redirect', async () => {
  const store = memStore();
  const calls = [];
  const fetchImpl = async (url, init) => {
    calls.push({
      url: String(url), method: init.method, body: JSON.parse(init.body),
      headers: init.headers,
    });
    if (calls.length === 1) {
      return new Response(null, {
        status: 308,
        headers: {
          Location: 'https://incometax.gov.bd/api/auth-service/open-api/public-login',
        },
      });
    }
    return jsonRes(200, bundle());
  };
  const out = await tax.incometaxAdminLogin(
    { mobile: '01712345678', password: 'synthetic-pass' },
    { store, env: ENV, fetchImpl: capAware(fetchImpl), ...CAP_OPTS });
  assert.equal(out.status, 200);
  assert.equal(out.payload.login_ok, true);
  assert.equal(calls.length, 2);
  assert.equal(calls[0].url,
    'https://secure.incometax.gov.bd/api/auth-service/open-api/public-login');
  assert.equal(calls[1].url,
    'https://incometax.gov.bd/api/auth-service/open-api/public-login');
  assert.equal(calls[1].method, 'POST');
  assert.deepEqual(calls[1].body, calls[0].body);
  assert.equal(calls[0].headers.Origin, 'https://secure.incometax.gov.bd');
  assert.equal(calls[0].headers.Referer, 'https://secure.incometax.gov.bd/');
  assert.equal(calls[1].headers.Origin, 'https://incometax.gov.bd');
  assert.equal(calls[1].headers.Referer, 'https://incometax.gov.bd/');
  assert.equal(calls[1].headers['Sec-Fetch-Site'], 'same-origin');
  assert.equal(calls[1].headers['Sec-Fetch-Mode'], 'cors');
  assert.equal(calls[1].headers['Sec-Fetch-Dest'], 'empty');
  for (const name of ['Content-Type', 'Accept', 'User-Agent']) {
    assert.equal(calls[1].headers[name], calls[0].headers[name]);
  }
});

test('login bodyless 403 after trusted redirect names final host and safe headers', async () => {
  const store = memStore();
  let calls = 0;
  const fetchImpl = async () => {
    calls += 1;
    if (calls === 1) {
      return new Response(null, {
        status: 308,
        headers: {
          Location: 'https://incometax.gov.bd/api/auth-service/open-api/public-login',
        },
      });
    }
    return new Response(null, {
      status: 403,
      headers: {
        Server: 'cloudflare',
        'Content-Type': 'text/html',
        'CF-Ray': 'synthetic-ray',
        'X-Request-Id': 'synthetic-request',
        'Set-Cookie': 'session=synthetic-secret',
      },
    });
  };
  const out = await tax.incometaxAdminLogin(
    { mobile: '01712345678', password: 'synthetic-pass' },
    { store, env: ENV, fetchImpl: capAware(fetchImpl), ...CAP_OPTS });
  assert.equal(calls, 3); // 308 + 403, then one fresh-cap retry login
  assert.equal(out.status, 502);
  assert.equal(out.payload.code, 'captcha_required');
  assert.match(out.payload.error, /captcha was rejected after Cap solve \(HTTP 403: no server message at secure\.incometax\.gov\.bd/);
  assert.match(out.payload.error, /server: cloudflare/);
  assert.match(out.payload.error, /cf-ray: synthetic-ray/);
  assert.equal(out.payload.upstream.payload, null);
  assert.equal(out.payload.upstream.final_url,
    'https://secure.incometax.gov.bd/api/auth-service/open-api/public-login');
  assert.equal(out.payload.upstream.host, 'secure.incometax.gov.bd');
  assert.equal(out.payload.upstream.path, '/api/auth-service/open-api/public-login');
  assert.deepEqual(out.payload.upstream.headers, {
    server: 'cloudflare',
    'content-type': 'text/html',
    'cf-ray': 'synthetic-ray',
    'x-request-id': 'synthetic-request',
  });
  assert.equal(JSON.stringify(out.payload).includes('synthetic-secret'), false);
  assert.equal(JSON.stringify(out.payload).includes('synthetic-pass'), false);
});

test('login HTTP downgrade redirect to trusted host is rejected', async () => {
  const store = memStore();
  let calls = 0;
  const fetchImpl = async () => {
    calls += 1;
    return new Response(null, {
      status: 308,
      headers: {
        Location: 'http://incometax.gov.bd/api/auth-service/open-api/public-login',
      },
    });
  };
  const out = await tax.incometaxAdminLogin(
    { mobile: '01712345678', password: 'synthetic-pass' },
    { store, env: ENV, fetchImpl: capAware(fetchImpl), ...CAP_OPTS });
  assert.equal(calls, 1);
  assert.equal(out.status, 502);
  assert.equal(out.payload.code, 'upstream_redirect');
  assert.match(out.payload.error, /trusted Income Tax HTTPS redirects/);
  assert.equal(out.payload.upstream.location,
    'http://incometax.gov.bd/api/auth-service/open-api/public-login');
  assert.equal(JSON.stringify(out.payload).includes('synthetic-pass'), false);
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
    { mobile: '01712345678', password: 'synthetic-pass' }, { store, env: ENV, fetchImpl: capAware(fetchImpl), ...CAP_OPTS });
  assert.equal(login.payload.otp_required, true);
  const verify = await tax.incometaxAdminVerifyOtp({ otp: '123456' }, { store, env: ENV, fetchImpl: capAware(fetchImpl), ...CAP_OPTS });
  assert.equal(verify.payload.login_ok, true);
  assert.ok(calls[1].url.endsWith('/api/auth-service/open-api/register/verify-otp'));
  assert.deepEqual(calls[1].body, { userName: '01712345678', otp: '123456' });
});

test('captcha-blocked login surfaces exact needs-admin-login', async () => {
  const store = memStore();
  const fetchImpl = async () => jsonRes(400,
    { status: 'FAILED', message: 'Captcha verification failed' });
  const out = await tax.incometaxAdminLogin(
    { mobile: '01712345678', password: 'synthetic-pass' }, { store, env: ENV, fetchImpl: capAware(fetchImpl), ...CAP_OPTS });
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
    { mobile: '01712345678', password: 'synthetic-pass' }, { store, env: ENV, fetchImpl: capAware(fetchImpl), ...CAP_OPTS });
  const calls = [];
  fetchImpl = async (url, init) => {
    calls.push({ url: String(url), body: JSON.parse(init.body), headers: init.headers });
    return jsonRes(200, bundle('access-new', 'refresh-new',
      new Date(Date.now() + 90 * 60_000).toISOString()));
  };
  const token = await tax.incometaxAccessToken({ store, env: ENV, fetchImpl: capAware(fetchImpl), ...CAP_OPTS });
  assert.equal(token, 'access-new');
  assert.ok(calls[0].url.endsWith('/api/auth-service/refresh-token'));
  assert.deepEqual(calls[0].body, { refreshToken: 'refresh-old' });
  assert.equal(calls[0].headers.Authorization, 'Bearer access-old');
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
    { store, env: ENV, fetchImpl: capAware(async () => jsonRes(200, bundle('a1', 'r1', soon))), ...CAP_OPTS });
  const calls = [];
  const fetchImpl = async (url) => {
    calls.push(String(url));
    if (String(url).endsWith('/refresh-token')) {
      return jsonRes(401, { status: 'FAILED', message: 'Refresh token expired' });
    }
    return jsonRes(200, bundle('access-relogin', 'refresh-relogin'));
  };
  const token = await tax.incometaxAccessToken({ store, env: ENV, fetchImpl: capAware(fetchImpl), ...CAP_OPTS });
  assert.equal(token, 'access-relogin');
  assert.equal(calls.length, 2);
  assert.ok(calls[1].endsWith('/public-login'));
});

test('refresh+relogin captcha wall marks needs-admin-login, backoff holds', async () => {
  const store = memStore();
  const soon = new Date(Date.now() + 60_000).toISOString();
  await tax.incometaxAdminLogin(
    { mobile: '01712345678', password: 'synthetic-pass' },
    { store, env: ENV, fetchImpl: capAware(async () => jsonRes(200, bundle('a1', 'r1', soon))), ...CAP_OPTS });
  let loginAttempts = 0;
  const fetchImpl = async (url) => {
    if (String(url).endsWith('/refresh-token')) {
      return jsonRes(401, { status: 'FAILED', message: 'Refresh token expired' });
    }
    loginAttempts += 1;
    return jsonRes(400, { status: 'FAILED', message: 'Captcha required' });
  };
  await assert.rejects(
    () => tax.incometaxAccessToken({ store, env: ENV, fetchImpl: capAware(fetchImpl), ...CAP_OPTS }),
    (err) => err.code === 'needs_admin_login' && /captcha/i.test(err.message));
  await assert.rejects(
    () => tax.incometaxAccessToken({ store, env: ENV, fetchImpl: capAware(fetchImpl), ...CAP_OPTS }),
    (err) => err.code === 'needs_admin_login');
  assert.equal(loginAttempts, 2); // first Cap token + one fresh-challenge retry, then backoff
});

test('seed refresh token validated by immediate refresh', async () => {
  const store = memStore();
  const fetchImpl = async (url, init) => {
    assert.ok(String(url).endsWith('/refresh-token'));
    assert.deepEqual(JSON.parse(init.body), { refreshToken: 'seed-refresh' });
    return jsonRes(200, bundle('access-seed', 'refresh-seed'));
  };
  const out = await tax.incometaxAdminSeedRefreshToken(
    { refresh_token: 'seed-refresh' }, { store, env: ENV, fetchImpl: capAware(fetchImpl), ...CAP_OPTS });
  assert.equal(out.status, 200);
  assert.equal(out.payload.seed_saved, true);
  assert.equal(JSON.stringify(out.payload).includes('seed-refresh'), false);
});

test('mobile check panel verdict minimal; Admin gets full profile + photo', async () => {
  const store = memStore();
  await tax.incometaxAdminLogin(
    { mobile: '01712345678', password: 'synthetic-pass' },
    { store, env: ENV, fetchImpl: capAware(async () => jsonRes(200, bundle())), ...CAP_OPTS });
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
    { store, env: ENV, fetchImpl: capAware(fetchImpl), ...CAP_OPTS });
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
    { store, env: ENV, fetchImpl: capAware(fetchImpl), ...CAP_OPTS, includeProfile: true });
  assert.equal(adminOut.profile.photo, 'base64photo');
  assert.equal(adminOut.profile.pin, '00000000000000000');
  assert.equal(adminOut.profile.father, 'F');
  assert.deepEqual(adminOut.profile.permanentAddress, { district: 'X' });
});

test('mobile check mismatch and 401 renew-retry once', async () => {
  const store = memStore();
  await tax.incometaxAdminLogin(
    { mobile: '01712345678', password: 'synthetic-pass' },
    { store, env: ENV, fetchImpl: capAware(async () => jsonRes(200, bundle())), ...CAP_OPTS });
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
    { store, env: ENV, fetchImpl: capAware(fetchImpl), ...CAP_OPTS });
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
    { store, env: ENV, fetchImpl: capAware(async () => jsonRes(200, bundle())), ...CAP_OPTS });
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
  assert.match(out.payload.error, /cap-challenge failed: site unreachable via direct egress, attempted secure\.incometax\.gov\.bd:443 \(ECONNRESET: read ECONNRESET\)/);
  assert.equal(out.payload.upstream.step, 'cap-challenge');
  assert.equal(out.payload.upstream.attempted, 'secure.incometax.gov.bd:443');
  assert.equal(out.payload.upstream.transport.mode, 'direct');
  const http = await tax.incometaxAdminLogin(
    { mobile: '01712345678', password: 'synthetic-pass' },
    { store, env: ENV, fetchImpl: capAware(async () => jsonRes(503, { errorMessage: 'Service unavailable' })), ...CAP_OPTS });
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
    { store, env: ENV, fetchImpl: capAware(fetchImpl), ...CAP_OPTS });
  assert.equal(out.status, 200);
  assert.equal(out.payload.proxy_test.reachable, true);
  assert.equal(out.payload.proxy_test.http_status, 200);
  assert.equal(out.payload.proxy_test.transport.source, 'entered');
  assert.equal(out.payload.proxy_test.exit.country, 'Bangladesh');
  assert.equal(out.payload.proxy_test.exit.country_code, 'BD');
  assert.match(out.payload.message, /Proxy works and Income Tax is reachable/);
  assert.match(out.payload.message, /Generic HTTPS exit: OK via socks5 proxy proxy\.example:1088 \(entered\), HTTP 200 .*exit Bangladesh \(BD\)/);
  assert.deepEqual(out.payload.proxy_test.generic.transport, out.payload.proxy_test.incometax.transport);
  assert.equal(out.payload.proxy_test.generic.transport.source, 'entered');
  assert.match(out.payload.message, /Income Tax: reachable via socks5 proxy proxy\.example:1088 \(entered\), HTTP 200/);
  assert.equal(out.payload.proxy_test.diagnosis, 'ok');
  assert.equal(out.payload.proxy_test.generic.ok, true);
  assert.equal(out.payload.proxy_test.incometax.ok, true);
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
  assert.match(failed.payload.error, /Proxy could not connect to either test target/);
  assert.match(failed.payload.error, /Generic HTTPS exit: FAILED via socks5 proxy proxy\.example:1088 \(entered\).*UND_ERR_CONNECT_TIMEOUT: connect timeout/);
  assert.match(failed.payload.error, /Income Tax: FAILED via socks5 proxy proxy\.example:1088 \(entered\).*attempted secure\.incometax\.gov\.bd:443 \(UND_ERR_CONNECT_TIMEOUT: connect timeout\)/);
  assert.equal(failed.payload.proxy_test.reachable, false);
  assert.equal(failed.payload.proxy_test.diagnosis, 'proxy_unreachable');
  assert.equal(failed.payload.proxy_test.generic.ok, false);
  assert.equal(failed.payload.proxy_test.incometax.ok, false);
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

import net from 'node:net';

// Minimal fake SOCKS5 server. handler(socket, stage, buf) drives replies;
// stages: greeting -> auth -> connect. Records CONNECT address types.
function fakeSocks(handler) {
  const seen = [];
  const server = net.createServer((socket) => {
    let stage = 'greeting';
    let buf = Buffer.alloc(0);
    socket.on('data', (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      // Drain every complete buffered message: a client may coalesce
      // auth + CONNECT into one packet.
      for (;;) {
        const need = stage === 'greeting' ? 2 + (buf[1] || 0)
          : stage === 'auth' ? 2 + (buf[1] || 0) + 1 + (buf[2 + (buf[1] || 0)] || 0)
          : buf.length < 4 ? 4
          : buf[3] === 3 ? 5 + (buf[4] || 0) + 2 : 10;
        if (buf.length < need) return;
        const msg = buf.subarray(0, need);
        buf = buf.subarray(need);
        if (stage === 'connect') {
          seen.push({ atyp: msg[3], host: msg[3] === 3
            ? msg.subarray(5, 5 + msg[4]).toString()
            : [...msg.subarray(4, 8)].join('.') });
        }
        stage = handler(socket, stage, msg, seen) || stage;
        if (stage === 'done') return;
      }
    });
    socket.on('error', () => {});
  });
  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => resolve({
      port: server.address().port, seen,
      close: () => new Promise((r) => server.close(r)),
    }));
  });
}

test('proxy diagnosis: auth / wrong protocol / target blocked / dead', () => {
  assert.equal(tax.diagnoseProxyTest(
    { ok: false, error_code: 'PROXY_AUTH_FAILED' },
    { ok: false, error_code: 'PROXY_AUTH_FAILED' }, null).diagnosis,
  'proxy_auth_failed');
  assert.equal(tax.diagnoseProxyTest(
    { ok: false, error_code: 'PROXY_PROTOCOL' },
    { ok: false, error_code: 'PROXY_PROTOCOL' }, null).diagnosis,
  'wrong_protocol');
  const blocked = tax.diagnoseProxyTest(
    { ok: true }, { ok: false, error_code: 'PROXY_CONNECT_FAILED' },
    { ip: '203.0.113.5', country: 'Singapore', country_code: 'SG' });
  assert.equal(blocked.diagnosis, 'proxy_works_target_blocked');
  assert.match(blocked.summary, /not Bangladesh/);
  const bdBlocked = tax.diagnoseProxyTest(
    { ok: true }, { ok: false, error_code: 'PROXY_CONNECT_FAILED' },
    { ip: '203.0.113.6', country: 'Bangladesh', country_code: 'BD' });
  assert.match(bdBlocked.summary, /rejecting this proxy exit IP/);
  assert.equal(tax.diagnoseProxyTest(
    { ok: false, error_code: 'PROXY_CONNECT_FAILED' },
    { ok: false, error_code: 'PROXY_CONNECT_FAILED' }, null).diagnosis,
  'proxy_unreachable');
  assert.equal(tax.SOCKS_REPLY_MEANINGS[1],
    'general failure (proxy could not connect to the target)');
});

test('proxy test: SOCKS auth rejection is exact, both legs attempted', async () => {
  const fake = await fakeSocks((socket, stage) => {
    if (stage === 'greeting') { socket.write(Buffer.from([5, 2])); return 'auth'; }
    if (stage === 'auth') { socket.write(Buffer.from([1, 1])); socket.end(); return 'done'; }
    return stage;
  });
  try {
    const out = await tax.incometaxAdminTestProxy(
      { proxy_url: `socks5://alice:secret@127.0.0.1:${fake.port}` },
      { store: memStore(), env: ENV, timeoutMs: 3000 });
    assert.equal(out.status, 502);
    assert.equal(out.payload.proxy_test.diagnosis, 'proxy_auth_failed');
    assert.match(out.payload.error, /Generic HTTPS exit: FAILED .*PROXY_AUTH_FAILED: SOCKS proxy authentication failed/);
    assert.match(out.payload.error, /Income Tax: FAILED .*PROXY_AUTH_FAILED/);
    assert.equal(JSON.stringify(out.payload).includes('secret'), false);
  } finally { await fake.close(); }
});

test('proxy test: non-SOCKS port reported as wrong protocol', async () => {
  const fake = await fakeSocks((socket, stage) => {
    if (stage === 'greeting') {
      socket.write(Buffer.from('HTTP/1.1 400 Bad Request\r\n\r\n'));
      socket.end();
      return 'done';
    }
    return stage;
  });
  try {
    const out = await tax.incometaxAdminTestProxy(
      { proxy_url: `socks5://127.0.0.1:${fake.port}` },
      { store: memStore(), env: ENV, timeoutMs: 3000 });
    assert.equal(out.payload.proxy_test.diagnosis, 'wrong_protocol');
    assert.match(out.payload.error, /Not a SOCKS5 proxy/);
    assert.match(out.payload.error, /try http:\/\//);
  } finally { await fake.close(); }
});

test('proxy test: SOCKS code 1 on domain falls back to resolved IPv4', async () => {
  const fake = await fakeSocks((socket, stage, msg) => {
    if (stage === 'greeting') { socket.write(Buffer.from([5, 0])); return 'connect'; }
    if (stage === 'connect') {
      if (msg[3] === 3) {
        // Domain-form CONNECT rejected with code 1 (general failure).
        socket.write(Buffer.from([5, 1, 0, 1, 0, 0, 0, 0, 0, 0]));
        socket.end();
      } else {
        // IPv4-form CONNECT accepted; then close so TLS fails fast and
        // the attempts list proves the fallback tunnel was opened.
        socket.write(Buffer.from([5, 0, 0, 1, 127, 0, 0, 1, 0, 80]));
        socket.end();
      }
      return 'done';
    }
    return stage;
  });
  try {
    const out = await tax.incometaxAdminTestProxy(
      { proxy_url: `socks5://127.0.0.1:${fake.port}` },
      {
        store: memStore(), env: ENV, timeoutMs: 3000,
        resolve4: async () => ['203.0.113.77'],
      });
    const target = out.payload.proxy_test.incometax;
    assert.equal(target.attempts.length, 2);
    assert.equal(target.attempts[0].address_type, 'domain');
    assert.equal(target.attempts[0].socks_reply, 1);
    assert.match(target.attempts[0].cause, /code 1: general failure/);
    assert.equal(target.attempts[1].address_type, 'ipv4');
    assert.equal(target.attempts[1].connect_host, '203.0.113.77');
    assert.equal(target.attempts[1].ok, true);
    assert.ok(fake.seen.some((s) => s.atyp === 3 && s.host === 'secure.incometax.gov.bd'));
    assert.ok(fake.seen.some((s) => s.atyp === 1 && s.host === '203.0.113.77'));
  } finally { await fake.close(); }
});

test('proxy test: SOCKS auth success, no-auth, fragmented and coalesced replies', async () => {
  // Auth success with every reply fragmented byte by byte.
  const frag = await fakeSocks((socket, stage) => {
    const drip = (bytes) => bytes.forEach((b, i) =>
      setTimeout(() => socket.write(Buffer.from([b])), i * 5));
    if (stage === 'greeting') { drip([5, 2]); return 'auth'; }
    if (stage === 'auth') { drip([1, 0]); return 'connect'; }
    drip([5, 0, 0, 1, 127, 0, 0, 1, 0, 80]);
    setTimeout(() => socket.end(), 80);
    return 'done';
  });
  try {
    const out = await tax.incometaxAdminTestProxy(
      { proxy_url: `socks5://alice:secret@127.0.0.1:${frag.port}` },
      { store: memStore(), env: ENV, timeoutMs: 3000 });
    assert.equal(out.payload.proxy_test.incometax.attempts[0].ok, true);
    assert.equal(out.payload.proxy_test.generic.attempts[0].ok, true);
    // Both legs through the same entered proxy, with stage timings.
    assert.deepEqual(out.payload.proxy_test.generic.transport,
      out.payload.proxy_test.incometax.transport);
    const stages = out.payload.proxy_test.incometax.attempts[0].stages;
    assert.equal(typeof stages.tcp_connect_ms, 'number');
    assert.equal(typeof stages.socks_auth_connect_ms, 'number');
    assert.equal(typeof stages.tunnel_ms, 'number');
    assert.match(out.payload.error, /Stages: TCP \d+ ms, auth\+CONNECT \d+ ms/);
  } finally { await frag.close(); }

  // Coalesced greeting+auth replies in one packet, then no-auth style
  // CONNECT acceptance. Hand-rolled clients that discard buffered bytes
  // hang here; the library must process both replies.
  const coal = await fakeSocks((socket, stage) => {
    if (stage === 'greeting') {
      socket.write(Buffer.from([5, 2, 1, 0]));
      return 'auth';
    }
    if (stage === 'auth') return 'connect';
    socket.write(Buffer.from([5, 0, 0, 1, 127, 0, 0, 1, 0, 80]));
    socket.end();
    return 'done';
  });
  try {
    const out = await tax.incometaxAdminTestProxy(
      { proxy_url: `socks5://alice:secret@127.0.0.1:${coal.port}` },
      { store: memStore(), env: ENV, timeoutMs: 3000 });
    assert.equal(out.payload.proxy_test.incometax.attempts[0].ok, true);
  } finally { await coal.close(); }

  // No-auth proxy.
  const noauth = await fakeSocks((socket, stage) => {
    if (stage === 'greeting') { socket.write(Buffer.from([5, 0])); return 'connect'; }
    socket.write(Buffer.from([5, 0, 0, 1, 127, 0, 0, 1, 0, 80]));
    socket.end();
    return 'done';
  });
  try {
    const out = await tax.incometaxAdminTestProxy(
      { proxy_url: `socks5://127.0.0.1:${noauth.port}` },
      { store: memStore(), env: ENV, timeoutMs: 3000 });
    assert.equal(out.payload.proxy_test.incometax.attempts[0].ok, true);
    assert.ok(noauth.seen.some((x) => x.atyp === 3));
  } finally { await noauth.close(); }
});

test('proxy test: silent SOCKS proxy times out exactly, both legs', async () => {
  const fake = await fakeSocks(() => 'done');
  try {
    const started = Date.now();
    const out = await tax.incometaxAdminTestProxy(
      { proxy_url: `socks5://127.0.0.1:${fake.port}` },
      { store: memStore(), env: ENV, timeoutMs: 300 });
    assert.ok(Date.now() - started < 5000);
    assert.equal(out.payload.proxy_test.diagnosis, 'proxy_unreachable');
    assert.match(out.payload.error, /PROXY_TIMEOUT: SOCKS auth\/CONNECT timed out after 300 ms total \(TCP \d+ ms, auth\+CONNECT \d+ ms\)/);
  } finally { await fake.close(); }
});

test('proxy test: generic OK but Income Tax code 1 = target blocked', async () => {
  const store = memStore();
  const out = await tax.incometaxAdminTestProxy(
    { proxy_url: 'socks5://proxy.example:1088' },
    {
      store, env: ENV,
      fetchImpl: async (url) => {
        if (String(url).includes('ipwho.is')) {
          return jsonRes(200, {
            success: true, ip: '203.0.113.10', country: 'Bangladesh',
            country_code: 'BD', city: 'Dhaka',
          });
        }
        throw Object.assign(new Error(
          'SOCKS proxy CONNECT rejected (code 1: general failure (proxy could not connect to the target)) for secure.incometax.gov.bd:443'),
        { code: 'PROXY_CONNECT_FAILED', socks_reply: 1 });
      },
    });
  assert.equal(out.status, 502);
  assert.equal(out.payload.proxy_test.diagnosis, 'proxy_works_target_blocked');
  assert.equal(out.payload.proxy_test.generic.ok, true);
  assert.equal(out.payload.proxy_test.incometax.ok, false);
  assert.match(out.payload.error, /Proxy works for generic HTTPS \(exit Bangladesh \(BD\)/);
  assert.match(out.payload.error, /Income Tax: FAILED .*code 1: general failure/);
});


test('proxy test: no entered/saved proxy = both legs direct, no geo-block diagnosis', async () => {
  const out = await tax.incometaxAdminTestProxy({}, {
    store: memStore(), env: ENV,
    fetchImpl: async (url) => {
      if (String(url).includes('ipwho.is')) {
        return jsonRes(200, { success: true, ip: '203.0.113.20', country: 'Singapore', country_code: 'SG', city: 'Singapore' });
      }
      throw Object.assign(new TypeError('fetch failed'), {
        cause: Object.assign(new Error('Connect Timeout Error'), { code: 'UND_ERR_CONNECT_TIMEOUT' }),
      });
    },
  });
  assert.equal(out.status, 502);
  assert.equal(out.payload.proxy_test.diagnosis, 'no_proxy_configured');
  assert.equal(out.payload.proxy_test.transport.configured, false);
  assert.deepEqual(out.payload.proxy_test.generic.transport, out.payload.proxy_test.incometax.transport);
  assert.match(out.payload.error, /No proxy was entered or saved, so both test legs used direct egress/);
  assert.match(out.payload.error, /Generic HTTPS exit: OK via direct egress/);
  assert.match(out.payload.error, /Income Tax: FAILED via direct egress/);
  assert.doesNotMatch(out.payload.error, /geo-blocking/);
});

const BULK_YAML = `proxies:
  - name: "BD valid"
    type: socks5
    server: 203.0.113.1
    port: 1088
    username: bulk-user
    password: bulk-secret-1
  - name: "SG valid"
    type: socks5
    server: 203.0.113.2
    port: 1088
    username: bulk-user
    password: bulk-secret-2
  - name: "Generic only"
    type: http
    server: 203.0.113.3
    port: 9999
  - name: "Auth fail"
    type: socks5
    server: 203.0.113.4
    port: 1088
    username: bulk-user
    password: bulk-secret-4
  - name: "Unsupported"
    type: ss
    server: 203.0.113.5
    port: 8388
    password: bulk-secret-5
proxies:
  - name: "BD valid duplicate"
    type: socks5
    server: 203.0.113.1
    port: 1088
    username: bulk-user
    password: bulk-secret-1
socks5://line-user:bulk-secret-6@203.0.113.6:1080
`;

test('bulk proxy parser: Clash YAML + lines, dedupe, unsupported exact, no credential echo', () => {
  const parsed = tax.parseBulkProxies(BULK_YAML);
  assert.equal(parsed.parsed_count, 6);
  assert.equal(parsed.unique_count, 5);
  assert.equal(parsed.duplicate_count, 1);
  assert.equal(parsed.invalid_count, 1);
  assert.equal(parsed.entries[0].occurrences, 2);
  assert.equal(parsed.entries[4].server, '203.0.113.6');
  assert.match(parsed.errors[0].error, /Unsupported proxy type "ss"/);
  assert.equal(JSON.stringify(parsed.errors).includes('bulk-secret'), false);
});

test('bulk proxy test: parallel legs, valid ranking BD first, exact errors, credentials never returned', async () => {
  const fetchImpl = async (url, init, proxy) => {
    const host = proxy.host;
    if (host === '203.0.113.4') {
      throw Object.assign(new Error('SOCKS proxy authentication failed: username/password rejected.'),
        { code: 'PROXY_AUTH_FAILED' });
    }
    if (String(url).includes('ipwho.is')) {
      const bd = host === '203.0.113.1' || host === '203.0.113.3';
      return jsonRes(200, {
        success: true, ip: host,
        country: bd ? 'Bangladesh' : 'Singapore',
        country_code: bd ? 'BD' : 'SG', city: bd ? 'Dhaka' : 'Singapore',
      });
    }
    if (host === '203.0.113.3' || host === '203.0.113.6') {
      throw Object.assign(new Error(
        'SOCKS proxy CONNECT rejected (code 1: general failure (proxy could not connect to the target)) for secure.incometax.gov.bd:443'),
      { code: 'PROXY_CONNECT_FAILED', socks_reply: 1 });
    }
    return new Response('<html>eTIN</html>', { status: 200 });
  };
  const out = await tax.incometaxAdminBulkTestProxies(
    { text: BULK_YAML }, { env: ENV, fetchImpl, bulkConcurrency: 3 });
  assert.equal(out.status, 200);
  assert.equal(out.payload.bulk.tested_count, 5);
  assert.equal(out.payload.bulk.valid_count, 2);
  assert.equal(out.payload.bulk.duplicate_count, 1);
  assert.equal(out.payload.bulk.best_index, 0);
  assert.equal(out.payload.bulk.results[0].server, '203.0.113.1');
  assert.equal(out.payload.bulk.results[0].rank, 1);
  assert.equal(out.payload.bulk.results[1].server, '203.0.113.2');
  const genericOnly = out.payload.bulk.results.find((r) => r.server === '203.0.113.3');
  assert.equal(genericOnly.valid, false);
  assert.equal(genericOnly.diagnosis, 'proxy_works_target_blocked');
  assert.match(genericOnly.incometax.cause, /code 1: general failure/);
  const authFail = out.payload.bulk.results.find((r) => r.server === '203.0.113.4');
  assert.equal(authFail.diagnosis, 'proxy_auth_failed');
  assert.match(authFail.generic.cause, /authentication failed/);
  const serialized = JSON.stringify(out.payload);
  assert.equal(serialized.includes('bulk-secret'), false);
  assert.equal(serialized.includes('bulk-user'), false);
  assert.equal(serialized.includes('proxyUrl'), false);
});

test('bulk proxy save by index: only chosen proxy stored encrypted', async () => {
  const store = memStore();
  const out = await tax.incometaxAdminBulkSaveProxy(
    { text: BULK_YAML, index: 1 }, { store, env: ENV });
  assert.equal(out.status, 200);
  assert.equal(out.payload.bulk_saved, true);
  assert.equal(out.payload.saved_entry.server, '203.0.113.2');
  assert.equal(out.payload.transport.host, '203.0.113.2');
  assert.equal(JSON.stringify(out.payload).includes('bulk-secret'), false);
  const doc = store.docs.get('active_session');
  assert.equal(JSON.stringify(doc).includes('bulk-secret'), false);
  assert.equal(JSON.stringify(doc).includes('203.0.113.2'), false);
  const bad = await tax.incometaxAdminBulkSaveProxy(
    { text: BULK_YAML, index: 99 }, { store, env: ENV });
  assert.equal(bad.status, 400);
  assert.match(bad.payload.error, /not found in the pasted list/);
});

test('proxy timeout: 60s default, env configurable, clamped', () => {
  assert.equal(tax.proxyTimeoutMs({}), 60_000);
  assert.equal(tax.proxyTimeoutMs({ env: { INCOMETAX_PROXY_TIMEOUT_MS: '90000' } }), 90_000);
  assert.equal(tax.proxyTimeoutMs({ env: { INCOMETAX_PROXY_TIMEOUT_MS: '999999' } }), 120_000);
  assert.equal(tax.proxyTimeoutMs({ timeoutMs: 300 }), 300);
});

test('raw HTTP/1.1 parser: chunked, content-length, close-delimited, incomplete', () => {
  const chunked = Buffer.from(
    'HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nTransfer-Encoding: chunked\r\n\r\n'
    + '5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n');
  const parsed = tax.parseHttp11Response(chunked);
  assert.equal(parsed.status, 200);
  assert.equal(parsed.body.toString(), 'hello world');
  assert.equal(tax.parseHttp11Response(chunked.subarray(0, chunked.length - 3)), null);
  const length = Buffer.from('HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n');
  assert.equal(tax.parseHttp11Response(length).status, 204);
  const close = Buffer.from('HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nbody-bytes');
  assert.equal(tax.parseHttp11Response(close), null);
  assert.equal(tax.parseHttp11Response(close, { closed: true }).body.toString(), 'body-bytes');
});

test('raw HTTP/1.1 writer: browser headers, identity encoding, POST body, first byte', async () => {
  const { EventEmitter } = await import('node:events');
  const socket = new EventEmitter();
  let written = '';
  socket.setTimeout = () => {};
  socket.destroy = () => {};
  socket.write = (data) => {
    written += data.toString();
    setImmediate(() => socket.emit('data', Buffer.from(
      'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\n\r\n{"ok":true}')));
  };
  const stages = { http_first_byte_ms: null };
  const out = await tax.rawHttp11Request(
    socket, new URL('https://secure.incometax.gov.bd'), {
      method: 'POST', path: '/api/auth-service/refresh-token',
      bodyText: '{"refreshToken":"synthetic"}',
      headers: { 'Content-Type': 'application/json', Origin: 'https://secure.incometax.gov.bd' },
      timeoutMs: 3000, stages, httpStarted: Date.now(),
    });
  assert.equal(out.status, 200);
  assert.equal(out.text, '{"ok":true}');
  assert.equal(typeof stages.http_first_byte_ms, 'number');
  assert.match(written, /^POST \/api\/auth-service\/refresh-token HTTP\/1\.1\r\n/);
  assert.match(written, /Host: secure\.incometax\.gov\.bd\r\n/);
  assert.match(written, /Accept-Encoding: identity\r\n/);
  assert.match(written, /Connection: close\r\n/);
  assert.match(written, /User-Agent: Mozilla\/5\.0 \(Linux; Android/);
  assert.match(written, /Content-Length: 28\r\n/);
  assert.ok(written.endsWith('{"refreshToken":"synthetic"}'));
});

test('proxy diagnosis: TLS succeeded, no HTTP byte = not dead proxy', () => {
  const out = tax.diagnoseProxyTest(
    { ok: false, http_status: 429, error_code: 'EXIT_CHECK_FAILED' },
    {
      ok: false, error_code: 'PROXY_TIMEOUT',
      attempts: [{ stages: { tls_ms: 488, http_first_byte_ms: null, alpn_protocol: 'http/1.1' } }],
    }, null);
  assert.equal(out.diagnosis, 'target_no_http_response');
  assert.match(out.summary, /proxy is not dead/);
  assert.doesNotMatch(out.summary, /could not connect to either/);
});

test('proxy test: exit service 429 falls back to ipapi.co', async () => {
  const calls = [];
  const out = await tax.incometaxAdminTestProxy(
    { proxy_url: 'socks5://proxy.example:1088' },
    {
      store: memStore(), env: ENV,
      fetchImpl: async (url) => {
        calls.push(String(url));
        if (String(url).includes('ipwho.is')) {
          return jsonRes(429, { success: false, message: 'Rate limit exceeded' });
        }
        if (String(url).includes('ipapi.co')) {
          return jsonRes(200, {
            ip: '203.0.113.30', country_name: 'Bangladesh',
            country_code: 'BD', city: 'Dhaka',
          });
        }
        return new Response('<html>eTIN</html>', { status: 200 });
      },
    });
  assert.equal(out.status, 200);
  assert.equal(out.payload.proxy_test.generic.ok, true);
  assert.equal(out.payload.proxy_test.generic.exit_service, 'ipapi.co');
  assert.equal(out.payload.proxy_test.exit.country_code, 'BD');
  assert.match(out.payload.proxy_test.generic.exit_failures[0], /ipwho\.is HTTP 429/);
  assert.equal(calls.length, 3);
});

test('cap solver failure: zero login POSTs, exact cap error', async () => {
  const store = memStore();
  let loginCalls = 0;
  const fetchImpl = async (url) => {
    if (String(url).endsWith('/public-login')) loginCalls += 1;
    return jsonRes(200, bundle());
  };
  const out = await tax.incometaxAdminLogin(
    { mobile: '01712345678', password: 'synthetic-pass' },
    { store, env: ENV, fetchImpl: capAware(fetchImpl),
      solveCapChallenge: async () => { throw new Error('synthetic solve boom'); } });
  assert.notEqual(out.status, 200);
  assert.equal(loginCalls, 0);
  assert.match(JSON.stringify(out.payload), /cap_solve_failed|solve failed/);
});

test('expired redeem token: no login POST', async () => {
  const store = memStore();
  let loginCalls = 0;
  const fetchImpl = async (url) => {
    const u = String(url);
    if (u.endsWith('/checkhomosepense/challenge')) {
      return jsonRes(200, { token: 'synthetic-challenge', format: 2, behavior: true,
        expires: Date.now() + 120_000,
        challenges: [{ protocol: 'hashwx', payload: { c: 'a'.repeat(64), d: 2, n: 16 } }] });
    }
    if (u.endsWith('/checkhomosepense/redeem')) {
      return jsonRes(200, { success: true, token: 'synthetic-cap-token', expires: Date.now() - 1000 });
    }
    if (u.endsWith('/public-login')) loginCalls += 1;
    return jsonRes(200, bundle());
  };
  const out = await tax.incometaxAdminLogin(
    { mobile: '01712345678', password: 'synthetic-pass' },
    { store, env: ENV, fetchImpl, ...CAP_OPTS });
  assert.notEqual(out.status, 200);
  assert.equal(loginCalls, 0);
  assert.match(JSON.stringify(out.payload), /expired/);
});

test('admin cap test reports stage timings, no token', async () => {
  const fetchImpl = async () => jsonRes(200, bundle());
  const out = await tax.incometaxAdminCapTest(
    { env: ENV, fetchImpl: capAware(fetchImpl), ...CAP_OPTS });
  assert.equal(out.status, 200);
  assert.ok(out.payload.cap.stage_ms.challenge >= 0);
  assert.ok(out.payload.cap.stage_ms.redeem >= 0);
  assert.ok(out.payload.cap.expires_at);
  assert.equal(JSON.stringify(out.payload).includes('synthetic-cap-token'), false);
});

// --- Cap failure stage/timings recording (Admin display source) ---

function capChallengeRes(expires = Date.now() + 120_000) {
  return jsonRes(200, {
    token: 'synthetic-challenge', format: 2, behavior: true, expires,
    challenges: [{ protocol: 'hashwx', payload: { c: 'a'.repeat(64), d: 2, n: 16 } }],
  });
}

test('cap test solve failure records failed_stage + stage timings', async () => {
  const fetchImpl = async (url) => (String(url).endsWith('/checkhomosepense/challenge')
    ? capChallengeRes() : jsonRes(200, bundle()));
  const out = await tax.incometaxAdminCapTest({
    env: ENV, fetchImpl,
    solveCapChallenge: async () => { throw new Error('synthetic solve boom'); },
  });
  assert.equal(out.status, 502);
  assert.equal(out.payload.code, 'cap_solve_failed');
  const cap = out.payload.cap;
  assert.equal(cap.failed_stage, 'solve');
  assert.equal(cap.code, 'cap_solve_failed');
  assert.equal(cap.source, 'test');
  assert.equal(cap.proxy_source, 'direct');
  assert.ok(cap.last_duration_ms >= 0);
  assert.ok(cap.stage_ms.challenge >= 0);
  assert.ok(cap.stage_ms.solve >= 0, 'failed stage timing recorded');
  assert.equal(cap.stage_ms.redeem, undefined);
  assert.match(cap.last_error, /synthetic solve boom/);
  assert.equal(JSON.stringify(out.payload).includes('synthetic-challenge'), false);
  // Status endpoint source carries the same record.
  assert.equal(tax.incometaxCapStatus().failed_stage, 'solve');
});

test('cap test challenge HTTP + network failures record challenge stage', async () => {
  const httpOut = await tax.incometaxAdminCapTest({
    env: ENV, fetchImpl: async () => jsonRes(500, { message: 'down' }), ...CAP_OPTS,
  });
  assert.equal(httpOut.payload.cap.failed_stage, 'challenge');
  assert.equal(httpOut.payload.cap.code, 'cap_challenge_failed');
  assert.ok(httpOut.payload.cap.stage_ms.challenge >= 0);
  assert.equal(httpOut.payload.cap.stage_ms.solve, undefined);
  assert.ok(httpOut.payload.cap.last_duration_ms >= 0);

  const netOut = await tax.incometaxAdminCapTest({
    env: ENV,
    fetchImpl: async () => { throw new Error('synthetic network down'); },
    ...CAP_OPTS,
  });
  assert.equal(netOut.payload.cap.failed_stage, 'challenge');
  assert.ok(netOut.payload.cap.stage_ms.challenge >= 0);
  assert.ok(netOut.payload.cap.last_duration_ms >= 0);
  assert.match(netOut.payload.cap.last_error, /cap-challenge failed/);
});

test('cap test redeem HTTP + network failures record redeem stage, keep hashes', async () => {
  const redeemHttp = async (url) => (String(url).endsWith('/checkhomosepense/challenge')
    ? capChallengeRes() : jsonRes(403, { success: false, reason: 'bad solution' }));
  const httpOut = await tax.incometaxAdminCapTest(
    { env: ENV, fetchImpl: redeemHttp, ...CAP_OPTS });
  assert.equal(httpOut.payload.cap.failed_stage, 'redeem');
  assert.equal(httpOut.payload.cap.code, 'cap_redeem_failed');
  assert.ok(httpOut.payload.cap.stage_ms.challenge >= 0);
  assert.ok(httpOut.payload.cap.stage_ms.solve >= 0);
  assert.ok(httpOut.payload.cap.stage_ms.redeem >= 0);
  assert.equal(httpOut.payload.cap.hashes, 10);
  assert.equal(httpOut.payload.cap.solve_duration_ms, 5);

  const redeemNet = async (url) => {
    if (String(url).endsWith('/checkhomosepense/challenge')) return capChallengeRes();
    throw new Error('synthetic redeem network down');
  };
  const netOut = await tax.incometaxAdminCapTest(
    { env: ENV, fetchImpl: redeemNet, ...CAP_OPTS });
  assert.equal(netOut.payload.cap.failed_stage, 'redeem');
  assert.ok(netOut.payload.cap.stage_ms.redeem >= 0);
  assert.ok(netOut.payload.cap.last_duration_ms >= 0);
});

test('cap expired challenge / expired redeem token record their stage', async () => {
  const expiredChallenge = await tax.incometaxAdminCapTest({
    env: ENV,
    fetchImpl: async () => capChallengeRes(Date.now() - 1000),
    ...CAP_OPTS,
  });
  assert.equal(expiredChallenge.payload.cap.failed_stage, 'challenge');
  assert.match(expiredChallenge.payload.cap.last_error, /expired before solving/);
  assert.ok(expiredChallenge.payload.cap.stage_ms.challenge >= 0);

  const expiredToken = await tax.incometaxAdminCapTest({
    env: ENV,
    fetchImpl: async (url) => (String(url).endsWith('/checkhomosepense/challenge')
      ? capChallengeRes()
      : jsonRes(200, { success: true, token: 'synthetic-cap-token', expires: Date.now() - 1000 })),
    ...CAP_OPTS,
  });
  assert.equal(expiredToken.payload.cap.failed_stage, 'redeem');
  assert.match(expiredToken.payload.cap.last_error, /expired before login/);
  assert.ok(expiredToken.payload.cap.stage_ms.redeem >= 0);
  assert.equal(JSON.stringify(expiredToken.payload).includes('synthetic-cap-token'), false);
});

test('cap success clears failed_stage/code; login failure payload carries cap', async () => {
  const ok = await tax.incometaxAdminCapTest(
    { env: ENV, fetchImpl: capAware(async () => jsonRes(200, bundle())), ...CAP_OPTS });
  assert.equal(ok.status, 200);
  assert.equal(ok.payload.cap.failed_stage, null);
  assert.equal(ok.payload.cap.code, '');
  assert.equal(ok.payload.cap.last_error, '');

  const store = memStore();
  const out = await tax.incometaxAdminLogin(
    { mobile: '01712345678', password: 'synthetic-pass' },
    {
      store, env: ENV,
      fetchImpl: capAware(async () => jsonRes(200, bundle())),
      solveCapChallenge: async () => { throw new Error('synthetic login solve boom'); },
    });
  assert.notEqual(out.status, 200);
  assert.equal(out.payload.cap.failed_stage, 'solve');
  assert.equal(out.payload.cap.source, 'login');
  assert.ok(out.payload.cap.stage_ms.solve >= 0);
  assert.ok(out.payload.cap.last_duration_ms >= 0);
});

// --- Cap expiry fail-closed + challenge/token margin ---

// challengeExpires/redeemExpires: value, () => value (computed at call
// time), or undefined to omit the field entirely.
function capExpiryHarness({ challengeExpires, redeemExpires, solve } = {}) {
  const calls = { challenge: 0, solve: 0, redeem: 0, login: 0 };
  const resolve = (value) => (typeof value === 'function' ? value() : value);
  const fetchImpl = async (url) => {
    const u = String(url);
    if (u.endsWith('/checkhomosepense/challenge')) {
      calls.challenge += 1;
      const expires = resolve(challengeExpires);
      return jsonRes(200, {
        token: 'synthetic-challenge', format: 2, behavior: true,
        ...(expires === undefined ? {} : { expires }),
        challenges: [{ protocol: 'hashwx', payload: { c: 'a'.repeat(64), d: 2, n: 16 } }],
      });
    }
    if (u.endsWith('/checkhomosepense/redeem')) {
      calls.redeem += 1;
      const expires = resolve(redeemExpires);
      return jsonRes(200, {
        success: true, token: 'synthetic-cap-token',
        ...(expires === undefined ? {} : { expires }),
      });
    }
    if (u.endsWith('/public-login')) calls.login += 1;
    return jsonRes(200, bundle());
  };
  const solveCapChallenge = async (...args) => {
    calls.solve += 1;
    return solve ? solve(...args) : capSolveStub(...args);
  };
  const login = () => tax.incometaxAdminLogin(
    { mobile: '01712345678', password: 'synthetic-pass' },
    { store: memStore(), env: ENV, fetchImpl, solveCapChallenge });
  return { calls, login };
}

const CAP_INVALID_EXPIRIES = [
  undefined, null, '', 'not-a-date', true, false, {}, [], 0, -1,
  () => Date.now() + 48 * 60 * 60 * 1000, // implausibly far ahead
];

test('cap challenge missing/invalid expiry fails closed before solving', async () => {
  for (const challengeExpires of CAP_INVALID_EXPIRIES) {
    const { calls, login } = capExpiryHarness({
      challengeExpires,
      redeemExpires: () => Date.now() + 120_000,
    });
    const out = await login();
    assert.notEqual(out.status, 200, `expires=${JSON.stringify(challengeExpires)}`);
    assert.equal(out.payload.code, 'cap_challenge_failed');
    assert.match(out.payload.error, /challenge expiry is missing or invalid/);
    assert.deepEqual(calls, { challenge: 1, solve: 0, redeem: 0, login: 0 });
  }
});

test('cap challenge inside expiry margin is not solved', async () => {
  const { calls, login } = capExpiryHarness({
    challengeExpires: () => Date.now() + 5_000,
    redeemExpires: () => Date.now() + 120_000,
  });
  const out = await login();
  assert.notEqual(out.status, 200);
  assert.equal(out.payload.code, 'cap_challenge_failed');
  assert.match(out.payload.error, /challenge expired before solving/);
  assert.deepEqual(calls, { challenge: 1, solve: 0, redeem: 0, login: 0 });
});

test('cap challenge margin consumed by solving blocks redeem', async () => {
  const { calls, login } = capExpiryHarness({
    challengeExpires: () => Date.now() + 10_600,
    redeemExpires: () => Date.now() + 120_000,
    solve: async () => {
      await new Promise((resolve) => { setTimeout(resolve, 900); });
      return capSolveStub();
    },
  });
  const out = await login();
  assert.notEqual(out.status, 200);
  assert.equal(out.payload.code, 'cap_challenge_failed');
  assert.match(out.payload.error, /challenge expired before redeem/);
  assert.deepEqual(calls, { challenge: 1, solve: 1, redeem: 0, login: 0 });
});

test('cap token missing/invalid expiry fails closed before login', async () => {
  for (const redeemExpires of CAP_INVALID_EXPIRIES) {
    const { calls, login } = capExpiryHarness({
      challengeExpires: () => Date.now() + 120_000,
      redeemExpires,
    });
    const out = await login();
    assert.notEqual(out.status, 200, `expires=${JSON.stringify(redeemExpires)}`);
    assert.equal(out.payload.code, 'cap_redeem_failed');
    assert.match(out.payload.error, /token expiry is missing or invalid/);
    assert.deepEqual(calls, { challenge: 1, solve: 1, redeem: 1, login: 0 });
  }
});

test('cap token inside expiry margin is not used for login', async () => {
  const { calls, login } = capExpiryHarness({
    challengeExpires: () => Date.now() + 120_000,
    redeemExpires: () => Date.now() + 5_000,
  });
  const out = await login();
  assert.notEqual(out.status, 200);
  assert.equal(out.payload.code, 'cap_redeem_failed');
  assert.match(out.payload.error, /token expired before login/);
  assert.deepEqual(calls, { challenge: 1, solve: 1, redeem: 1, login: 0 });
});

test('cap expiry accepts ISO, epoch-seconds and numeric-string forms', async () => {
  const forms = [
    {
      challengeExpires: () => new Date(Date.now() + 120_000).toISOString(),
      redeemExpires: () => Math.floor((Date.now() + 120_000) / 1000),
    },
    {
      challengeExpires: () => String(Date.now() + 120_000),
      redeemExpires: () => new Date(Date.now() + 120_000).toISOString(),
    },
  ];
  for (const form of forms) {
    const { calls, login } = capExpiryHarness(form);
    const out = await login();
    assert.equal(out.status, 200, JSON.stringify(out.payload));
    assert.deepEqual(calls, { challenge: 1, solve: 1, redeem: 1, login: 1 });
  }
});

// --- Overall cap deadline: challenge+solve+redeem share ONE deadline ---

test('cap deadline: hung challenge fetch is cut at overall deadline', async () => {
  let solveCalls = 0;
  let challengeSignal = null;
  const fetchImpl = async (url, init) => {
    challengeSignal = init.signal;
    // Ignores the abort signal and answers long past the deadline.
    await new Promise((resolve) => setTimeout(resolve, 600));
    return capChallengeRes();
  };
  const started = Date.now();
  const out = await tax.incometaxAdminCapTest({
    env: ENV, fetchImpl, capDeadlineMs: 120,
    solveCapChallenge: async () => { solveCalls += 1; return capSolveStub(); },
  });
  assert.ok(Date.now() - started < 450, 'challenge bounded by overall deadline');
  assert.equal(out.status, 502);
  assert.equal(out.payload.code, 'cap_deadline_exceeded');
  assert.equal(out.payload.cap.failed_stage, 'challenge');
  assert.ok(out.payload.cap.stage_ms.challenge >= 0);
  assert.equal(solveCalls, 0);
  assert.ok(challengeSignal instanceof AbortSignal);
  assert.equal(challengeSignal.aborted, true);
});

test('cap deadline: solver gets deadlineAt+signal, hung solve cut, no redeem', async () => {
  let redeemCalls = 0;
  let solveOptions = null;
  const fetchImpl = async (url) => {
    if (String(url).endsWith('/checkhomosepense/challenge')) return capChallengeRes();
    redeemCalls += 1;
    return jsonRes(200, { success: true, token: 'synthetic-cap-token', expires: Date.now() + 120_000 });
  };
  const before = Date.now();
  const started = Date.now();
  const out = await tax.incometaxAdminCapTest({
    env: ENV, fetchImpl, capDeadlineMs: 150,
    solveCapChallenge: async (challenge, options) => {
      solveOptions = options;
      await new Promise((_, reject) => {
        options.signal.addEventListener('abort',
          () => reject(options.signal.reason), { once: true });
      });
      return capSolveStub();
    },
  });
  assert.ok(Date.now() - started < 600, 'solve bounded by overall deadline');
  assert.equal(out.payload.code, 'cap_deadline_exceeded');
  assert.equal(out.payload.cap.failed_stage, 'solve');
  assert.equal(redeemCalls, 0);
  assert.ok(solveOptions.deadlineAt >= before + 100
    && solveOptions.deadlineAt <= before + 250,
  `deadlineAt propagated: ${solveOptions.deadlineAt - before} ms`);
  assert.ok(solveOptions.timeoutMs > 0 && solveOptions.timeoutMs <= 150);
  assert.ok(solveOptions.signal instanceof AbortSignal);
  assert.equal(solveOptions.signal.aborted, true);
});

test('cap deadline: hung redeem fetch is cut at overall deadline', async () => {
  const fetchImpl = async (url) => {
    if (String(url).endsWith('/checkhomosepense/challenge')) return capChallengeRes();
    await new Promise((resolve) => setTimeout(resolve, 600));
    return jsonRes(200, { success: true, token: 'synthetic-cap-token', expires: Date.now() + 120_000 });
  };
  const started = Date.now();
  const out = await tax.incometaxAdminCapTest(
    { env: ENV, fetchImpl, capDeadlineMs: 150, ...CAP_OPTS });
  assert.ok(Date.now() - started < 450, 'redeem bounded by overall deadline');
  assert.equal(out.payload.code, 'cap_deadline_exceeded');
  assert.equal(out.payload.cap.failed_stage, 'redeem');
  assert.equal(out.payload.cap.hashes, 10, 'solve hashes kept on redeem deadline');
  assert.equal(JSON.stringify(out.payload).includes('synthetic-cap-token'), false);
});

test('cap deadline is overall, not per-stage', async () => {
  // Challenge 70 ms + solve 70 ms: each under the 120 ms deadline,
  // together over it, so redeem must never be spent.
  let redeemCalls = 0;
  const fetchImpl = async (url) => {
    if (String(url).endsWith('/checkhomosepense/challenge')) {
      await new Promise((resolve) => setTimeout(resolve, 70));
      return capChallengeRes();
    }
    redeemCalls += 1;
    return jsonRes(200, { success: true, token: 'synthetic-cap-token', expires: Date.now() + 120_000 });
  };
  const started = Date.now();
  const out = await tax.incometaxAdminCapTest({
    env: ENV, fetchImpl, capDeadlineMs: 120,
    solveCapChallenge: async () => {
      await new Promise((resolve) => setTimeout(resolve, 70));
      return capSolveStub();
    },
  });
  assert.ok(Date.now() - started < 450);
  assert.equal(out.payload.code, 'cap_deadline_exceeded');
  assert.equal(out.payload.cap.failed_stage, 'solve');
  assert.equal(redeemCalls, 0);
});

test('cap deadline: success inside a short overall deadline still passes', async () => {
  const out = await tax.incometaxAdminCapTest({
    env: ENV,
    fetchImpl: capAware(async () => jsonRes(200, bundle())),
    capDeadlineMs: 5000,
    ...CAP_OPTS,
  });
  assert.equal(out.status, 200);
  assert.equal(out.payload.cap.failed_stage, null);
});

test('captcha reject: exactly one fresh cap token, retry succeeds', async () => {
  const store = memStore();
  const seq = [];
  let challengeN = 0; let loginN = 0;
  const fetchImpl = async (url, init) => {
    const u = String(url);
    if (u.endsWith('/checkhomosepense/challenge')) {
      challengeN += 1; seq.push('challenge');
      return jsonRes(200, { token: `challenge-${challengeN}`, format: 2, behavior: true,
        expires: Date.now() + 120_000,
        challenges: [{ protocol: 'hashwx', payload: { c: 'a'.repeat(64), d: 2, n: 16 } }] });
    }
    if (u.endsWith('/checkhomosepense/redeem')) {
      seq.push('redeem');
      const body = JSON.parse(init.body);
      return jsonRes(200, { success: true, token: `cap-${body.token}`, expires: Date.now() + 120_000 });
    }
    loginN += 1; seq.push(`login:${init.headers['X-Cap-Token']}`);
    if (loginN === 1) return jsonRes(403, { status: 'FAILED', message: 'Captcha verification failed' });
    return jsonRes(200, bundle());
  };
  const out = await tax.incometaxAdminLogin(
    { mobile: '01712345678', password: 'synthetic-pass' },
    { store, env: ENV, fetchImpl, ...CAP_OPTS });
  assert.equal(out.status, 200);
  assert.equal(out.payload.login_ok, true);
  assert.deepEqual(seq, ['challenge', 'redeem', 'login:cap-challenge-1',
    'challenge', 'redeem', 'login:cap-challenge-2']);
});
