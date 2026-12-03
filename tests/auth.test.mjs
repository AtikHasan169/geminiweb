// Auth tests (offline). Env must be set before importing auth.mjs.
import test from 'node:test';
import assert from 'node:assert/strict';

process.env.APP_PASSWORD = 'test-password-123';

const {
  authRequired, authenticate, hasAdminSession, issueSessionToken,
  verifySessionToken, sessionCookieHeader,
} = await import('../src/auth.mjs');

function req({ auth, apiKey, cookie, query, adminToken } = {}) {
  const headers = {};
  if (auth) headers.authorization = auth;
  if (apiKey) headers['x-api-key'] = apiKey;
  if (cookie) headers.cookie = cookie;
  if (adminToken) headers['x-admin-token'] = adminToken;
  const url = query ? new URL(`http://x/?${query}`) : null;
  return { headers, url };
}

test('auth is required when a password is set', () => {
  assert.equal(authRequired, true);
});

test('password accepted via Bearer, x-api-key and ?key=', () => {
  assert.equal(authenticate(req({ auth: 'Bearer test-password-123' })).authenticated, true);
  assert.equal(authenticate(req({ apiKey: 'test-password-123' })).authenticated, true);
  assert.equal(authenticate(req({ query: 'key=test-password-123' })).authenticated, true);
  assert.equal(authenticate(req({ auth: 'Bearer wrong' })).authenticated, false);
  assert.equal(authenticate(req({})).authenticated, false);
});

test('session token round-trips and is accepted as Bearer + cookie', () => {
  const token = issueSessionToken();
  assert.equal(verifySessionToken(token), true);
  assert.equal(authenticate(req({ auth: `Bearer ${token}` })).authenticated, true);
  assert.equal(authenticate(req({ cookie: `gateway_session=${encodeURIComponent(token)}` })).authenticated, true);
});

test('admin session check accepts session tokens only, never API/password keys', () => {
  const token = issueSessionToken();
  assert.equal(hasAdminSession(req({ auth: `Bearer ${token}` })), true);
  assert.equal(hasAdminSession(req({ cookie: `gateway_session=${encodeURIComponent(token)}` })), true);
  assert.equal(hasAdminSession(req({ adminToken: token })), true);
  assert.equal(hasAdminSession(req({ auth: 'Bearer test-password-123' })), false);
  assert.equal(hasAdminSession(req({ apiKey: 'test-password-123' })), false);
  assert.equal(hasAdminSession(req({ query: 'key=test-password-123' })), false);
  assert.equal(hasAdminSession(req({ auth: 'Bearer FCP-AAAA-AAAA-AAAA' })), false);
  assert.equal(hasAdminSession(req({})), false);
});

test('tampered and malformed tokens are rejected', () => {
  const token = issueSessionToken();
  const [a, b, c] = token.split('.');
  const tampered = `${a}.${b}.${c.slice(0, -2)}xx`;
  assert.equal(verifySessionToken(tampered), false);
  assert.equal(verifySessionToken('not-a-token'), false);
  assert.equal(verifySessionToken(''), false);
  assert.equal(verifySessionToken(null), false);
});

test('expired token is rejected', async () => {
  // Craft a legacy token issued 31 days ago (TTL is now 30 days).
  const { default: crypto } = await import('node:crypto');
  const issuedAt = Date.now() - 31 * 24 * 60 * 60 * 1000;
  const nonce = 'testnonce';
  const body = `${issuedAt}.${nonce}`;
  // auth.mjs derives its key as HMAC('geminiweb-session', APP_PASSWORD) hex;
  // replicate it here.
  const key = crypto.createHmac('sha256', 'geminiweb-session').update('test-password-123').digest('hex');
  const sig2 = crypto.createHmac('sha256', key).update(body).digest();
  const token = `${body}.${sig2.toString('base64url')}`;
  assert.equal(verifySessionToken(token), false);
});

test('session cookie is persistent first-party (Lax, 30-day Max-Age, no Partitioned)', () => {
  const httpsReq = { headers: { 'x-forwarded-proto': 'https' } };
  const header = sessionCookieHeader(issueSessionToken(), httpsReq);
  assert.match(header, /Max-Age=2592000/);
  assert.match(header, /SameSite=Lax; Secure/);
  assert.doesNotMatch(header, /Partitioned|SameSite=None/);
});
