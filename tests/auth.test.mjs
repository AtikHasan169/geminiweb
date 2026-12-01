// Auth tests (offline). Env must be set before importing auth.mjs.
import test from 'node:test';
import assert from 'node:assert/strict';

process.env.APP_PASSWORD = 'test-password-123';

const { authRequired, authenticate, issueSessionToken, verifySessionToken } =
  await import('../src/auth.mjs');

function req({ auth, apiKey, cookie, query } = {}) {
  const headers = {};
  if (auth) headers.authorization = auth;
  if (apiKey) headers['x-api-key'] = apiKey;
  if (cookie) headers.cookie = cookie;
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
  // Craft a token issued 13 h ago (TTL is 12 h) with the same scheme.
  const { default: crypto } = await import('node:crypto');
  const issuedAt = Date.now() - 13 * 60 * 60 * 1000;
  const nonce = 'testnonce';
  const body = `${issuedAt}.${nonce}`;
  // auth.mjs derives its key as HMAC('geminiweb-session', APP_PASSWORD) hex;
  // replicate it here.
  const key = crypto.createHmac('sha256', 'geminiweb-session').update('test-password-123').digest('hex');
  const sig2 = crypto.createHmac('sha256', key).update(body).digest();
  const token = `${body}.${sig2.toString('base64url')}`;
  assert.equal(verifySessionToken(token), false);
});
