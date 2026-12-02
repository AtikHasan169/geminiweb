// Authentication for geminiweb.
// Password env (first non-empty wins): APP_PASSWORD, ADMIN_PASSWORD,
// GATEWAY_PASSWORD, VITE_APP_PASSWORD. When none is set, no auth is required
// (mirrors geminiwebapi).
// Session: original geminiweb HMAC-signed `issuedAtMs.nonce.sig` token
// (base64url, no padding), 30-day sliding TTL. Accepted as:
// Authorization: Bearer <password|token>, X-Admin-Token <token>,
// x-api-key / x-goog-api-key <password>, ?key=<password>, or the
// gateway_session cookie. (Parity-era hex tokens are still verified so
// existing logins survive the revert.)
import crypto from 'node:crypto';
import { APP_PASSWORD, SESSION_SECRET, SESSION_TTL_MS } from './config.mjs';

export const authRequired = APP_PASSWORD.length > 0;

const EPHEMERAL_SECRET = crypto.randomBytes(32).toString('hex');

function sessionKey() {
  if (SESSION_SECRET) return SESSION_SECRET;
  if (!APP_PASSWORD) return EPHEMERAL_SECRET;
  return crypto.createHmac('sha256', 'geminiweb-session').update(APP_PASSWORD).digest('hex');
}

function paritySessionKey() {
  if (SESSION_SECRET) return SESSION_SECRET;
  if (APP_PASSWORD) {
    return crypto.createHmac('sha256', APP_PASSWORD)
      .update('gemini-gateway-session-key').digest('hex');
  }
  return EPHEMERAL_SECRET;
}

export function issueSessionToken() {
  const issuedAt = Date.now();
  const nonce = crypto.randomBytes(12).toString('base64url');
  const body = `${issuedAt}.${nonce}`;
  const sig = crypto.createHmac('sha256', sessionKey()).update(body).digest();
  return `${body}.${sig.toString('base64url')}`;
}

export function verifySessionToken(token) {
  if (!token || typeof token !== 'string') return false;
  const parts = token.split('.');
  if (parts.length !== 3) return false;
  const [issuedAtStr, nonce, sig] = parts;
  const issuedAt = Number(issuedAtStr);
  if (!Number.isFinite(issuedAt) || !nonce) return false;
  // Original format: issuedAt in milliseconds, base64url signature.
  if (Date.now() - issuedAt <= SESSION_TTL_MS && issuedAt <= Date.now() + 300_000) {
    const expected = crypto.createHmac('sha256', sessionKey())
      .update(`${issuedAtStr}.${nonce}`).digest();
    const given = Buffer.from(sig, 'base64url');
    if (given.length === expected.length && crypto.timingSafeEqual(given, expected)) return true;
  }
  // Parity-era format: issuedAt in seconds, hex signature.
  const nowSeconds = Math.floor(Date.now() / 1000);
  if (issuedAt > nowSeconds + 300) return false;
  if (nowSeconds - issuedAt > SESSION_TTL_MS / 1000) return false;
  const expected = crypto.createHmac('sha256', paritySessionKey())
    .update(`${issuedAtStr}.${nonce}`).digest('hex');
  const a = Buffer.from(sig);
  const b = Buffer.from(expected);
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

export function passwordMatches(candidate) {
  if (!APP_PASSWORD || candidate === undefined || candidate === null) return false;
  const value = String(candidate);
  return value === APP_PASSWORD || value.trim() === APP_PASSWORD;
}

function parseCookies(cookieHeader) {
  const out = {};
  if (!cookieHeader) return out;
  for (const part of String(cookieHeader).split(';')) {
    const eq = part.indexOf('=');
    if (eq === -1) continue;
    const name = part.slice(0, eq).trim();
    const value = part.slice(eq + 1).trim();
    if (name) out[name] = decodeURIComponent(value);
  }
  return out;
}

// Returns { authenticated: bool, admin: bool } for a request.
// `url` may be passed explicitly or carried on req.url.
export function authenticate(req, url = null) {
  const headers = req.headers || {};
  const u = url || req.url || null;
  const cookies = parseCookies(headers.cookie || headers.Cookie || '');
  const session = cookies.gateway_session || '';

  const bearerCandidates = [];
  const authHeader = headers.authorization || headers.Authorization || '';
  if (authHeader.toLowerCase().startsWith('bearer ')) {
    bearerCandidates.push(authHeader.slice(7).trim());
  }
  const passwordCandidates = [...bearerCandidates];
  if (headers['x-api-key']) passwordCandidates.push(String(headers['x-api-key']).trim());
  if (headers['x-goog-api-key']) {
    passwordCandidates.push(String(headers['x-goog-api-key']).trim());
  }
  if (u) {
    const key = u.searchParams.get('key');
    if (key) passwordCandidates.push(key);
  }
  const tokenCandidates = [...bearerCandidates, session];
  const adminToken = headers['x-admin-token'] || headers['X-Admin-Token'] || '';
  if (adminToken) tokenCandidates.push(String(adminToken).trim());

  if (APP_PASSWORD) {
    for (const c of passwordCandidates) {
      if (passwordMatches(c)) return { authenticated: true, admin: true };
    }
  }
  for (const c of tokenCandidates) {
    if (c && verifySessionToken(c)) return { authenticated: true, admin: true };
  }
  if (!authRequired) return { authenticated: true, admin: true };
  return { authenticated: false, admin: false };
}

export function requireAuth(req, url) {
  const a = authenticate(req, url);
  return a.authenticated ? null : a;
}

function isHttps(req) {
  if (!req) return false;
  const proto = String(req.headers?.['x-forwarded-proto'] || '').split(',')[0].trim().toLowerCase();
  if (proto) return proto === 'https';
  return Boolean(req.socket?.encrypted);
}

export function sessionCookieHeader(token, req = null) {
  const maxAge = Math.floor(SESSION_TTL_MS / 1000);
  const base = `gateway_session=${encodeURIComponent(token)}; Path=/; Max-Age=${maxAge}; HttpOnly`;
  return isHttps(req)
    ? `${base}; SameSite=Lax; Secure`
    : `${base}; SameSite=Lax`;
}

export function clearSessionCookieHeader(req = null) {
  const base = 'gateway_session=; Path=/; Max-Age=0; HttpOnly';
  return isHttps(req)
    ? `${base}; SameSite=Lax; Secure`
    : `${base}; SameSite=Lax`;
}
