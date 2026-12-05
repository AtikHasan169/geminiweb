// Authentication for geminiweb.
// APP_PASSWORD / GATEWAY_PASSWORD is the API/panel key only (generate,
// models, identity) — panel users hold it, so it must not open Admin.
// ADMIN_PASSWORD is the Admin login only. When ADMIN_PASSWORD is unset
// the API key still opens Admin (legacy) and status/UI warn to set it.
// When neither is set, no auth is required (mirrors geminiwebapi).
// Session: original geminiweb HMAC-signed `issuedAtMs.nonce.sig` token
// (base64url, no padding), 30-day sliding TTL. Accepted as:
// Authorization: Bearer <password|token>, X-Admin-Token <token>,
// x-api-key / x-goog-api-key <password>, ?key=<password>, or the
// gateway_session cookie. (Parity-era hex tokens are still verified so
// existing logins survive the revert.)
import crypto from 'node:crypto';
import { ADMIN_PASSWORD, APP_PASSWORD, SESSION_SECRET, SESSION_TTL_MS } from './config.mjs';

// Effective Admin credential: ADMIN_PASSWORD when set, else the API key
// (legacy single-password behaviour).
const EFFECTIVE_ADMIN_PASSWORD = ADMIN_PASSWORD || APP_PASSWORD;

export const authRequired = EFFECTIVE_ADMIN_PASSWORD.length > 0;
export const adminPasswordSeparate =
  ADMIN_PASSWORD.length > 0 && ADMIN_PASSWORD !== APP_PASSWORD;
export const adminPasswordWarning = !authRequired
  ? null
  : !ADMIN_PASSWORD
    ? 'Set ADMIN_PASSWORD in Railway — API key can open Admin'
    : !adminPasswordSeparate
      ? 'ADMIN_PASSWORD equals APP_PASSWORD — set a different ADMIN_PASSWORD in Railway so the API key cannot open Admin'
      : null;

const EPHEMERAL_SECRET = crypto.randomBytes(32).toString('hex');

function sessionKey() {
  if (SESSION_SECRET) {
    // With a separate ADMIN_PASSWORD, bind sessions to it so tokens
    // issued under the old API-key login stop opening Admin.
    return adminPasswordSeparate
      ? crypto.createHmac('sha256', 'geminiweb-session')
        .update(`${SESSION_SECRET}:${EFFECTIVE_ADMIN_PASSWORD}`).digest('hex')
      : SESSION_SECRET;
  }
  if (!EFFECTIVE_ADMIN_PASSWORD) return EPHEMERAL_SECRET;
  return crypto.createHmac('sha256', 'geminiweb-session').update(EFFECTIVE_ADMIN_PASSWORD).digest('hex');
}

function paritySessionKey() {
  if (SESSION_SECRET) {
    return adminPasswordSeparate
      ? crypto.createHmac('sha256', EFFECTIVE_ADMIN_PASSWORD)
        .update(`gemini-gateway-session-key:${SESSION_SECRET}`).digest('hex')
      : SESSION_SECRET;
  }
  if (EFFECTIVE_ADMIN_PASSWORD) {
    return crypto.createHmac('sha256', EFFECTIVE_ADMIN_PASSWORD)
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

function matches(candidate, expected) {
  if (!expected || candidate === undefined || candidate === null) return false;
  const value = String(candidate);
  return value === expected || value.trim() === expected;
}

// Login credential (Admin only).
export function adminPasswordMatches(candidate) {
  return matches(candidate, EFFECTIVE_ADMIN_PASSWORD);
}

// API/panel key credential (never Admin when ADMIN_PASSWORD is separate).
export function apiKeyMatches(candidate) {
  return matches(candidate, APP_PASSWORD);
}

// Back-compat alias: the login password.
export const passwordMatches = adminPasswordMatches;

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

  for (const c of passwordCandidates) {
    if (adminPasswordMatches(c)) return { authenticated: true, admin: true };
    if (apiKeyMatches(c)) {
      return { authenticated: true, admin: !adminPasswordSeparate };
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

// Identity Check on the website is Admin-login only: a valid issued
// session token (Bearer, cookie, or X-Admin-Token) is required. The API
// key, either password sent directly, and activation keys never count
// as an admin session.
export function hasAdminSession(req) {
  const headers = req.headers || {};
  const cookies = parseCookies(headers.cookie || headers.Cookie || '');
  const candidates = [cookies.gateway_session || ''];
  const authHeader = headers.authorization || headers.Authorization || '';
  if (authHeader.toLowerCase().startsWith('bearer ')) {
    candidates.push(authHeader.slice(7).trim());
  }
  const adminToken = headers['x-admin-token'] || headers['X-Admin-Token'] || '';
  if (adminToken) candidates.push(String(adminToken).trim());
  return candidates.some((token) => token && verifySessionToken(token));
}

// Admin WebSocket auth: an issued admin SESSION token only. The API
// key / either password sent directly never counts (same rule as
// hasAdminSession). With no auth configured, local Admin stays open.
export function verifyAdminSessionToken(token) {
  if (!authRequired) return true;
  return Boolean(token) && verifySessionToken(String(token));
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
