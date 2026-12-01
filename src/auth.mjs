// Authentication for geminiweb.
// Password env (first non-empty wins): APP_PASSWORD, ADMIN_PASSWORD,
// GATEWAY_PASSWORD, VITE_APP_PASSWORD. When none is set, no auth is required
// (mirrors geminiwebapi).
// Session: HMAC-signed `issuedAt.nonce.sig` token (base64url, no padding),
// 12 h TTL. Accepted as: Authorization: Bearer <password>, Bearer <token>,
// X-API-Key / x-api-key / x-goog-api-key, ?key=<password>, or the
// gateway_session cookie.
import crypto from 'node:crypto';
import { APP_PASSWORD, SESSION_SECRET, SESSION_TTL_MS } from './config.mjs';

export const authRequired = APP_PASSWORD.length > 0;

function b64url(buf) {
  return Buffer.from(buf).toString('base64url');
}

function sessionKey() {
  if (SESSION_SECRET) return SESSION_SECRET;
  // Fall back to an HMAC of the app password (same as geminiwebapi).
  return crypto.createHmac('sha256', 'geminiweb-session').update(APP_PASSWORD).digest('hex');
}

export function issueSessionToken() {
  const issuedAt = Date.now();
  const nonce = crypto.randomBytes(12).toString('base64url');
  const body = `${issuedAt}.${nonce}`;
  const sig = crypto.createHmac('sha256', sessionKey()).update(body).digest();
  return `${body}.${b64url(sig)}`;
}

export function verifySessionToken(token) {
  if (!token || typeof token !== 'string') return false;
  const parts = token.split('.');
  if (parts.length !== 3) return false;
  const [issuedAtStr, nonce, sig] = parts;
  const issuedAt = Number(issuedAtStr);
  if (!Number.isFinite(issuedAt) || !nonce) return false;
  if (Date.now() - issuedAt > SESSION_TTL_MS) return false;
  const expected = crypto.createHmac('sha256', sessionKey()).update(`${issuedAtStr}.${nonce}`).digest();
  const given = Buffer.from(sig, 'base64url');
  if (given.length !== expected.length) return false;
  return crypto.timingSafeEqual(given, expected);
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

  const candidates = [];
  const authHeader = headers.authorization || headers.Authorization || '';
  if (authHeader.toLowerCase().startsWith('bearer ')) {
    candidates.push(authHeader.slice(7).trim());
  }
  for (const h of ['x-api-key', 'x-goog-api-key']) {
    if (headers[h]) candidates.push(String(headers[h]).trim());
  }
  if (u) {
    const key = u.searchParams.get('key');
    if (key) candidates.push(key);
  }

  // Password itself is always accepted when one is configured.
  if (APP_PASSWORD) {
    for (const c of candidates) {
      if (c === APP_PASSWORD) return { authenticated: true, admin: true };
    }
  }
  // Session token / cookie.
  for (const c of [...candidates, session]) {
    if (c && verifySessionToken(c)) return { authenticated: true, admin: true };
  }
  if (!authRequired) return { authenticated: true, admin: true };
  return { authenticated: false, admin: false };
}

export function requireAuth(req, url) {
  const a = authenticate(req, url);
  return a.authenticated ? null : a;
}

export function sessionCookieHeader(token) {
  const maxAge = Math.floor(SESSION_TTL_MS / 1000);
  return `gateway_session=${encodeURIComponent(token)}; Path=/; Max-Age=${maxAge}; HttpOnly; SameSite=Lax`;
}

export function clearSessionCookieHeader() {
  return 'gateway_session=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax';
}
