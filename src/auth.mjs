// Authentication for geminiweb.
// APP_PASSWORD / GATEWAY_PASSWORD is the API/panel key only (generate,
// models, identity) — panel users hold it, so it must not open Admin.
// ADMIN_PASSWORD is the Admin login only. When ADMIN_PASSWORD is unset
// the API key still opens Admin (legacy) and status/UI warn to set it.
// When neither is set, no auth is required (mirrors geminiwebapi).
// Session: original geminiweb HMAC-signed `issuedAtMs.nonce.sig` token
// (base64url, no padding), 30-day sliding TTL. Accepted as:
// Authorization: Bearer <password|token>, X-Admin-Token <token>,
// x-api-key / x-goog-api-key <password>, or the gateway_session
// cookie. (Parity-era hex tokens are still verified so existing
// logins survive the revert.)
//
// ?key= is DEPRECATED (passwords in URLs leak into logs/history):
// it now authenticates the API key only, never Admin, so Google-SDK
// style ?key=<APP_PASSWORD> generate/models calls keep working while
// ?key=<ADMIN_PASSWORD> opens nothing. Use headers instead.
import crypto from 'node:crypto';
import {
  ADMIN_PASSWORD, APP_PASSWORD, EPASSPORT_API_KEY, SESSION_SECRET, SESSION_TTL_MS,
} from './config.mjs';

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

// Logout revocation: hashes of revoked session tokens, kept until
// the token would have expired anyway. In-memory by design — verify
// is synchronous on every route, and a Mongo-backed denylist would
// make every auth check async for a logout-only benefit; a restart
// forgets revocations (tokens still expire within their 30-day TTL
// and remembered login is untouched). Only the token presented at
// logout is revoked, never the owner's other devices/sessions.
const revokedTokenHashes = new Map(); // sha256 hex -> expiry ms

function tokenHash(token) {
  return crypto.createHash('sha256').update(String(token)).digest('hex');
}

export function revokeSessionToken(token) {
  if (!token || typeof token !== 'string') return false;
  const now = Date.now();
  for (const [hash, expiry] of revokedTokenHashes) {
    if (expiry <= now) revokedTokenHashes.delete(hash);
  }
  if (revokedTokenHashes.size > 10_000) {
    for (const hash of revokedTokenHashes.keys()) {
      revokedTokenHashes.delete(hash);
      if (revokedTokenHashes.size <= 10_000) break;
    }
  }
  revokedTokenHashes.set(tokenHash(token), now + SESSION_TTL_MS);
  return true;
}

function isRevokedToken(token) {
  const expiry = revokedTokenHashes.get(tokenHash(token));
  if (!expiry) return false;
  if (expiry <= Date.now()) {
    revokedTokenHashes.delete(tokenHash(token));
    return false;
  }
  return true;
}

// Revoke every session token presented on a request (cookie, Bearer,
// X-Admin-Token) — the logout route's server-side sign-out.
export function revokeSessionTokensFromRequest(req) {
  const headers = req.headers || {};
  const cookies = parseCookies(headers.cookie || headers.Cookie || '');
  const candidates = [cookies.gateway_session || ''];
  const authHeader = headers.authorization || headers.Authorization || '';
  if (authHeader.toLowerCase().startsWith('bearer ')) {
    candidates.push(authHeader.slice(7).trim());
  }
  const adminToken = headers['x-admin-token'] || headers['X-Admin-Token'] || '';
  if (adminToken) candidates.push(String(adminToken).trim());
  let revoked = 0;
  for (const candidate of candidates) {
    if (candidate && verifySessionToken(candidate)) {
      revokeSessionToken(candidate);
      revoked += 1;
    }
  }
  return revoked;
}

export function verifySessionToken(token) {
  if (!token || typeof token !== 'string') return false;
  if (isRevokedToken(token)) return false;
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

// Constant-time password compare: hash both sides first so length
// and prefix timing leak nothing. The historical trim tolerance
// (pasted password with surrounding spaces) is kept.
function constantTimeEqual(a, b) {
  const hashA = crypto.createHash('sha256').update(String(a)).digest();
  const hashB = crypto.createHash('sha256').update(String(b)).digest();
  return crypto.timingSafeEqual(hashA, hashB);
}

function matches(candidate, expected) {
  if (!expected || candidate === undefined || candidate === null) return false;
  const value = String(candidate);
  const exact = constantTimeEqual(value, expected);
  const trimmed = constantTimeEqual(value.trim(), expected);
  return exact || trimmed;
}

// Admin login brute-force throttle: per source IP (the one admin
// account has no username to key on, and a global account lock
// would let anyone lock the owner out). 10 failures in 10 minutes
// blocks that IP for 5 minutes; success clears the IP. Temporary
// only — never a permanent lockout.
export function createLoginThrottle({
  maxFailures = 10,
  windowMs = 10 * 60_000,
  blockMs = 5 * 60_000,
  now = () => Date.now(),
  maxKeys = 10_000,
} = {}) {
  const byIp = new Map(); // ip -> {failures: number[], blockedUntil}
  const entryFor = (ip) => {
    const id = String(ip || 'unknown');
    let entry = byIp.get(id);
    if (!entry) {
      entry = { failures: [], blockedUntil: 0 };
      byIp.set(id, entry);
      if (byIp.size > maxKeys) {
        for (const key of byIp.keys()) {
          byIp.delete(key);
          if (byIp.size <= maxKeys) break;
        }
      }
    }
    return entry;
  };
  return {
    check(ip) {
      const at = now();
      const entry = byIp.get(String(ip || 'unknown'));
      if (entry && entry.blockedUntil > at) {
        return {
          blocked: true,
          retryAfter: Math.max(1, Math.ceil((entry.blockedUntil - at) / 1000)),
        };
      }
      return { blocked: false, retryAfter: 0 };
    },
    recordFailure(ip) {
      const at = now();
      const entry = entryFor(ip);
      entry.failures = entry.failures.filter((t) => at - t < windowMs);
      entry.failures.push(at);
      if (entry.failures.length >= maxFailures) {
        entry.blockedUntil = at + blockMs;
        entry.failures = [];
      }
      return { blocked: entry.blockedUntil > at, retryAfter: entry.blockedUntil > at ? Math.max(1, Math.ceil((entry.blockedUntil - at) / 1000)) : 0 };
    },
    recordSuccess(ip) {
      byIp.delete(String(ip || 'unknown'));
    },
  };
}

export const loginThrottle = createLoginThrottle();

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

// Owner API key for POST /api/nid/epassport only. Accepted as
// x-api-key or Authorization: Bearer, compared in constant time
// (matches() hashes both sides first). An unset EPASSPORT_API_KEY
// authorizes nobody; this never grants Admin or other identity routes.
// Candidates presented as an e-Passport API key: x-api-key header or
// Authorization: Bearer. Shared by the owner env key check and the
// per-device key check (devices.mjs), which only acts on gw_ep_ keys.
export function epassportApiKeyCandidates(req) {
  const headers = req?.headers || {};
  const candidates = [];
  const apiKey = headers['x-api-key'] || headers['X-API-Key'] || '';
  if (apiKey) candidates.push(String(apiKey).trim());
  const authHeader = headers.authorization || headers.Authorization || '';
  if (String(authHeader).toLowerCase().startsWith('bearer ')) {
    candidates.push(String(authHeader).slice(7).trim());
  }
  return candidates.filter(Boolean);
}

export function hasEpassportApiKey(req, expected = EPASSPORT_API_KEY) {
  if (!expected) return false;
  return epassportApiKeyCandidates(req)
    .some((candidate) => matches(candidate, expected));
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
  // Deprecated ?key=: API key only, never Admin (see header note).
  // Checked last so header credentials/session still win over a
  // stray query key.
  if (u && typeof u.searchParams?.get === 'function') {
    const key = u.searchParams.get('key');
    if (key && apiKeyMatches(key)) {
      return { authenticated: true, admin: false };
    }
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
