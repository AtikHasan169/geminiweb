// Income Tax (secure.incometax.gov.bd) login session + mobile belongs-to.
//
// New eTIN SPA flow, endpoint literals from the site's own JS bundles:
//   POST /api/auth-service/open-api/public-login            (number + password)
//   POST /api/auth-service/open-api/register/verify-otp     {userName, otp}
//   POST /api/auth-service/open-api/register/resend-otp     {userName}
//   POST /api/auth-service/refresh-token                    {refreshToken}
//   POST /api/public-service/tin-application/individual/verify-nid-and-phone
//        {nationalId, nidDateOfBirth, mobileNumber} + Bearer access token
// Refresh answers data {accessToken, refreshToken, expiresAt, type}; the
// site refreshes 30 s before expiry; server refreshes 5 min before.
//
// The login form also carries a captcha whose generate/validate endpoint
// literal is not known yet, so no captcha endpoint is guessed: password
// login is attempted as-is, an upstream captcha/OTP demand surfaces as an
// exact needs-admin-login status, and the Admin card offers a write-only
// refresh-token seed (browser-assisted login) as the working path.
//
// Credentials + tokens live in ONE AES-256-GCM encrypted MongoDB document
// (storage-secret chain from mongo.mjs); nothing secret is logged or
// returned. A Mongo lease serializes refresh across instances, rotated
// refresh tokens are persisted immediately, and a failed refresh falls
// back to re-login with the stored number/password before giving up.
import crypto from 'node:crypto';
import dns from 'node:dns';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import tls from 'node:tls';
import { SocksClient } from 'socks';
import { TIN_BASE_URL } from './config.mjs';
import { normalizeBanglaDigits } from './digits.mjs';
import {
  decryptJsonBlob,
  encryptJsonBlob,
  getDocStore,
  getMongoCollection,
  mongoConfigured,
  storageSecretsFromEnv,
} from './mongo.mjs';

const COLLECTION = 'incometax_session';
const PROFILE_COLLECTION = 'incometax_profiles';
const STATE_ID = 'active_session';
const LEASE_ID = 'refresh_lease';
const UPSTREAM_TIMEOUT_MS = 30_000;
// Chained GOST/upstream proxies can take >15 s to open CONNECT to
// Income Tax (phone chain works, 15 s test timed out). Proxy tunnel
// stages get 60 s by default, configurable 1-120 s.
const PROXY_TIMEOUT_MS = 60_000;
export function proxyTimeoutMs(options = {}, fallback = PROXY_TIMEOUT_MS) {
  const raw = Number(options.timeoutMs
    ?? options.env?.INCOMETAX_PROXY_TIMEOUT_MS
    ?? process.env.INCOMETAX_PROXY_TIMEOUT_MS);
  const value = Number.isFinite(raw) && raw > 0 ? raw : fallback;
  const floor = options.timeoutMs ? 50 : 1_000;
  return Math.min(120_000, Math.max(floor, Math.round(value)));
}
// Access tokens live 90 minutes (Atik-confirmed); expiresAt from the
// site is authoritative, 90 min is only the fallback when it is absent.
// Refresh inside the last 5 minutes for retry headroom.
const ACCESS_TOKEN_LIFETIME_MS = 90 * 60_000;
const REFRESH_MARGIN_MS = 300_000;
const WORKER_INTERVAL_MS = 20_000;
const RELOGIN_BACKOFF_MS = 15 * 60_000;
const USER_AGENT =
  'Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Mobile Safari/537.36';

export const INCOMETAX_PATHS = {
  login: '/api/auth-service/open-api/public-login',
  verifyOtp: '/api/auth-service/open-api/register/verify-otp',
  resendOtp: '/api/auth-service/open-api/register/resend-otp',
  refresh: '/api/auth-service/refresh-token',
  logout: '/api/auth-service/logout',
  profile: '/api/auth-service/me',
  verifyNidPhone: '/api/public-service/tin-application/individual/verify-nid-and-phone',
};
export const INCOMETAX_USER_TYPE_PUBLIC = 4;

function codedError(status, code, message) {
  return Object.assign(new Error(message), { status, code });
}

function baseUrl(options = {}) {
  return String(options.baseUrl || TIN_BASE_URL || 'https://secure.incometax.gov.bd')
    .replace(/\/+$/, '');
}

function nowMs(options = {}) {
  return typeof options.now === 'function' ? options.now() : Date.now();
}

// 01XXXXXXXXX local form, or '' when not a BD mobile.
export function normalizeLoginMobile(raw) {
  const digits = normalizeBanglaDigits(String(raw || '')).replace(/\D+/g, '');
  if (/^01[3-9]\d{8}$/.test(digits)) return digits;
  if (/^8801[3-9]\d{8}$/.test(digits)) return digits.slice(2);
  return '';
}

function normalizeState(raw) {
  const s = raw && typeof raw === 'object' ? raw : {};
  const str = (v) => (typeof v === 'string' ? v : '');
  return {
    mobile: str(s.mobile),
    password: str(s.password),
    accessToken: str(s.accessToken),
    refreshToken: str(s.refreshToken),
    expiresAt: str(s.expiresAt),
    userType: Number.isFinite(Number(s.userType)) && s.userType !== '' && s.userType != null
      ? Number(s.userType) : null,
    userName: str(s.userName),
    pendingOtpUserName: str(s.pendingOtpUserName),
    needsAdminLogin: s.needsAdminLogin === true,
    lastError: str(s.lastError),
    lastRefreshAt: str(s.lastRefreshAt),
    lastReloginAttemptAt: str(s.lastReloginAttemptAt),
    proxyUrl: str(s.proxyUrl),
    updatedAt: str(s.updatedAt),
  };
}

function emptyState() {
  return normalizeState(null);
}

async function resolveStore(options = {}) {
  if (options.store) return options.store;
  return getDocStore(COLLECTION, options.env || process.env, options);
}

function requireStore(store) {
  if (!store) {
    throw codedError(500, 'not_configured',
      'Income Tax login needs MongoDB (set MONGODB_URI) to store the encrypted session.');
  }
  return store;
}

function requireSecret(options = {}) {
  const secrets = storageSecretsFromEnv(options.env || process.env);
  if (!secrets.length) {
    throw codedError(500, 'not_configured',
      'Income Tax login needs an encryption secret (set SESSION_SECRET / EPASSPORT_STATE_SECRET / APP_PASSWORD).');
  }
  return secrets;
}

async function loadState(options = {}) {
  const store = await resolveStore(options);
  if (!store) return { store: null, state: emptyState(), present: false };
  const doc = await store.loadDoc(STATE_ID);
  if (!doc || typeof doc.blob !== 'string' || !doc.blob) {
    return { store, state: emptyState(), present: false };
  }
  const secrets = storageSecretsFromEnv(options.env || process.env);
  for (const secret of secrets) {
    try {
      return { store, state: normalizeState(decryptJsonBlob(doc.blob, secret)), present: true };
    } catch { /* try the next secret in the chain */ }
  }
  throw codedError(500, 'not_configured',
    'Stored Income Tax session cannot be decrypted (check the storage secret, or Reset in Admin and save again).');
}

async function saveState(store, state, options = {}) {
  const secrets = requireSecret(options);
  const next = normalizeState({ ...state, updatedAt: new Date(nowMs(options)).toISOString() });
  await store.saveDoc(STATE_ID, {
    _id: STATE_ID,
    blob: encryptJsonBlob(next, secrets[0]),
    updated_at: next.updatedAt,
  });
  return next;
}

function statusPayload(state, options = {}) {
  const configured = Boolean(state.mobile && state.password) || Boolean(state.refreshToken);
  return {
    ok: true,
    configured,
    mongo_configured: mongoConfigured(options.env || process.env) || Boolean(options.store),
    encryption_available: storageSecretsFromEnv(options.env || process.env).length > 0,
    has_credentials: Boolean(state.mobile && state.password),
    saved_mobile: state.mobile ? `${state.mobile.slice(0, 3)}****${state.mobile.slice(-3)}` : '',
    has_session: Boolean(state.accessToken),
    has_refresh_token: Boolean(state.refreshToken),
    access_expires_at: state.expiresAt || null,
    expires_in_seconds: state.expiresAt
      ? Math.max(0, Math.round((Date.parse(state.expiresAt) - Date.now()) / 1000)) : null,
    token_lifetime_minutes: 90,
    user_type: state.userType,
    needs_admin_login: state.needsAdminLogin,
    otp_pending: Boolean(state.pendingOtpUserName),
    last_error: state.lastError || null,
    last_refresh_at: state.lastRefreshAt || null,
    transport: proxyStatus(options, state),
  };
}


const PROXY_FORMAT_HINT =
  'Use socks5://user:pass@host:port or host:port@user:pass (host must be an IP address or domain name).';

function isValidProxyHost(hostInput) {
  const host = String(hostInput || '').trim().replace(/^\[|\]$/g, '');
  if (!host) return false;
  if (net.isIP(host)) return true;
  // A bare word (for example a username mistaken for the host) is never a
  // proxy host: require a dotted domain with valid labels and a real TLD.
  if (!host.includes('.') || host.length > 253) return false;
  const labels = host.split('.');
  if (labels.length < 2) return false;
  if (!labels.every((label) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(label))) return false;
  return /^(?:[a-z]{2,}|xn--[a-z0-9-]{2,})$/i.test(labels[labels.length - 1]);
}

function proxyHostForUrl(host) {
  const clean = String(host).trim().replace(/^\[|\]$/g, '');
  return net.isIP(clean) === 6 ? `[${clean}]` : clean;
}

function encodeProxyCredential(value) {
  let decoded = String(value);
  try { decoded = decodeURIComponent(decoded); } catch { /* keep raw */ }
  return encodeURIComponent(decoded);
}

function proxyParseFail(error) {
  return { url: null, error };
}

// Parse every accepted proxy form without ever guessing which side is the
// host when both sides could be one:
//   socks5://user:pass@host:port   (standard URL form)
//   host:port@user:pass            (common pasted form)
//   socks5://host:port@user:pass   (scheme added to the pasted form; the
//                                   URL parser alone would read the host
//                                   as the username and the username as
//                                   the host, causing ENOTFOUND <user>)
//   user:pass@host:port, host:port
export function parseProxyUrl(rawInput) {
  const raw = String(rawInput || '').trim();
  if (!raw) return { url: '', error: '' };
  if (/\s/.test(raw)) {
    return proxyParseFail(`Proxy contains spaces. ${PROXY_FORMAT_HINT}`);
  }

  const schemeMatch = raw.match(/^([a-z][a-z0-9+.-]*):\/\/(.+)$/i);
  let candidate = raw;

  if (schemeMatch) {
    const scheme = schemeMatch[1].toLowerCase();
    const rest = schemeMatch[2];
    if (!['http', 'https', 'socks5', 'socks5h'].includes(scheme)) {
      return proxyParseFail(`Unsupported proxy scheme "${scheme}://". ${PROXY_FORMAT_HINT}`);
    }
    // scheme://A:B@C:D — swapped form when A is a real host, B is its port,
    // and C is not a real host (it is the username). Ambiguous when both
    // A and C look like hosts and both B and D look like ports.
    const swapped = rest.match(/^(\[[^\]]+\]|[^/@\s:]+):(\d{1,5})@([^/@\s:]+):([^/@\s]+)$/);
    if (swapped) {
      const [, leftHost, leftPort, user, pass] = swapped;
      const leftIsHost = isValidProxyHost(leftHost);
      const rightIsHost = isValidProxyHost(user);
      const passIsPort = /^\d{1,5}$/.test(pass);
      if (leftIsHost && !rightIsHost) {
        candidate = `${scheme}://${encodeProxyCredential(user)}:${encodeProxyCredential(pass)}@${proxyHostForUrl(leftHost)}:${leftPort}`;
      } else if (leftIsHost && rightIsHost && passIsPort) {
        return proxyParseFail(
          `Proxy format is ambiguous: both sides look like host:port. ${PROXY_FORMAT_HINT}`);
      }
    } else {
      // scheme://host:port@user with the password missing: URL parsing
      // would treat the username as the host. Say exactly what is missing.
      const missingPass = rest.match(/^(\[[^\]]+\]|[^/@\s:]+):(\d{1,5})@([^/@\s:]+)$/);
      if (missingPass && isValidProxyHost(missingPass[1]) && !isValidProxyHost(missingPass[3])) {
        return proxyParseFail(
          `Proxy password is missing. ${PROXY_FORMAT_HINT}`);
      }
    }
  } else {
    // No scheme: A:B@C:D is host:port@user:pass when A is a real host and
    // B is a port; user:pass@host:port when C is a real host and D is a
    // port. Both at once is ambiguous and must not be guessed.
    const atForm = raw.match(/^(\[[^\]]+\]|[^/@\s:]+):([^/@\s]+)@([^/@\s:]+):([^/@\s]+)$/);
    const missingPass = raw.match(/^(\[[^\]]+\]|[^/@\s:]+):(\d{1,5})@([^/@\s:]+)$/);
    const hostPort = raw.match(/^(\[[^\]]+\]|[^/@\s:]+):(\d{1,5})$/);
    if (atForm) {
      const [, left, leftSecond, right, rightSecond] = atForm;
      const hostFirst = isValidProxyHost(left) && /^\d{1,5}$/.test(leftSecond);
      const authFirst = isValidProxyHost(right) && /^\d{1,5}$/.test(rightSecond);
      if (hostFirst && authFirst) {
        return proxyParseFail(
          `Proxy format is ambiguous: both sides look like host:port. ${PROXY_FORMAT_HINT}`);
      }
      if (hostFirst) {
        candidate = `socks5://${encodeProxyCredential(right)}:${encodeProxyCredential(rightSecond)}@${proxyHostForUrl(left)}:${leftSecond}`;
      } else if (authFirst) {
        candidate = `socks5://${encodeProxyCredential(left)}:${encodeProxyCredential(leftSecond)}@${proxyHostForUrl(right)}:${rightSecond}`;
      } else if (/^\d{1,5}$/.test(leftSecond) && !isValidProxyHost(left)) {
        return proxyParseFail(
          'Proxy host is not an IP address or domain name. ' + PROXY_FORMAT_HINT);
      } else if (/^\d{1,5}$/.test(rightSecond) && !isValidProxyHost(right)) {
        return proxyParseFail(
          'Proxy host is not an IP address or domain name. ' + PROXY_FORMAT_HINT);
      } else {
        return proxyParseFail(`Proxy format not recognized. ${PROXY_FORMAT_HINT}`);
      }
    } else if (missingPass && isValidProxyHost(missingPass[1]) && !isValidProxyHost(missingPass[3])) {
      return proxyParseFail(`Proxy password is missing. ${PROXY_FORMAT_HINT}`);
    } else if (hostPort) {
      if (!isValidProxyHost(hostPort[1])) {
        return proxyParseFail(
          'Proxy host is not an IP address or domain name. ' + PROXY_FORMAT_HINT);
      }
      candidate = `socks5://${proxyHostForUrl(hostPort[1])}:${hostPort[2]}`;
    } else {
      return proxyParseFail(`Proxy format not recognized. ${PROXY_FORMAT_HINT}`);
    }
  }

  let url;
  try {
    url = new URL(candidate);
  } catch {
    return proxyParseFail(`Proxy format not recognized. ${PROXY_FORMAT_HINT}`);
  }
  if (!['http:', 'https:', 'socks5:', 'socks5h:'].includes(url.protocol)
    || url.search || url.hash
    || (url.pathname && url.pathname !== '/')) {
    return proxyParseFail(`Proxy format not recognized. ${PROXY_FORMAT_HINT}`);
  }
  if (!isValidProxyHost(url.hostname)) {
    // Covers a previously stored malformed proxy (username saved as host):
    // report it exactly instead of attempting DNS on a bare word.
    return proxyParseFail(
      'Saved proxy host is not an IP address or domain name; re-enter the proxy. '
      + PROXY_FORMAT_HINT);
  }
  const port = Number(url.port
    || (url.protocol === 'https:' ? 443 : url.protocol.startsWith('socks') ? 1080 : 8080));
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    return proxyParseFail(`Proxy port must be between 1 and 65535. ${PROXY_FORMAT_HINT}`);
  }
  url.port = String(port);
  url.pathname = '';
  return { url: url.toString().replace(/\/$/, ''), error: '' };
}

export function normalizeProxyUrl(rawInput) {
  const parsed = parseProxyUrl(rawInput);
  return parsed.error ? null : parsed.url;
}

function proxyConfigFromRaw(raw, source) {
  if (!raw) {
    return {
      configured: false, mode: 'direct', source: 'direct',
      protocol: null, host: null, port: null, valid: true,
    };
  }
  const parsed = parseProxyUrl(raw);
  if (parsed.error || !parsed.url) {
    return {
      configured: true, mode: 'proxy', source,
      protocol: null, host: null, port: null, valid: false,
      error: parsed.error || `Proxy format not recognized. ${PROXY_FORMAT_HINT}`,
    };
  }
  const url = new URL(parsed.url);
  return {
    configured: true, mode: 'proxy', source, valid: true, error: '',
    protocol: url.protocol.replace(':', ''), host: url.hostname,
    port: Number(url.port), url,
  };
}

// Stored Admin proxy wins; environment proxy is only the fallback.
export function incometaxProxyConfig(options = {}, state = null) {
  const env = options.env || process.env;
  if (options.proxyUrl != null && String(options.proxyUrl).trim()) {
    return proxyConfigFromRaw(String(options.proxyUrl).trim(), 'request');
  }
  const stored = String(state?.proxyUrl || options.storedProxyUrl || '').trim();
  if (stored) return proxyConfigFromRaw(stored, 'admin');
  const raw = String(env.INCOMETAX_PROXY_URL
    || env.INCOMETAX_HTTPS_PROXY || env.HTTPS_PROXY || env.https_proxy || '').trim();
  return proxyConfigFromRaw(raw, raw ? 'env' : 'direct');
}

function proxyStatus(options = {}, state = null) {
  const p = incometaxProxyConfig(options, state);
  return {
    mode: p.mode, configured: p.configured, valid: p.valid, source: p.source,
    protocol: p.protocol, host: p.host, port: p.port,
    error: p.error || null,
    has_stored_proxy: Boolean(state?.proxyUrl),
    env: 'INCOMETAX_PROXY_URL',
    hint: p.configured
      ? (p.valid
        ? `Income Tax requests route through the ${p.source === 'admin' ? 'Admin-saved' : 'environment'} proxy.`
        : (p.error || 'Proxy is invalid.'))
      : 'Direct Railway egress. Save a Bangladesh-reachable proxy in Admin, or set INCOMETAX_PROXY_URL.',
  };
}

// RFC 1928 SOCKS5 CONNECT reply codes. Code 1 is deliberately vague
// ("general failure"): the proxy accepted auth but could not open the
// target connection — target blocked from the exit, proxy DNS failure,
// or the proxy's own egress is dead. The generic exit test below is what
// separates those cases.
export const SOCKS_REPLY_MEANINGS = {
  1: 'general failure (proxy could not connect to the target)',
  2: 'connection not allowed by proxy rules',
  3: 'network unreachable from the proxy',
  4: 'host unreachable from the proxy',
  5: 'connection refused by the target',
  6: 'TTL expired',
  7: 'command not supported by the proxy',
  8: 'address type not supported by the proxy',
};

function proxyError(code, message, extra = {}) {
  return Object.assign(new Error(message), { code, ...extra });
}

const SOCKS_REPLY_BY_NAME = {
  Failure: 1, NotAllowed: 2, NetworkUnreachable: 3,
  HostUnreachable: 4, ConnectionRefused: 5, TTLExpired: 6,
  CommandNotSupported: 7, AddressNotSupported: 8,
};

// SOCKS5 via the maintained `socks` client (same wire behaviour as GOST:
// no-auth + user/pass offered, domain/IPv4/IPv6 CONNECT, buffered
// fragmented/coalesced replies, excess bytes replayed to the socket).
// Library errors are mapped back to the exact Admin codes; credentials
// from the error's options are never copied into the message.
async function socksTunnelSocket(proxy, targetHost, targetPort, timeoutMs, stages = null) {
  const username = proxy.url.username
    ? decodeURIComponent(proxy.url.username) : '';
  const password = proxy.url.password
    ? decodeURIComponent(proxy.url.password) : '';
  const started = Date.now();
  // Pre-connect so TCP-to-proxy time is measured separately from the
  // SOCKS greeting/auth/CONNECT handshake that follows.
  const existing = await new Promise((resolve, reject) => {
    const sock = net.connect(proxy.port, proxy.host);
    const timer = setTimeout(() => {
      sock.destroy();
      reject(proxyError('PROXY_TIMEOUT',
        `TCP connect to SOCKS proxy timed out after ${timeoutMs} ms`));
    }, timeoutMs);
    sock.once('connect', () => { clearTimeout(timer); resolve(sock); });
    sock.once('error', (err) => { clearTimeout(timer); reject(err); });
  }).catch((err) => {
    if (stages) stages.tcp_connect_ms = Date.now() - started;
    throw err;
  });
  if (stages) stages.tcp_connect_ms = Date.now() - started;
  const handshakeStarted = Date.now();
  const remaining = Math.max(50, timeoutMs - (handshakeStarted - started));
  try {
    const { socket } = await SocksClient.createConnection({
      command: 'connect',
      destination: { host: targetHost, port: targetPort },
      proxy: {
        host: proxy.host, port: proxy.port, type: 5,
        ...(username ? { userId: username, password } : {}),
      },
      timeout: remaining,
      existing_socket: existing,
      set_tcp_nodelay: true,
    });
    if (stages) stages.socks_auth_connect_ms = Date.now() - handshakeStarted;
    socket.setTimeout(0);
    return socket;
  } catch (err) {
    if (stages) stages.socks_auth_connect_ms = Date.now() - handshakeStarted;
    const message = String(err?.message || err || 'SOCKS proxy failed');
    if (/timed out/i.test(message)) {
      throw proxyError('PROXY_TIMEOUT',
        `SOCKS auth/CONNECT timed out after ${timeoutMs} ms total (TCP ${stages?.tcp_connect_ms ?? '?'} ms, auth+CONNECT ${stages?.socks_auth_connect_ms ?? '?'} ms)`);
    }
    if (/Authentication failed|no accepted authentication/i.test(message)) {
      throw proxyError('PROXY_AUTH_FAILED',
        'SOCKS proxy authentication failed: username/password rejected, no acceptable authentication method, or this server IP is not whitelisted.');
    }
    const rejected = message.match(/proxy rejected connection - (\w+)/i);
    if (rejected) {
      const reply = SOCKS_REPLY_BY_NAME[rejected[1]] ?? null;
      throw proxyError('PROXY_CONNECT_FAILED',
        `SOCKS proxy CONNECT rejected (code ${reply ?? '?'}: ${SOCKS_REPLY_MEANINGS[reply] || rejected[1]}) for ${targetHost}:${targetPort}`,
        { socks_reply: reply });
    }
    if (/invalid socks5|invalid socks|unknown authentication/i.test(message)) {
      throw proxyError('PROXY_PROTOCOL',
        `Not a SOCKS5 proxy: ${message}. The port may be an HTTP proxy — try http:// instead of socks5://.`);
    }
    if (/socket closed/i.test(message)) {
      throw proxyError('PROXY_CONNECT_FAILED',
        `SOCKS proxy closed the connection before CONNECT completed for ${targetHost}:${targetPort}`);
    }
    const rawCode = message.match(/\b(E[A-Z]{3,})\b/)?.[1];
    throw proxyError(rawCode || err?.code || 'PROXY_CONNECT_FAILED', message);
  }
}

function tunnelSocket(proxy, targetHost, targetPort, timeoutMs = PROXY_TIMEOUT_MS, stages = null) {
  return new Promise((resolve, reject) => {
    let settled = false;
    const fail = (e) => {
      if (settled) return;
      settled = true;
      reject(Object.assign(e, { code: e.code || 'PROXY_CONNECT_FAILED' }));
    };
    const done = (socket) => {
      if (settled) { socket.destroy(); return; }
      settled = true;
      resolve(socket);
    };
    const auth = proxy.url.username
      ? Buffer.from(`${decodeURIComponent(proxy.url.username)}:${decodeURIComponent(proxy.url.password || '')}`).toString('base64') : '';
    if (proxy.protocol.startsWith('socks')) {
      socksTunnelSocket(proxy, targetHost, targetPort, timeoutMs, stages).then(done, fail);
      return;
    }
    const connectHeaders = {
      Host: `${targetHost}:${targetPort}`,
      ...(auth ? { 'Proxy-Authorization': `Basic ${auth}` } : {}),
    };
    const httpConnectError = (statusCode, statusLine) => (statusCode === 407
      ? proxyError('PROXY_AUTH_FAILED',
        `HTTP proxy authentication failed (HTTP 407): username/password rejected or IP not whitelisted.`)
      : proxyError('PROXY_CONNECT_FAILED',
        `HTTP proxy CONNECT failed with HTTP ${statusCode}${statusLine ? ` (${statusLine})` : ''} for ${targetHost}:${targetPort}`,
        { http_status: statusCode }));
    const connect = () => {
      const req = http.request({
        host: proxy.host, port: proxy.port, method: 'CONNECT',
        path: `${targetHost}:${targetPort}`,
        headers: connectHeaders,
        timeout: timeoutMs,
      });
      req.once('connect', (res, socket, head) => {
        if (res.statusCode !== 200) {
          socket.destroy();
          fail(httpConnectError(res.statusCode, res.statusMessage));
          return;
        }
        if (head?.length) socket.unshift(head);
        done(socket);
      });
      // A plain HTTP response (not CONNECT) means this port is not an
      // HTTP CONNECT proxy — commonly a SOCKS port used as http://.
      req.once('response', (res) => {
        res.resume();
        fail(proxyError('PROXY_PROTOCOL',
          `Not an HTTP CONNECT proxy: it answered CONNECT with a plain HTTP ${res.statusCode} response. The port may be a SOCKS5 proxy — try socks5:// instead of http://.`));
      });
      req.once('timeout', () => req.destroy(proxyError(
        'PROXY_TIMEOUT', `HTTP proxy CONNECT timed out after ${timeoutMs} ms`)));
      req.once('error', (err) => {
        if (/Parse Error|Invalid method|HPE_/i.test(String(err?.message || err?.code || ''))) {
          fail(proxyError('PROXY_PROTOCOL',
            'Not an HTTP proxy: the reply was not valid HTTP. The port may be a SOCKS5 proxy — try socks5:// instead of http://.'));
          return;
        }
        fail(err);
      });
      req.end();
    };
    if (proxy.protocol === 'https') {
      // HTTPS proxy: TLS to proxy, then CONNECT over it via raw write.
      const socket = tls.connect({
        host: proxy.host, port: proxy.port, servername: proxy.host, timeout: timeoutMs,
      });
      socket.once('error', fail);
      socket.once('secureConnect', () => {
        socket.write(`CONNECT ${targetHost}:${targetPort} HTTP/1.1\r\nHost: ${targetHost}:${targetPort}\r\n${auth ? `Proxy-Authorization: Basic ${auth}\r\n` : ''}\r\n`);
        let buf = Buffer.alloc(0);
        socket.on('data', (chunk) => {
          buf = Buffer.concat([buf, chunk]);
          const end = buf.indexOf('\r\n\r\n');
          if (end < 0) return;
          const head = buf.subarray(0, end).toString('latin1');
          const match = head.match(/^HTTP\/1\.[01] (\d{3})\b[^\r\n]*/);
          if (!match) {
            socket.destroy();
            fail(proxyError('PROXY_PROTOCOL',
              'Not an HTTPS CONNECT proxy: the reply was not valid HTTP.'));
            return;
          }
          if (match[1] !== '200') {
            socket.destroy();
            fail(httpConnectError(Number(match[1]), match[0]));
            return;
          }
          socket.removeAllListeners('data'); socket.setTimeout(0);
          socket.removeAllListeners('error');
          const rest = buf.subarray(end + 4);
          if (rest.length) socket.unshift(rest);
          done(socket);
        });
      });
    } else connect();
  });
}

async function resolveTargetIpv4(hostname, options = {}) {
  const resolve4 = options.resolve4
    || ((name) => dns.promises.resolve4(name));
  const addresses = await resolve4(hostname);
  const first = Array.isArray(addresses)
    ? addresses.find((a) => net.isIP(a) === 4) : null;
  if (!first) {
    throw proxyError('ENOTFOUND', `No IPv4 address resolved for ${hostname}`);
  }
  return first;
}

// One HTTPS request through the proxy. For SOCKS with a domain target the
// domain form (proxy-side DNS) is tried first; if the tunnel itself is
// rejected, the locally resolved IPv4 form is tried once — some proxies
// cannot resolve or refuse domain-form CONNECT but accept IPv4. TLS SNI
// and certificate validation always use the real hostname, and the retry
// only happens before any request bytes are sent, so POSTs are never
// duplicated. Every tunnel attempt is appended to options.attempts when
// an array is supplied (Admin proxy-test diagnostics).
async function proxyRequest(proxy, target, {
  method = 'GET', path = '/', bodyText = '', headers = {},
  timeoutMs = PROXY_TIMEOUT_MS, attempts = null, resolve4 = null,
} = {}) {
  const targetPort = Number(target.port || 443);
  const connectHosts = [target.hostname];
  let lastError = null;
  for (let i = 0; i < connectHosts.length; i += 1) {
    const connectHost = connectHosts[i];
    const started = Date.now();
    const stages = {
      tcp_connect_ms: null, socks_auth_connect_ms: null,
      tunnel_ms: null, tls_ms: null, http_first_byte_ms: null,
    };
    let raw;
    try {
      raw = await tunnelSocket(proxy, connectHost, targetPort, timeoutMs, stages);
      stages.tunnel_ms = Date.now() - started;
    } catch (err) {
      if (attempts) {
        attempts.push({
          address_type: net.isIP(connectHost) ? 'ipv4' : 'domain',
          connect_host: connectHost, ok: false,
          latency_ms: Date.now() - started,
          error_code: err.code || null,
          socks_reply: err.socks_reply ?? null,
          cause: networkCause(err), stages,
        });
      }
      lastError = err;
      const canFallback = proxy.protocol.startsWith('socks')
        && connectHosts.length === 1
        && !net.isIP(target.hostname)
        && err.code !== 'PROXY_AUTH_FAILED'
        && err.code !== 'PROXY_PROTOCOL';
      if (!canFallback) throw err;
      try {
        connectHosts.push(await resolveTargetIpv4(target.hostname, { resolve4 }));
      } catch (dnsErr) {
        if (attempts) {
          attempts.push({
            address_type: 'ipv4', connect_host: null, ok: false,
            latency_ms: 0, error_code: dnsErr.code || null,
            socks_reply: null,
            cause: `IPv4 fallback unavailable: ${networkCause(dnsErr)}`,
          });
        }
        throw err;
      }
      continue;
    }
    const attempt = {
      address_type: net.isIP(connectHost) ? 'ipv4' : 'domain',
      connect_host: connectHost, ok: true,
      latency_ms: Date.now() - started,
      error_code: null, socks_reply: null, cause: null, stages,
    };
    if (attempts) attempts.push(attempt);
    const tlsStarted = Date.now();
    const socket = tls.connect({ socket: raw, servername: target.hostname });
    try {
      await new Promise((resolve, reject) => {
        socket.once('secureConnect', resolve);
        socket.once('error', reject);
        socket.setTimeout(timeoutMs, () => socket.destroy(proxyError(
          'PROXY_TIMEOUT', `TLS handshake through proxy timed out after ${timeoutMs} ms`)));
      });
    } catch (err) {
      stages.tls_ms = Date.now() - tlsStarted;
      attempt.tls_error_code = err.code || null;
      attempt.cause = networkCause(err);
      socket.destroy();
      throw err;
    }
    stages.tls_ms = Date.now() - tlsStarted;
    socket.setTimeout(0);
    const httpStarted = Date.now();
    return new Promise((resolve, reject) => {
      const req = https.request({
        host: target.hostname, port: targetPort, path, method,
        headers: {
          Host: target.hostname,
          ...headers,
          ...(bodyText ? { 'Content-Length': Buffer.byteLength(bodyText) } : {}),
        },
        agent: false, createConnection: () => socket, timeout: timeoutMs,
      }, (res) => {
        stages.http_first_byte_ms = Date.now() - httpStarted;
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => resolve({
          status: res.statusCode || 0,
          text: Buffer.concat(chunks).toString('utf8'),
          headers: res.headers || {},
        }));
      });
      req.once('timeout', () => req.destroy(proxyError(
        'PROXY_TIMEOUT', `Request through proxy timed out after ${timeoutMs} ms`)));
      req.once('error', reject);
      req.end(bodyText || undefined);
    });
  }
  throw lastError || proxyError('PROXY_CONNECT_FAILED', 'Proxy tunnel failed');
}

async function proxyPost(proxy, target, path, bodyText, headers, options = {}) {
  return proxyRequest(proxy, target, {
    method: 'POST', path, bodyText, headers,
    timeoutMs: proxyTimeoutMs(options),
    resolve4: options.resolve4 || null,
  });
}

function networkCause(err) {
  const cause = err && err.cause ? err.cause : err;
  const code = (cause && (cause.code || cause.name)) || '';
  const message = (cause && cause.message) || (err && err.message) || '';
  return [code, message].filter(Boolean).join(': ').slice(0, 300);
}

async function upstreamPost(path, body, options = {}, accessToken = '', step = 'request') {
  const target = new URL(baseUrl(options));
  const headers = {
    'Content-Type': 'application/json',
    Accept: 'application/json, text/plain, */*',
    Origin: baseUrl(options),
    Referer: `${baseUrl(options)}/`,
    'User-Agent': USER_AGENT,
    ...(accessToken ? { Authorization: `Bearer ${accessToken}` } : {}),
  };
  const bodyText = JSON.stringify(body ?? {});
  let proxyState = options.state || null;
  if (!options.fetchImpl && options.proxyUrl == null && !proxyState) {
    try { proxyState = (await loadState(options)).state; } catch { proxyState = null; }
  }
  const proxy = options.fetchImpl
    ? { configured: false, mode: 'direct', source: 'direct', valid: true }
    : incometaxProxyConfig(options, proxyState);
  let status; let text;
  try {
    if (proxy.configured && !proxy.valid) {
      throw Object.assign(new Error(`Income Tax proxy is invalid: ${proxy.error || PROXY_FORMAT_HINT}`), { code: 'PROXY_CONFIG_INVALID' });
    }
    if (proxy.configured) {
      ({ status, text } = await proxyPost(proxy, target, path, bodyText, headers, options));
    } else {
      const fetchImpl = options.fetchImpl || fetch;
      const res = await fetchImpl(`${baseUrl(options)}${path}`, {
        method: 'POST', headers, body: bodyText,
        signal: AbortSignal.timeout(UPSTREAM_TIMEOUT_MS),
      });
      status = res.status;
      text = await res.text().catch(() => '');
    }
  } catch (err) {
    const cause = networkCause(err);
    const route = proxy.configured
      ? ` via ${proxy.protocol || 'invalid'} proxy ${proxy.host || ''}${proxy.port ? `:${proxy.port}` : ''}` : ' via direct egress';
    throw Object.assign(codedError(502, 'upstream_error',
      `Income Tax ${step} failed: site unreachable${route}, attempted ${target.hostname}:${target.port || 443}${cause ? ` (${cause})` : ''}.`),
    { upstream: { step, status: 0, message: 'site unreachable', cause, transport: proxyStatus(options, proxyState), attempted: `${target.hostname}:${target.port || 443}` } });
  }
  let payload = null;
  try { payload = text ? JSON.parse(text) : null; } catch { payload = null; }
  return { status, payload, text };
}

function upstreamMessage(payload, fallback) {
  const msg = payload && (payload.message || payload.errorMessage || payload.error
    || payload.detail || payload.title);
  return typeof msg === 'string' && msg.trim() ? msg.trim().slice(0, 300) : fallback;
}

// Token bundle from a login / OTP / refresh response, or null.
function tokenBundle(payload) {
  const data = payload && typeof payload === 'object'
    ? (payload.data && typeof payload.data === 'object' ? payload.data : payload)
    : null;
  if (!data || typeof data.accessToken !== 'string' || !data.accessToken) return null;
  return {
    accessToken: data.accessToken,
    refreshToken: typeof data.refreshToken === 'string' ? data.refreshToken : '',
    expiresAt: typeof data.expiresAt === 'string' ? data.expiresAt
      : (Number.isFinite(Number(data.expiresAt)) && data.expiresAt != null
        ? new Date(Number(data.expiresAt) < 1e12
          ? Number(data.expiresAt) * 1000 : Number(data.expiresAt)).toISOString() : ''),
    userType: data.type != null && Number.isFinite(Number(data.type)) ? Number(data.type) : null,
    userName: typeof data.userName === 'string' ? data.userName : '',
  };
}

function applyBundle(state, bundle, options = {}) {
  return normalizeState({
    ...state,
    accessToken: bundle.accessToken,
    // A response without a rotated refresh token keeps the stored one.
    refreshToken: bundle.refreshToken || state.refreshToken,
    expiresAt: bundle.expiresAt || new Date(nowMs(options) + ACCESS_TOKEN_LIFETIME_MS).toISOString(),
    userType: bundle.userType ?? state.userType,
    userName: bundle.userName || state.userName,
    pendingOtpUserName: '',
    needsAdminLogin: false,
    lastError: '',
    lastRefreshAt: new Date(nowMs(options)).toISOString(),
  });
}

function expiryMs(state) {
  const ms = Date.parse(state.expiresAt || '');
  return Number.isFinite(ms) ? ms : 0;
}

function accessUsable(state, options = {}) {
  return Boolean(state.accessToken)
    && expiryMs(state) - nowMs(options) > REFRESH_MARGIN_MS;
}

// One password login attempt. Returns {kind:'tokens',bundle} |
// {kind:'otp',userName,message} | throws codedError with exact reason.
// No captcha endpoint is known, so none is guessed: if the site demands
// a captcha the error says so and the caller marks needs-admin-login.
async function attemptLogin(mobile, password, options = {}) {
  const body = { mobile, countryCode: '+88', password };
  if (options.captchaAnswer) {
    body.captcha = String(options.captchaAnswer);
    body.captchaAnswer = String(options.captchaAnswer);
  }
  const { status, payload } = await upstreamPost(INCOMETAX_PATHS.login, body, options, '', 'login');
  const bundle = tokenBundle(payload);
  if (bundle) return { kind: 'tokens', bundle };
  const data = payload && typeof payload.data === 'object' && payload.data ? payload.data : {};
  const userName = (typeof data.userName === 'string' && data.userName)
    || (typeof payload?.userName === 'string' && payload.userName) || '';
  const otpMessage = (typeof data.otpMessage === 'string' && data.otpMessage)
    || (typeof payload?.otpMessage === 'string' && payload.otpMessage) || '';
  if (userName || otpMessage) {
    return {
      kind: 'otp',
      userName: userName || mobile,
      message: otpMessage || upstreamMessage(payload, 'OTP sent. Enter the OTP to finish login.'),
    };
  }
  const serverMessage = upstreamMessage(payload, 'no server message');
  const code = /captcha/i.test(serverMessage) ? 'captcha_required' : 'login_failed';
  throw Object.assign(codedError(502, code,
    code === 'captcha_required'
      ? `Income Tax login needs a captcha (HTTP ${status}: ${serverMessage}). Log in in the browser and save the refresh token seed in Admin.`
      : `Income Tax login failed (HTTP ${status}: ${serverMessage}).`),
  { upstream: { step: 'login', status, message: serverMessage } });
}

async function attemptRefresh(state, options = {}) {
  const { status, payload } = await upstreamPost(
    INCOMETAX_PATHS.refresh, { refreshToken: state.refreshToken }, options, '', 'refresh');
  const bundle = tokenBundle(payload);
  if (bundle) return bundle;
  const serverMessage = upstreamMessage(payload, 'no server message');
  throw Object.assign(codedError(502, 'refresh_failed',
    `Income Tax token refresh failed (HTTP ${status}: ${serverMessage}).`),
  { upstream: { step: 'refresh', status, message: serverMessage } });
}

// Refresh (or re-login) under the Mongo lease. Returns fresh state.
async function renewSession(options = {}, { force = false } = {}) {
  const { store, state } = await loadState(options);
  requireStore(store);
  if (!force && accessUsable(state, options)) return state;
  if (!state.refreshToken && !(state.mobile && state.password)) {
    throw codedError(500, 'not_configured',
      'Income Tax login is not configured. Save the number + password (or a refresh token seed) in Admin.');
  }
  const owner = crypto.randomBytes(12).toString('base64url');
  let leased = true;
  if (store.acquireLease) {
    leased = await store.acquireLease(LEASE_ID, owner, 60_000);
  }
  if (!leased) {
    // Another instance is renewing: wait briefly, then re-read.
    for (let i = 0; i < 10; i += 1) {
      await new Promise((r) => setTimeout(r, 500));
      const again = await loadState(options);
      if (accessUsable(again.state, options)) return again.state;
    }
    const again = await loadState(options);
    if (again.state.accessToken && expiryMs(again.state) > nowMs(options)) return again.state;
    throw codedError(502, 'refresh_busy',
      'Income Tax token refresh is already running on another instance. Try again in a moment.');
  }
  try {
    // Fresh read inside the lease: a peer may have just rotated.
    const fresh = (await loadState(options)).state;
    if (!force && accessUsable(fresh, options)) return fresh;
    let lastError = null;
    if (fresh.refreshToken) {
      try {
        const bundle = await attemptRefresh(fresh, options);
        return await saveState(store, applyBundle(fresh, bundle, options), options);
      } catch (err) {
        lastError = err;
      }
    }
    // Refresh failed (or no refresh token): re-login with stored
    // number/password, with backoff so a captcha/OTP wall is not hammered.
    if (fresh.mobile && fresh.password) {
      const lastTry = Date.parse(fresh.lastReloginAttemptAt || '') || 0;
      if (!options.forceRelogin && nowMs(options) - lastTry < RELOGIN_BACKOFF_MS
        && fresh.needsAdminLogin) {
        throw codedError(502, 'needs_admin_login',
          fresh.lastError || 'Income Tax login needs Admin action (captcha/OTP).');
      }
      const marked = await saveState(store, normalizeState({
        ...fresh,
        lastReloginAttemptAt: new Date(nowMs(options)).toISOString(),
      }), options);
      try {
        const result = await attemptLogin(marked.mobile, marked.password, options);
        if (result.kind === 'tokens') {
          return await saveState(store, applyBundle(marked, result.bundle, options), options);
        }
        const pending = await saveState(store, normalizeState({
          ...marked,
          pendingOtpUserName: result.userName,
          needsAdminLogin: true,
          lastError: 'Income Tax re-login sent an OTP. Enter it in Admin to finish login.',
        }), options);
        throw codedError(502, 'needs_admin_login', pending.lastError);
      } catch (err) {
        if (err.code === 'needs_admin_login') throw err;
        const reason = err.code === 'captcha_required'
          ? err.message
          : `Income Tax re-login failed: ${err.message}`;
        await saveState(store, normalizeState({
          ...marked, needsAdminLogin: true, lastError: reason,
        }), options).catch(() => {});
        throw codedError(502, 'needs_admin_login', reason);
      }
    }
    const reason = lastError ? lastError.message : 'Income Tax session expired.';
    await saveState(store, normalizeState({
      ...fresh, needsAdminLogin: true, lastError: reason,
    }), options).catch(() => {});
    throw codedError(502, 'needs_admin_login', reason);
  } finally {
    if (store.releaseLease) {
      try { await store.releaseLease(LEASE_ID, owner); } catch { /* lease expires */ }
    }
  }
}

export async function incometaxAccessToken(options = {}) {
  const state = await renewSession(options);
  return state.accessToken;
}

// ---------------------------------------------------------------------------
// Admin operations. Each returns {status, payload}; payloads never carry
// the password or tokens.
// ---------------------------------------------------------------------------
function adminResult(status, payload) {
  return { status, payload };
}

export async function incometaxAdminStatus(options = {}) {
  try {
    const { state } = await loadState(options);
    return adminResult(200, statusPayload(state, options));
  } catch (err) {
    return adminResult(err.status || 500, {
      ok: false, error: err.message, code: err.code || 'error',
      mongo_configured: mongoConfigured(options.env || process.env) || Boolean(options.store),
      encryption_available: storageSecretsFromEnv(options.env || process.env).length > 0,
    });
  }
}

export async function incometaxAdminSaveCredentials(body, options = {}) {
  try {
    const mobile = normalizeLoginMobile(body && (body.mobile ?? body.number ?? body.username));
    const password = typeof body?.password === 'string' ? body.password : '';
    if (!mobile || !password) {
      return adminResult(400, {
        ok: false, code: 'bad_request',
        error: 'Income Tax mobile number (01XXXXXXXXX) and password are required.',
      });
    }
    const { store, state } = await loadState(options);
    requireStore(store);
    const saved = await saveState(store, normalizeState({
      ...state, mobile, password, needsAdminLogin: false, lastError: '',
      lastReloginAttemptAt: '',
    }), options);
    return adminResult(200, { ...statusPayload(saved, options), credentials_saved: true });
  } catch (err) {
    return adminResult(err.status || 500, { ok: false, error: err.message, code: err.code || 'error' });
  }
}

export async function incometaxAdminLogin(body, options = {}) {
  try {
    const { store, state } = await loadState(options);
    requireStore(store);
    const mobile = normalizeLoginMobile(body && (body.mobile ?? body.number ?? body.username))
      || state.mobile;
    const password = (typeof body?.password === 'string' && body.password) || state.password;
    if (!mobile || !password) {
      return adminResult(400, {
        ok: false, code: 'bad_request',
        error: 'Save the Income Tax number + password first, or enter them here.',
      });
    }
    const saveCredentials = body?.save_credentials !== false;
    let working = normalizeState({
      ...state,
      ...(saveCredentials ? { mobile, password } : {}),
      lastReloginAttemptAt: new Date(nowMs(options)).toISOString(),
    });
    working = await saveState(store, working, options);
    const result = await attemptLogin(mobile, password, {
      ...options,
      captchaAnswer: body?.captcha_answer || body?.captchaAnswer || '',
    });
    if (result.kind === 'otp') {
      const pending = await saveState(store, normalizeState({
        ...working, pendingOtpUserName: result.userName,
        needsAdminLogin: true, lastError: '',
      }), options);
      return adminResult(200, {
        ...statusPayload(pending, options),
        otp_required: true,
        message: result.message,
      });
    }
    const saved = await saveState(store, applyBundle(working, result.bundle, options), options);
    return adminResult(200, { ...statusPayload(saved, options), login_ok: true });
  } catch (err) {
    // Record the exact blocker so status shows why login is needed.
    try {
      const { store, state } = await loadState(options);
      if (store) {
        await saveState(store, normalizeState({
          ...state, needsAdminLogin: true, lastError: err.message,
        }), options);
      }
    } catch { /* status recording is best-effort */ }
    return adminResult(err.status || 502, {
      ok: false, error: err.message, code: err.code || 'login_failed',
      needs_admin_login: true, upstream: err.upstream || null,
    });
  }
}

export async function incometaxAdminVerifyOtp(body, options = {}) {
  try {
    const otp = normalizeBanglaDigits(String(body?.otp || '')).replace(/\D+/g, '');
    if (!otp) {
      return adminResult(400, { ok: false, code: 'bad_request', error: 'OTP is required.' });
    }
    const { store, state } = await loadState(options);
    requireStore(store);
    const userName = state.pendingOtpUserName || state.userName || state.mobile;
    if (!userName) {
      return adminResult(400, {
        ok: false, code: 'bad_request',
        error: 'No Income Tax OTP login is pending. Log in first.',
      });
    }
    const { status, payload } = await upstreamPost(
      INCOMETAX_PATHS.verifyOtp, { userName, otp }, options, '', 'OTP verify');
    const bundle = tokenBundle(payload);
    if (!bundle) {
      const serverMessage = upstreamMessage(payload, 'no server message');
      return adminResult(502, {
        ok: false, code: 'otp_failed', needs_admin_login: true,
        error: `Income Tax OTP verification failed (HTTP ${status}: ${serverMessage}).`,
        upstream: { step: 'OTP verify', status, message: serverMessage },
      });
    }
    const saved = await saveState(store, applyBundle(state, bundle, options), options);
    return adminResult(200, { ...statusPayload(saved, options), login_ok: true });
  } catch (err) {
    return adminResult(err.status || 502, { ok: false, error: err.message, code: err.code || 'otp_failed', upstream: err.upstream || null });
  }
}

export async function incometaxAdminResendOtp(options = {}) {
  try {
    const { store, state } = await loadState(options);
    requireStore(store);
    const userName = state.pendingOtpUserName || state.userName || state.mobile;
    if (!userName) {
      return adminResult(400, {
        ok: false, code: 'bad_request',
        error: 'No Income Tax OTP login is pending. Log in first.',
      });
    }
    const { status, payload } = await upstreamPost(
      INCOMETAX_PATHS.resendOtp, { userName }, options, '', 'OTP resend');
    if (status >= 400) {
      const serverMessage = upstreamMessage(payload, 'no server message');
      return adminResult(502, {
        ok: false, code: 'otp_failed',
        error: `Income Tax OTP resend failed (HTTP ${status}: ${serverMessage}).`,
        upstream: { step: 'OTP resend', status, message: serverMessage },
      });
    }
    return adminResult(200, {
      ...statusPayload(state, options), otp_required: true,
      message: upstreamMessage(payload, 'OTP resent.'),
    });
  } catch (err) {
    return adminResult(err.status || 502, { ok: false, error: err.message, code: err.code || 'otp_failed', upstream: err.upstream || null });
  }
}

// Browser-assisted seed: Admin logs in on the site, copies refreshToken
// from localStorage, pastes it here (write-only). Validated by an
// immediate refresh so a dead seed fails now, not at check time.
export async function incometaxAdminSeedRefreshToken(body, options = {}) {
  try {
    const refreshToken = typeof body?.refresh_token === 'string'
      ? body.refresh_token.trim()
      : (typeof body?.refreshToken === 'string' ? body.refreshToken.trim() : '');
    if (!refreshToken) {
      return adminResult(400, { ok: false, code: 'bad_request', error: 'Refresh token is required.' });
    }
    const { store, state } = await loadState(options);
    requireStore(store);
    const seeded = await saveState(store, normalizeState({
      ...state, refreshToken, accessToken: '', expiresAt: '',
      needsAdminLogin: false, lastError: '', lastReloginAttemptAt: '',
    }), options);
    const renewed = await renewSession({ ...options, forceRelogin: true }, { force: true })
      .catch((err) => { throw err; });
    return adminResult(200, {
      ...statusPayload(renewed || seeded, options), seed_saved: true, login_ok: true,
    });
  } catch (err) {
    return adminResult(err.status || 502, {
      ok: false, error: err.message, code: err.code || 'seed_failed',
      needs_admin_login: true, upstream: err.upstream || null,
    });
  }
}

export async function incometaxAdminSaveProxy(body, options = {}) {
  try {
    const raw = body?.proxy_url ?? body?.proxyUrl ?? body?.proxy ?? '';
    const parsed = parseProxyUrl(raw);
    if (parsed.error || !parsed.url) {
      return adminResult(400, {
        ok: false, code: 'bad_request',
        error: parsed.error || `Proxy format not recognized. ${PROXY_FORMAT_HINT}`,
      });
    }
    const normalized = parsed.url;
    const { store, state } = await loadState(options);
    requireStore(store);
    const saved = await saveState(store, normalizeState({
      ...state, proxyUrl: normalized,
    }), options);
    return adminResult(200, {
      ...statusPayload(saved, options),
      proxy_saved: true,
      message: 'Income Tax proxy saved encrypted in MongoDB. It now takes precedence over INCOMETAX_PROXY_URL.',
    });
  } catch (err) {
    return adminResult(err.status || 500, { ok: false, error: err.message, code: err.code || 'error' });
  }
}

export async function incometaxAdminClearProxy(options = {}) {
  try {
    const { store, state } = await loadState(options);
    requireStore(store);
    const saved = await saveState(store, normalizeState({
      ...state, proxyUrl: '',
    }), options);
    return adminResult(200, {
      ...statusPayload(saved, options),
      proxy_cleared: true,
      message: saved && incometaxProxyConfig(options, saved).source === 'env'
        ? 'Admin proxy cleared. INCOMETAX_PROXY_URL environment proxy is now used.'
        : 'Admin proxy cleared. Income Tax requests now use direct egress.',
    });
  } catch (err) {
    return adminResult(err.status || 500, { ok: false, error: err.message, code: err.code || 'error' });
  }
}

async function proxyTestRequest(proxy, urlText, options = {}) {
  const target = new URL(urlText);
  const headers = {
    Accept: 'text/html,application/json,text/plain,*/*',
    'User-Agent': USER_AGENT,
  };
  const timeoutMs = proxyTimeoutMs(options);
  if (options.fetchImpl) {
    const res = await options.fetchImpl(urlText, {
      method: 'GET', headers, signal: AbortSignal.timeout(timeoutMs),
    }, proxy);
    return {
      status: res.status,
      text: await res.text().catch(() => ''),
      headers: {},
    };
  }
  if (proxy.configured) {
    return proxyRequest(proxy, target, {
      method: 'GET',
      path: `${target.pathname || '/'}${target.search || ''}`,
      headers,
      timeoutMs,
      attempts: options.attempts || null,
      resolve4: options.resolve4 || null,
    });
  }
  const res = await fetch(urlText, {
    method: 'GET', headers, signal: AbortSignal.timeout(timeoutMs),
  });
  return { status: res.status, text: await res.text().catch(() => ''), headers: {} };
}

// Classify the two independent proxy-test legs into one exact diagnosis.
// generic = exit-IP HTTPS check (ipwho.is); target = Income Tax homepage.
export function diagnoseProxyTest(generic, target, exit, transport = null) {
  if (transport && !transport.configured) {
    const where = exit?.country ? ` Generic exit ${exit.country}${exit.country_code ? ` (${exit.country_code})` : ''}${exit.ip ? ` ${exit.ip}` : ''} is the server's direct egress, not a proxy.` : '';
    return {
      diagnosis: target?.ok ? 'direct_ok' : 'no_proxy_configured',
      summary: target?.ok
        ? `No proxy was entered or saved; Income Tax is reachable via direct egress.${where}`
        : `No proxy was entered or saved, so both test legs used direct egress and Income Tax timed out. Enter a Bangladesh proxy and test again, or save it first.${where}`,
    };
  }
  const genericCode = generic?.error_code || '';
  const targetCode = target?.error_code || '';
  if (genericCode === 'PROXY_AUTH_FAILED' || targetCode === 'PROXY_AUTH_FAILED') {
    return {
      diagnosis: 'proxy_auth_failed',
      summary: 'Proxy authentication failed: the proxy rejected the username/password (or this server IP is not whitelisted). Fix the proxy credentials; Income Tax was not reached.',
    };
  }
  if (genericCode === 'PROXY_PROTOCOL' || targetCode === 'PROXY_PROTOCOL') {
    return {
      diagnosis: 'wrong_protocol',
      summary: 'Wrong proxy protocol for this port: the reply does not match the selected protocol. Try the other form (socks5:// instead of http://, or http:// instead of socks5://) with the same host:port.',
    };
  }
  if (target?.ok && generic?.ok) {
    const where = exit?.country
      ? ` Exit ${exit.country}${exit.country_code ? ` (${exit.country_code})` : ''}${exit.ip ? ` ${exit.ip}` : ''}.`
      : '';
    return {
      diagnosis: 'ok',
      summary: `Proxy works and Income Tax is reachable through it.${where}`,
    };
  }
  if (target?.ok && !generic?.ok) {
    return {
      diagnosis: 'ok_exit_check_failed',
      summary: 'Income Tax is reachable through the proxy; only the generic exit-IP check failed, so the exit country is unknown. The proxy itself works for Income Tax.',
    };
  }
  if (!target?.ok && generic?.ok) {
    const where = exit?.country
      ? `exit ${exit.country}${exit.country_code ? ` (${exit.country_code})` : ''}${exit.ip ? ` ${exit.ip}` : ''}`
      : 'exit country unknown';
    const geo = exit?.country_code && exit.country_code !== 'BD'
      ? ' The exit is not Bangladesh, so Income Tax is most likely geo-blocking this exit IP; use a Bangladesh exit.'
      : ' The exit looks Bangladeshi, so Income Tax is rejecting this proxy exit IP itself; use a different Bangladesh proxy/IP.';
    return {
      diagnosis: 'proxy_works_target_blocked',
      summary: `Proxy works for generic HTTPS (${where}) but Income Tax refused the connection through it.${geo}`,
    };
  }
  return {
    diagnosis: 'proxy_unreachable',
    summary: 'Proxy could not connect to either test target. The proxy is dead, its egress is blocked, it only allows whitelisted client IPs, or the host:port/protocol is wrong.',
  };
}

function proxyTestLegResult(ok, extra) {
  return { ok, ...extra };
}

// Test the entered proxy (without saving it), else the Admin-saved proxy,
// else the environment proxy/direct route. Two independent legs, both
// always attempted: (1) generic HTTPS exit IP/country, (2) Income Tax
// homepage. Their combination separates proxy-auth, wrong-protocol,
// proxy-works-but-Income-Tax-blocked, and dead-proxy exactly. SOCKS legs
// try domain-form CONNECT, then resolved-IPv4 CONNECT.
// Run both test legs through one explicit route (entered/saved/env proxy
// or direct). Shared by the single-proxy test and the bulk checker so
// every result carries the same exact diagnosis. Credentials in the
// proxy config are used transiently and never copied into the result.
async function runProxyTest(proxy, transport, options = {}) {
  const targetUrl = `${baseUrl(options)}/`;
  const exitUrl = 'https://ipwho.is/';
  const route = proxy.configured
    ? `${proxy.protocol} proxy ${proxy.host}:${proxy.port} (${proxy.source})`
    : 'direct egress';

  // Leg 1: generic HTTPS exit IP/country through the same route.
  const genericAttempts = [];
  const genericStarted = Date.now();
  let generic;
  let exit = null;
  try {
    const geo = await proxyTestRequest(proxy, exitUrl, {
      ...options, attempts: genericAttempts,
    });
    let parsed = null;
    try { parsed = JSON.parse(geo.text || '{}'); } catch { parsed = null; }
    if (parsed && parsed.success !== false && (parsed.ip || parsed.country)) {
      exit = {
        ip: typeof parsed.ip === 'string' ? parsed.ip : null,
        country: typeof parsed.country === 'string' ? parsed.country : null,
        country_code: typeof parsed.country_code === 'string' ? parsed.country_code : null,
        city: typeof parsed.city === 'string' ? parsed.city : null,
      };
    }
    const ok = geo.status >= 200 && geo.status < 400 && Boolean(exit);
    generic = proxyTestLegResult(ok, {
      url: exitUrl, http_status: geo.status,
      latency_ms: Date.now() - genericStarted,
      attempts: genericAttempts, exit,
      error_code: ok ? null : 'EXIT_CHECK_FAILED',
      cause: ok ? null
        : `exit-IP service answered HTTP ${geo.status}${parsed ? `: ${upstreamMessage(parsed, 'no exit data')}` : ' with no JSON exit data'}`,
    });
  } catch (err) {
    generic = proxyTestLegResult(false, {
      url: exitUrl, http_status: 0,
      latency_ms: Date.now() - genericStarted,
      attempts: genericAttempts, exit: null,
      error_code: err.code || null,
      socks_reply: err.socks_reply ?? null,
      cause: networkCause(err),
    });
  }

  // Leg 2: Income Tax homepage through the same route.
  const targetAttempts = [];
  const targetStarted = Date.now();
  let target;
  try {
    const res = await proxyTestRequest(proxy, targetUrl, {
      ...options, attempts: targetAttempts,
    });
    const reachable = res.status >= 200 && res.status < 500;
    target = proxyTestLegResult(reachable, {
      url: targetUrl, http_status: res.status,
      latency_ms: Date.now() - targetStarted,
      attempts: targetAttempts,
      error_code: reachable ? null : 'TARGET_HTTP_ERROR',
      cause: reachable ? null : `Income Tax answered HTTP ${res.status}`,
    });
  } catch (err) {
    target = proxyTestLegResult(false, {
      url: targetUrl, http_status: 0,
      latency_ms: Date.now() - targetStarted,
      attempts: targetAttempts,
      error_code: err.code || null,
      socks_reply: err.socks_reply ?? null,
      cause: networkCause(err),
    });
  }

  generic.transport = transport; target.transport = transport;
  const { diagnosis, summary } = diagnoseProxyTest(generic, target, exit, transport);
  const reachable = target.ok;
  const stageText = (leg) => {
    const st = leg.attempts?.[leg.attempts.length - 1]?.stages;
    if (!st) return '';
    const parts = [
      ['TCP', st.tcp_connect_ms], ['auth+CONNECT', st.socks_auth_connect_ms],
      ['TLS', st.tls_ms], ['HTTP first byte', st.http_first_byte_ms],
    ].filter(([, v]) => v != null).map(([k, v]) => `${k} ${v} ms`);
    return parts.length ? ` Stages: ${parts.join(', ')}.` : '';
  };
  const genericLine = generic.ok
    ? `Generic HTTPS exit: OK via ${route}, HTTP ${generic.http_status} in ${generic.latency_ms} ms${exit?.country ? `, exit ${exit.country}${exit.country_code ? ` (${exit.country_code})` : ''}${exit.ip ? ` ${exit.ip}` : ''}${exit.city ? `, ${exit.city}` : ''}` : ''}.${stageText(generic)}`
    : `Generic HTTPS exit: FAILED via ${route} in ${generic.latency_ms} ms (${generic.cause || 'unknown error'}).${stageText(generic)}`;
  const targetLine = target.ok
    ? `Income Tax: reachable via ${route}, HTTP ${target.http_status} in ${target.latency_ms} ms.${stageText(target)}`
    : `Income Tax: FAILED via ${route} in ${target.latency_ms} ms, attempted ${new URL(targetUrl).hostname}:443 (${target.cause || 'unknown error'}).${stageText(target)}`;
  const message = `${summary}\n${genericLine}\n${targetLine}`;
  const proxyTest = {
    ok: reachable, reachable, target: targetUrl,
    http_status: target.http_status, latency_ms: target.latency_ms,
    transport, exit,
    exit_error: generic.ok ? null : generic.cause,
    cause: target.ok ? null : target.cause,
    diagnosis, summary,
    generic, incometax: target,
  };
  return { proxyTest, message, summary, target, targetUrl };
}

export async function incometaxAdminTestProxy(body, options = {}) {
  let state = emptyState();
  try {
    ({ state } = await loadState(options));
  } catch (err) {
    return adminResult(err.status || 500, { ok: false, error: err.message, code: err.code || 'error' });
  }
  const entered = String(body?.proxy_url ?? body?.proxyUrl ?? body?.proxy ?? '').trim();
  const proxy = entered
    ? proxyConfigFromRaw(entered, 'entered')
    : incometaxProxyConfig(options, state);
  const transport = {
    mode: proxy.mode, configured: proxy.configured, valid: proxy.valid,
    source: proxy.source, protocol: proxy.protocol, host: proxy.host, port: proxy.port,
    error: proxy.error || null,
    has_stored_proxy: Boolean(state.proxyUrl),
  };
  if (proxy.configured && !proxy.valid) {
    return adminResult(400, {
      ...statusPayload(state, options),
      ok: false, code: 'bad_request', transport,
      error: proxy.error || `Proxy format not recognized. ${PROXY_FORMAT_HINT}`,
      proxy_test: { ok: false, reachable: false, transport },
    });
  }
  const { proxyTest, message, summary, target, targetUrl } =
    await runProxyTest(proxy, transport, options);
  if (proxyTest.reachable) {
    return adminResult(200, {
      ...statusPayload(state, options),
      ok: true, transport, message, proxy_test: proxyTest,
    });
  }
  return adminResult(502, {
    ...statusPayload(state, options),
    ok: false, code: 'proxy_test_failed', transport,
    error: message,
    upstream: {
      step: 'proxy test', status: target.http_status || 0,
      message: summary,
      cause: target.cause, transport,
      attempted: `${new URL(targetUrl).hostname}:443`,
    },
    proxy_test: proxyTest,
  });
}

// ---------------------------------------------------------------------------
// Bulk proxy checker (Admin only). Paste a Clash YAML `proxies:` list or
// one proxy per line; entries are parsed, deduped and tested from this
// server (Railway) in limited parallel batches. Pasted credentials are
// transient: they are never logged, never returned in results, and never
// stored — except the single proxy the Admin explicitly selects/saves,
// which goes through the encrypted Admin proxy save above. Saving by
// index re-parses the pasted text server-side, so credentials never need
// to round-trip through a test response.
export const BULK_PROXY_MAX = 200;
export const BULK_PROXY_TEXT_MAX = 512 * 1024;

function yamlScalar(raw) {
  let v = String(raw ?? '').trim();
  if (v.length >= 2 && v.startsWith('"') && v.endsWith('"')) {
    try { return JSON.parse(v); } catch { return v.slice(1, -1); }
  }
  if (v.length >= 2 && v.startsWith("'") && v.endsWith("'")) {
    return v.slice(1, -1).replace(/''/g, "'");
  }
  // Strip a trailing YAML comment only when clearly separated.
  const hash = v.indexOf(' #');
  if (hash > 0) v = v.slice(0, hash).trim();
  return v;
}

function bulkEntryFromFields(fields, lineNo, errors) {
  const typeRaw = String(fields.type || '').trim().toLowerCase();
  const type = typeRaw === 'socks' ? 'socks5' : typeRaw;
  const server = String(fields.server || fields.host || '').trim();
  const port = Number(fields.port);
  const name = String(fields.name || '').replace(/[\u0000-\u001f\u007f]/g, ' ')
    .trim().slice(0, 120);
  const label = name || `${server || '?'}:${fields.port || '?'}`;
  if (!['socks5', 'http', 'https'].includes(type)) {
    errors.push({
      line: lineNo, name: label, server: server || null,
      port: Number.isFinite(port) ? port : null, type: typeRaw || null,
      error: `Unsupported proxy type "${typeRaw || '(missing)'}": only socks5, http and https can be tested.`,
    });
    return null;
  }
  if (!server || !Number.isInteger(port) || port < 1 || port > 65535) {
    errors.push({
      line: lineNo, name: label, server: server || null,
      port: Number.isFinite(port) ? port : null, type,
      error: 'Missing or invalid server/port in proxy entry.',
    });
    return null;
  }
  const username = fields.username ?? fields.user ?? '';
  const password = fields.password ?? fields.pass ?? '';
  const auth = username
    ? `${encodeURIComponent(String(username))}:${encodeURIComponent(String(password))}@`
    : '';
  const parsed = parseProxyUrl(`${type}://${auth}${proxyHostForUrl(server)}:${port}`);
  if (parsed.error || !parsed.url) {
    errors.push({
      line: lineNo, name: label, server, port, type,
      error: parsed.error || 'Proxy entry could not be parsed.',
    });
    return null;
  }
  return {
    name: label, type, server, port,
    has_auth: Boolean(username),
    proxyUrl: parsed.url,
  };
}

// Parse Clash YAML (block or flow entries, repeated `proxies:` lists
// included) and/or plain proxy lines. Returns deduped entries (first
// occurrence wins, duplicates counted) plus exact per-entry parse errors
// that never echo credentials or raw pasted lines.
export function parseBulkProxies(text) {
  const rawText = String(text ?? '');
  const errors = [];
  const found = [];
  let current = null;
  let currentLine = 0;
  const flush = () => {
    if (!current) return;
    const entry = bulkEntryFromFields(current, currentLine, errors);
    if (entry) found.push(entry);
    current = null;
  };
  const lines = rawText.split(/\r?\n/);
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    if (/^proxies\s*:\s*$/.test(trimmed)) { flush(); continue; }
    const item = line.match(/^(\s*)-\s+(.*)$/);
    if (item) {
      const rest = item[2].trim();
      // Flow entry: - {name: x, type: socks5, server: h, port: 1088, ...}
      if (rest.startsWith('{')) {
        flush();
        const fields = {};
        for (const part of rest.replace(/^\{|\}$/g, '').split(',')) {
          const kv = part.match(/^\s*([\w-]+)\s*:\s*(.*)$/);
          if (kv) fields[kv[1].toLowerCase()] = yamlScalar(kv[2]);
        }
        const entry = bulkEntryFromFields(fields, i + 1, errors);
        if (entry) found.push(entry);
        continue;
      }
      const kv = rest.match(/^([\w-]+)\s*:\s*(.*)$/);
      if (kv && ['name', 'type', 'server', 'host', 'port', 'username', 'user', 'password', 'pass']
        .includes(kv[1].toLowerCase())) {
        flush();
        current = { [kv[1].toLowerCase()]: yamlScalar(kv[2]) };
        currentLine = i + 1;
        continue;
      }
      // A list item that is a plain proxy line: - socks5://...
      flush();
      const parsed = parseProxyUrl(rest);
      if (parsed.error || !parsed.url) {
        errors.push({ line: i + 1, name: null, server: null, port: null, type: null,
          error: parsed.error || 'Proxy line could not be parsed.' });
      } else {
        const u = new URL(parsed.url);
        found.push({
          name: `${u.hostname}:${u.port}`, type: u.protocol.replace(':', ''),
          server: u.hostname, port: Number(u.port),
          has_auth: Boolean(u.username), proxyUrl: parsed.url,
        });
      }
      continue;
    }
    const field = line.match(/^\s+([\w-]+)\s*:\s*(.*)$/);
    if (field && current
      && ['name', 'type', 'server', 'host', 'port', 'username', 'user', 'password', 'pass']
        .includes(field[1].toLowerCase())) {
      current[field[1].toLowerCase()] = yamlScalar(field[2]);
      continue;
    }
    // Plain proxy line outside any YAML entry.
    flush();
    if (/^[\w-]+\s*:/.test(trimmed) && !trimmed.includes('://')
      && !/^[^:\s]+:\d{1,5}([@:].*)?$/.test(trimmed)) {
      // Some other YAML key (proxy-groups:, rules:, ...): ignore quietly.
      continue;
    }
    const parsed = parseProxyUrl(trimmed);
    if (parsed.error || !parsed.url) {
      errors.push({ line: i + 1, name: null, server: null, port: null, type: null,
        error: parsed.error || 'Proxy line could not be parsed.' });
    } else {
      const u = new URL(parsed.url);
      found.push({
        name: `${u.hostname}:${u.port}`, type: u.protocol.replace(':', ''),
        server: u.hostname, port: Number(u.port),
        has_auth: Boolean(u.username), proxyUrl: parsed.url,
      });
    }
  }
  flush();
  const byUrl = new Map();
  let duplicates = 0;
  for (const entry of found) {
    const existing = byUrl.get(entry.proxyUrl);
    if (existing) {
      duplicates += 1;
      existing.occurrences += 1;
    } else {
      byUrl.set(entry.proxyUrl, { ...entry, occurrences: 1 });
    }
  }
  const entries = [...byUrl.values()];
  return {
    entries,
    errors,
    parsed_count: found.length,
    unique_count: entries.length,
    duplicate_count: duplicates,
    invalid_count: errors.length,
  };
}

function bulkResultRank(a, b) {
  // Valid (Income Tax reachable) first; among equals prefer a Bangladesh
  // exit, then a working generic exit, then lower Income Tax latency,
  // then lower generic latency, then original paste order.
  const key = (r) => [
    r.valid ? 0 : 1,
    r.exit?.country_code === 'BD' ? 0 : 1,
    r.generic?.ok ? 0 : 1,
    r.incometax?.ok ? (r.incometax.latency_ms ?? 1e9) : 1e9,
    r.generic?.ok ? (r.generic.latency_ms ?? 1e9) : 1e9,
    r.index,
  ];
  const ka = key(a); const kb = key(b);
  for (let i = 0; i < ka.length; i += 1) {
    if (ka[i] !== kb[i]) return ka[i] - kb[i];
  }
  return 0;
}

export async function incometaxAdminBulkTestProxies(body, options = {}) {
  const text = String(body?.text ?? body?.proxies ?? body?.proxy_list ?? '');
  if (!text.trim()) {
    return adminResult(400, {
      ok: false, code: 'bad_request',
      error: 'Paste a Clash YAML proxies list or one proxy per line first.',
    });
  }
  if (text.length > BULK_PROXY_TEXT_MAX) {
    return adminResult(413, {
      ok: false, code: 'bad_request',
      error: `Pasted proxy list is too large (max ${BULK_PROXY_TEXT_MAX} characters).`,
    });
  }
  const parsed = parseBulkProxies(text);
  if (!parsed.entries.length) {
    return adminResult(400, {
      ok: false, code: 'bad_request',
      error: 'No testable socks5/http/https proxies were found in the pasted text.',
      bulk: {
        parsed_count: parsed.parsed_count, unique_count: 0,
        duplicate_count: parsed.duplicate_count,
        invalid_count: parsed.invalid_count, errors: parsed.errors,
        results: [], best_index: null,
      },
    });
  }
  const truncated = Math.max(0, parsed.entries.length - BULK_PROXY_MAX);
  const entries = parsed.entries.slice(0, BULK_PROXY_MAX);
  const concurrency = Math.min(20, Math.max(1,
    Number(options.bulkConcurrency) || 16));
  const timeoutMs = proxyTimeoutMs(options, 20_000);
  const started = Date.now();
  const results = new Array(entries.length);
  let next = 0;
  async function worker() {
    while (next < entries.length) {
      const index = next;
      next += 1;
      const entry = entries[index];
      const proxy = proxyConfigFromRaw(entry.proxyUrl, 'bulk');
      const transport = {
        mode: proxy.mode, configured: proxy.configured, valid: proxy.valid,
        source: 'bulk', protocol: proxy.protocol, host: proxy.host,
        port: proxy.port, error: proxy.error || null,
        has_stored_proxy: false,
      };
      // proxyUrl/credentials stay in this closure only; the result below
      // is built field by field without them.
      const { proxyTest } = await runProxyTest(proxy, transport,
        { ...options, timeoutMs });
      results[index] = {
        index,
        name: entry.name, type: entry.type,
        server: entry.server, port: entry.port,
        has_auth: entry.has_auth, occurrences: entry.occurrences,
        valid: Boolean(proxyTest.incometax?.ok),
        diagnosis: proxyTest.diagnosis,
        summary: proxyTest.summary,
        exit: proxyTest.exit,
        generic: {
          ok: Boolean(proxyTest.generic?.ok),
          http_status: proxyTest.generic?.http_status ?? 0,
          latency_ms: proxyTest.generic?.latency_ms ?? null,
          error_code: proxyTest.generic?.error_code ?? null,
          cause: proxyTest.generic?.cause ?? null,
          attempts: proxyTest.generic?.attempts || [],
        },
        incometax: {
          ok: Boolean(proxyTest.incometax?.ok),
          http_status: proxyTest.incometax?.http_status ?? 0,
          latency_ms: proxyTest.incometax?.latency_ms ?? null,
          error_code: proxyTest.incometax?.error_code ?? null,
          cause: proxyTest.incometax?.cause ?? null,
          attempts: proxyTest.incometax?.attempts || [],
        },
      };
    }
  }
  await Promise.all(Array.from(
    { length: Math.min(concurrency, entries.length) }, () => worker()));
  const ranked = [...results].sort(bulkResultRank);
  ranked.forEach((r, i) => { r.rank = i + 1; });
  const best = ranked.find((r) => r.valid) || null;
  const validCount = results.filter((r) => r.valid).length;
  const genericOk = results.filter((r) => r.generic.ok).length;
  const bdExit = results.filter((r) => r.exit?.country_code === 'BD').length;
  const message = best
    ? `Bulk proxy test done in ${Math.round((Date.now() - started) / 1000)}s: `
      + `${validCount}/${results.length} proxies reach Income Tax. Best is #${best.index + 1} `
      + `${best.type} ${best.server}:${best.port}`
      + `${best.exit?.country ? `, exit ${best.exit.country} (${best.exit.country_code || '?'})` : ''}`
      + `, Income Tax HTTP ${best.incometax.http_status} in ${best.incometax.latency_ms} ms. `
      + 'Select it below to save it encrypted.'
    : `Bulk proxy test done in ${Math.round((Date.now() - started) / 1000)}s: `
      + `0/${results.length} proxies reach Income Tax `
      + `(${genericOk} passed generic HTTPS, ${bdExit} showed a Bangladesh exit). `
      + 'Exact per-proxy errors are listed below.';
  return adminResult(200, {
    ok: true,
    message,
    bulk: {
      parsed_count: parsed.parsed_count,
      unique_count: parsed.unique_count,
      duplicate_count: parsed.duplicate_count,
      invalid_count: parsed.invalid_count,
      truncated_count: truncated,
      tested_count: results.length,
      valid_count: validCount,
      generic_ok_count: genericOk,
      bd_exit_count: bdExit,
      concurrency, timeout_ms: timeoutMs,
      duration_ms: Date.now() - started,
      errors: parsed.errors,
      results: ranked,
      best_index: best ? best.index : null,
    },
  });
}

// Save one bulk entry by its deduped index. The pasted text is re-parsed
// here so credentials come from the Admin's own paste, never from a test
// response, and only the chosen proxy is stored (encrypted, as usual).
export async function incometaxAdminBulkSaveProxy(body, options = {}) {
  const text = String(body?.text ?? body?.proxies ?? body?.proxy_list ?? '');
  const index = Number(body?.index);
  if (!text.trim() || !Number.isInteger(index) || index < 0) {
    return adminResult(400, {
      ok: false, code: 'bad_request',
      error: 'Paste the proxy list again and select a tested proxy to save.',
    });
  }
  if (text.length > BULK_PROXY_TEXT_MAX) {
    return adminResult(413, {
      ok: false, code: 'bad_request',
      error: `Pasted proxy list is too large (max ${BULK_PROXY_TEXT_MAX} characters).`,
    });
  }
  const parsed = parseBulkProxies(text);
  const entry = parsed.entries[index];
  if (!entry) {
    return adminResult(400, {
      ok: false, code: 'bad_request',
      error: `Proxy #${index + 1} was not found in the pasted list (list changed since the test?). Re-run the bulk test.`,
    });
  }
  const saved = await incometaxAdminSaveProxy(
    { proxy_url: entry.proxyUrl }, options);
  if (saved.status !== 200) return saved;
  return adminResult(200, {
    ...saved.payload,
    bulk_saved: true,
    saved_entry: {
      index, name: entry.name, type: entry.type,
      server: entry.server, port: entry.port, has_auth: entry.has_auth,
    },
    message: `Saved bulk proxy #${index + 1} (${entry.type} ${entry.server}:${entry.port}) encrypted in MongoDB. It now takes precedence over INCOMETAX_PROXY_URL.`,
  });
}

export async function incometaxAdminReset(options = {}) {
  try {
    const { store, state } = await loadState(options);
    requireStore(store);
    const kept = await saveState(store, normalizeState({ proxyUrl: state.proxyUrl }), options);
    return adminResult(200, { ...statusPayload(kept, options), reset: true });
  } catch (err) {
    return adminResult(err.status || 500, { ok: false, error: err.message, code: err.code || 'error' });
  }
}

export async function incometaxConfigured(options = {}) {
  try {
    const { state, present } = await loadState(options);
    return present && (Boolean(state.refreshToken)
      || Boolean(state.mobile && state.password));
  } catch {
    return false;
  }
}


// ---------------------------------------------------------------------------
// Successful verify results saved in MongoDB (full profile + photo),
// AES-256-GCM encrypted at rest. Lookup/dedupe by hashed nationalId/PIN/
// mobile — no plaintext identifiers in indexes or document ids, nothing
// logged. Admin-only read/history below.
// ---------------------------------------------------------------------------
function hashKey(value) {
  return crypto.createHash('sha256').update(String(value), 'utf8').digest('hex');
}

let profileIndexesEnsured = false;
async function profileStore(options = {}) {
  if (options.profileStore) return options.profileStore;
  if (options.store && options.storeIsProfileStore) return options.store;
  const collection = await getMongoCollection(
    PROFILE_COLLECTION, options.env || process.env, options);
  if (!collection) return null;
  if (!profileIndexesEnsured && typeof collection.createIndex === 'function') {
    profileIndexesEnsured = true;
    for (const field of ['nid_hash', 'pin_hash', 'mobile_hash', 'last_checked_at']) {
      try { await collection.createIndex({ [field]: 1 }); } catch { /* index best-effort */ }
    }
  }
  const { docStoreFromCollection } = await import('./mongo.mjs');
  return docStoreFromCollection(collection);
}

async function findProfileDoc(nid, options = {}) {
  const hashes = [hashKey(`nid:${nid}`), hashKey(`pin:${nid}`)];
  const collection = options.profileCollection
    || await getMongoCollection(PROFILE_COLLECTION, options.env || process.env, options)
      .catch(() => null);
  if (collection && typeof collection.findOne === 'function') {
    return collection.findOne({ $or: [
      { _id: hashes[0] }, { nid_hash: hashes[0] }, { pin_hash: hashes[1] },
    ] });
  }
  const store = options.profileStore;
  if (store?.listDocs) {
    const docs = await store.listDocs();
    return docs.find((d) => hashes.includes(d._id)
      || d.nid_hash === hashes[0] || d.pin_hash === hashes[1]) || null;
  }
  if (store) {
    return (await store.loadDoc(hashes[0])) || (await store.loadDoc(hashes[1]));
  }
  return null;
}

async function saveVerifiedProfile(data, checkedMobile, options = {}) {
  try {
    const store = await profileStore(options);
    if (!store) return false;
    const secrets = storageSecretsFromEnv(options.env || process.env);
    if (!secrets.length) return false;
    const nationalId = typeof data.nationalId === 'string' ? data.nationalId : '';
    const pin = typeof data.pin === 'string' ? data.pin : '';
    let id = nationalId ? hashKey(`nid:${nationalId}`)
      : pin ? hashKey(`pin:${pin}`)
      : hashKey(`mobile:${checkedMobile}`);
    const now = new Date(nowMs(options)).toISOString();
    let existing = null;
    // Dedupe across ID formats: a record first saved under the 17-digit
    // PIN must update in place when later verified by 10-digit NID.
    let doc = await store.loadDoc(id);
    if (!doc && (nationalId || pin)) {
      doc = await findProfileDoc(nationalId || pin, options)
        || (pin && nationalId ? await findProfileDoc(pin, options) : null);
      if (doc) id = doc._id;
    }
    if (doc && typeof doc.blob === 'string') {
      for (const secret of secrets) {
        try { existing = decryptJsonBlob(doc.blob, secret); break; } catch { /* next */ }
      }
    }
    const history = Array.isArray(existing?.history) ? existing.history : [];
    history.push({
      at: now, mobile: checkedMobile, source: 'income-tax', otp_sent: true,
    });
    const record = {
      profile: data,
      checked_mobile: checkedMobile,
      source: 'income-tax',
      first_checked_at: existing?.first_checked_at || now,
      last_checked_at: now,
      check_count: (Number(existing?.check_count) || 0) + 1,
      history: history.slice(-50),
    };
    await store.saveDoc(id, {
      _id: id,
      nid_hash: nationalId ? hashKey(`nid:${nationalId}`) : '',
      pin_hash: pin ? hashKey(`pin:${pin}`) : '',
      mobile_hash: hashKey(`mobile:${checkedMobile}`),
      check_count: record.check_count,
      first_checked_at: record.first_checked_at,
      last_checked_at: now,
      blob: encryptJsonBlob(record, secrets[0]),
    });
    return true;
  } catch {
    return false; // saving history must never fail the check itself
  }
}

function decryptProfileDoc(doc, options = {}) {
  if (!doc || typeof doc.blob !== 'string') return null;
  for (const secret of storageSecretsFromEnv(options.env || process.env)) {
    try { return decryptJsonBlob(doc.blob, secret); } catch { /* next */ }
  }
  return null;
}

export async function incometaxAdminProfiles(options = {}) {
  const query = String(options.query || '').trim().toLowerCase();
  const queryDigits = query.replace(/\D+/g, '');
  try {
    const collection = options.profileCollection
      || await getMongoCollection(PROFILE_COLLECTION, options.env || process.env, options);
    if (!collection) {
      return adminResult(200, { ok: true, profiles: [], mongo_configured: false });
    }
    let docs = [];
    if (typeof collection.find === 'function') {
      docs = await collection.find({}).sort({ last_checked_at: -1 }).limit(100).toArray();
    } else if (options.profileStore?.listDocs) {
      docs = await options.profileStore.listDocs();
    }
    const profiles = docs.map((doc) => {
      const record = decryptProfileDoc(doc, options);
      const p = record?.profile || {};
      return {
        id: doc._id,
        name: typeof p.name === 'string' ? p.name : '',
        nameEn: typeof p.nameEn === 'string' ? p.nameEn : '',
        checked_mobile: record?.checked_mobile || '',
        check_count: record?.check_count || doc.check_count || 0,
        first_checked_at: record?.first_checked_at || doc.first_checked_at || null,
        last_checked_at: record?.last_checked_at || doc.last_checked_at || null,
        has_photo: Boolean(p.photo),
        national_id_masked: p.nationalId ? `••••${String(p.nationalId).slice(-4)}` : '',
        pin_masked: p.pin ? `••••${String(p.pin).slice(-4)}` : '',
        _search: [p.name, p.nameEn, p.nationalId, p.pin, record?.checked_mobile]
          .filter(Boolean).join(' ').toLowerCase(),
      };
    }).filter((item) => !query || item._search.includes(query)
      || (queryDigits && item._search.replace(/\D+/g, '').includes(queryDigits)))
      .map(({ _search, ...item }) => item);
    return adminResult(200, { ok: true, profiles, mongo_configured: true });
  } catch (err) {
    return adminResult(err.status || 500, { ok: false, error: err.message, code: err.code || 'error' });
  }
}

export async function incometaxAdminProfile(id, options = {}) {
  try {
    const store = await profileStore(options);
    if (!store || !/^[a-f0-9]{64}$/.test(String(id || ''))) {
      return adminResult(404, { ok: false, code: 'not_found', error: 'Profile not found.' });
    }
    const record = decryptProfileDoc(await store.loadDoc(id), options);
    if (!record) {
      return adminResult(404, { ok: false, code: 'not_found', error: 'Profile not found.' });
    }
    return adminResult(200, { ok: true, id, ...record });
  } catch (err) {
    return adminResult(err.status || 500, { ok: false, error: err.message, code: err.code || 'error' });
  }
}

// ---------------------------------------------------------------------------
// Mobile belongs-to via the new verify endpoint. Returns only the
// minimal verdict — never the profile/photo/PIN/address payload.
// ---------------------------------------------------------------------------
const NID_RE = /^(?:\d{10}|\d{12}|\d{13}|\d{17})$/;

export async function incometaxMobileCheck(body, options = {}) {
  const nid = normalizeBanglaDigits(String(body?.nid || '')).replace(/\D+/g, '');
  const dob = String(body?.dob || '').trim();
  const mobileLocal = normalizeLoginMobile(body?.mobile ?? body?.mobileNumber);
  if (!NID_RE.test(nid) || !/^\d{4}-\d{2}-\d{2}$/.test(dob) || !mobileLocal) {
    throw codedError(400, 'bad_request',
      'nid, dob (YYYY-MM-DD) and a valid mobile number are required.');
  }
  const requestBody = {
    nationalId: nid,
    nidDateOfBirth: dob,
    mobileNumber: `+88${mobileLocal}`,
  };
  // Exact NID + DOB + checked-mobile match already saved: answer from
  // MongoDB directly — no upstream call, no OTP. Count/last-checked
  // still update on the same record.
  try {
    const cachedDoc = await findProfileDoc(nid, options);
    const cached = cachedDoc ? decryptProfileDoc(cachedDoc, options) : null;
    const profile = cached?.profile || {};
    const mobiles = new Set([
      cached?.checked_mobile || '',
      ...(Array.isArray(cached?.history)
        ? cached.history.map((h) => h.mobile || '') : []),
    ]);
    if (cached && String(profile.dateOfBirth || '') === dob
      && mobiles.has(requestBody.mobileNumber)) {
      const store = await profileStore(options);
      const secrets = storageSecretsFromEnv(options.env || process.env);
      const now = new Date(nowMs(options)).toISOString();
      const updated = {
        ...cached,
        last_checked_at: now,
        check_count: (Number(cached.check_count) || 0) + 1,
        history: [...(Array.isArray(cached.history) ? cached.history : []),
          { at: now, mobile: requestBody.mobileNumber, source: 'database', otp_sent: false }]
          .slice(-50),
      };
      if (store && secrets.length) {
        await store.saveDoc(cachedDoc._id, {
          ...cachedDoc,
          check_count: updated.check_count,
          last_checked_at: now,
          blob: encryptJsonBlob(updated, secrets[0]),
        }).catch(() => {});
      }
      const name = (typeof profile.name === 'string' && profile.name.trim())
        || (typeof profile.nameEn === 'string' && profile.nameEn.trim()) || '';
      const result = {
        success: true,
        belongs: true,
        name: name.replace(/\s+/g, ' ').trim(),
        source: 'database',
        cached: true,
        otp_sent: false,
      };
      if (options.includeProfile) result.profile = profile;
      return result;
    }
  } catch { /* cache miss/failure falls through to upstream verify */ }
  let token = await incometaxAccessToken(options);
  let { status, payload } = await upstreamPost(
    INCOMETAX_PATHS.verifyNidPhone, requestBody, options, token, 'verify');
  if (status === 401 || status === 403) {
    // Access token rejected despite a future expiry: renew once, retry once.
    const state = await renewSession({ ...options, forceRelogin: true }, { force: true });
    token = state.accessToken;
    ({ status, payload } = await upstreamPost(
      INCOMETAX_PATHS.verifyNidPhone, requestBody, options, token));
  }
  const data = payload && typeof payload.data === 'object' && payload.data ? payload.data : null;
  if (payload && String(payload.status || '').toUpperCase() === 'SUCCESS' && data) {
    const name = (typeof data.name === 'string' && data.name.trim())
      || (typeof data.nameEn === 'string' && data.nameEn.trim()) || '';
    await saveVerifiedProfile(data, `+88${mobileLocal}`, options);
    const result = {
      success: true,
      belongs: true,
      name: name.replace(/\s+/g, ' ').trim(),
      source: 'income-tax',
      otp_sent: true,
    };
    // Full profile (photo included) only for an authenticated Admin
    // request; panel device-token checks keep name/verdict only. The
    // profile is returned in this response only — never stored/logged.
    if (options.includeProfile) {
      const str = (v) => (typeof v === 'string' ? v : '');
      result.profile = {
        name: str(data.name),
        nameEn: str(data.nameEn),
        dateOfBirth: str(data.dateOfBirth),
        father: str(data.father),
        mother: str(data.mother),
        spouse: str(data.spouse),
        gender: str(data.gender),
        nationalId: str(data.nationalId),
        pin: str(data.pin),
        bloodGroup: str(data.bloodGroup),
        photo: str(data.photo),
        requestId: str(data.requestId),
        permanentAddress: data.permanentAddress && typeof data.permanentAddress === 'object'
          ? data.permanentAddress : null,
        presentAddress: data.presentAddress && typeof data.presentAddress === 'object'
          ? data.presentAddress : null,
        attachmentType: data.attachmentType ?? null,
        attachmentName: str(data.attachmentName),
        attachExt: str(data.attachExt),
        isImported: data.isImported === true,
        isOtpVerified: data.isOtpVerified === true,
        phone: str(data.phone),
      };
    }
    return result;
  }
  if (status === 429) {
    throw codedError(429, 'rate_limited',
      upstreamMessage(payload, 'Income Tax rate limit reached. Wait a moment and try again.'));
  }
  if (payload && (payload.status || payload.message || payload.errorMessage)) {
    return {
      success: false,
      belongs: false,
      error: `Income Tax verify failed (HTTP ${status}: ${upstreamMessage(payload, 'NID and phone did not match.')}).`,
      upstream: { step: 'verify', status, message: upstreamMessage(payload, '') },
      source: 'income-tax',
      otp_sent: false,
    };
  }
  throw Object.assign(codedError(502, 'upstream_error',
    `Income Tax verify returned an unexpected response (HTTP ${status}${payload ? '' : ', non-JSON body'}).`),
  { upstream: { step: 'verify', status, message: upstreamMessage(payload, 'unexpected response') } });
}

// Background worker: refresh 5 min before expiry, on the
// same lease as checks so rotation never doubles. Failures are recorded
// in state; re-login backoff prevents hammering a captcha/OTP wall.
let workerTimer = null;
let workerRunning = false;

export function startIncometaxTokenWorker(options = {}) {
  if (workerTimer) return workerTimer;
  const tick = async () => {
    if (workerRunning) return;
    workerRunning = true;
    try {
      const { state, present } = await loadState(options);
      if (!present || (!state.refreshToken && !(state.mobile && state.password))) return;
      if (!accessUsable(state, options)
        || expiryMs(state) - nowMs(options) <= REFRESH_MARGIN_MS + WORKER_INTERVAL_MS) {
        await renewSession(options);
      }
    } catch { /* recorded in state; next tick retries within backoff */ } finally {
      workerRunning = false;
    }
  };
  workerTimer = setInterval(() => { void tick(); }, WORKER_INTERVAL_MS);
  if (workerTimer.unref) workerTimer.unref();
  void tick();
  return workerTimer;
}

export function stopIncometaxTokenWorker() {
  if (workerTimer) clearInterval(workerTimer);
  workerTimer = null;
}
