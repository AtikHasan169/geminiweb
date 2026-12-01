// Google cookie handling for geminiweb.
// The full cookie is pasted by the user (admin page), validated, and handed
// to the gemini-web2api-go backend's admin API, which stores it in its own
// pool (gemini.db). This server keeps only metadata (fingerprint, authuser,
// timestamps) in data/cookie-status.json — never the raw cookie.
import crypto from 'node:crypto';
import fs from 'node:fs';
import { adminRequest, backendState, readLocalSetup, listBackendModels } from './binary.mjs';
import { dataPath } from './config.mjs';

const STATUS_FILE = 'cookie-status.json';

// Cookies the backend requires (magpie REQUIRED_COOKIES; OSID mandatory).
export const REQUIRED_COOKIES = [
  'SID', 'HSID', 'SSID', 'APISID', 'SAPISID', '__Secure-1PSID', 'OSID',
];

const TOKEN_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;

export function parseCookieInput(input) {
  let text = String(input || '').trim();
  // Accept a JSON paste: {"cookie": "...", "authuser": 4} or an array of
  // {name, value} / a name->value object (cookie-editor exports).
  if (text.startsWith('{') || text.startsWith('[')) {
    try {
      const parsed = JSON.parse(text);
      if (Array.isArray(parsed)) {
        const parts = parsed
          .filter((c) => c && typeof c.name === 'string' && typeof c.value === 'string')
          .map((c) => `${c.name}=${c.value}`);
        text = parts.join('; ');
      } else if (parsed && typeof parsed === 'object') {
        if (typeof parsed.cookie === 'string') {
          text = parsed.cookie;
        } else {
          text = Object.entries(parsed)
            .filter(([k, v]) => k !== 'authuser' && typeof v === 'string')
            .map(([k, v]) => `${k}=${v}`)
            .join('; ');
        }
      }
    } catch {
      // not valid JSON — treat as a raw header below
    }
  }
  // Strip an optional "cookie:" prefix and surrounding quotes.
  text = text.replace(/^cookie:\s*/i, '').trim();
  if ((text.startsWith('"') && text.endsWith('"')) || (text.startsWith("'") && text.endsWith("'"))) {
    text = text.slice(1, -1);
  }
  const pairs = [];
  const seen = new Set();
  for (const part of text.split(';')) {
    const eq = part.indexOf('=');
    if (eq === -1) continue;
    const name = part.slice(0, eq).trim();
    const value = part.slice(eq + 1).trim();
    if (!name || !value || seen.has(name)) continue;
    if (!TOKEN_RE.test(name)) continue;
    // eslint-disable-next-line no-control-regex
    if (/[\x00-\x1F\x7F;]/.test(value)) continue;
    seen.add(name);
    pairs.push([name, value]);
  }
  const missing = REQUIRED_COOKIES.filter((name) => !seen.has(name));
  const header = pairs.map(([n, v]) => `${n}=${v}`).join('; ');
  return { header, missing, count: pairs.length };
}

export function parseAuthUser(value) {
  if (value === undefined || value === null || value === '') return 0;
  const n = Number(value);
  if (!Number.isInteger(n) || n < 0 || n > 9) {
    throw new Error('authuser must be an integer 0-9 (the N from /u/N/app).');
  }
  return n;
}

function fingerprint(header) {
  return crypto.createHash('sha256').update(header).digest('hex').slice(0, 16);
}

function readStatus() {
  try {
    return JSON.parse(fs.readFileSync(dataPath(STATUS_FILE), 'utf8'));
  } catch {
    return {
      configured: false,
      source: 'none',
      mode: null,
      authUser: null,
      fingerprint: null,
      updatedAt: null,
      lastRefreshedAt: null,
    };
  }
}

function writeStatus(status) {
  fs.mkdirSync(dataPath('.'), { recursive: true });
  fs.writeFileSync(dataPath(STATUS_FILE), JSON.stringify(status, null, 2));
}

export function cookieStatus(extra = {}) {
  const s = readStatus();
  return {
    configured: s.configured,
    source: s.configured ? 'admin_store' : 'none',
    storageBackend: 'file',
    mongoConfigured: false,
    mongoConnected: false,
    mongoError: null,
    mode: s.mode,
    authUser: s.authUser,
    fingerprint: s.fingerprint,
    updatedAt: s.updatedAt,
    lastRefreshedAt: s.lastRefreshedAt,
    ephemeralStorage: false,
    runtime: 'node',
    envFallbackConfigured: false,
    ...extra,
  };
}

// Import a cookie into the backend pool and validate it live.
// body: { mode: 'header'|'pair', cookie_header, secure_1psid,
//         secure_1psidts, auth_user }
export async function importCookie(body) {
  const mode = body.mode === 'pair' ? 'pair' : 'header';
  const authUser = parseAuthUser(body.auth_user ?? body.authUser ?? '');
  let header = '';
  if (mode === 'header') {
    const parsed = parseCookieInput(body.cookie_header || '');
    if (!parsed.header) throw Object.assign(new Error('No cookie provided.'), { status: 400 });
    if (parsed.missing.length > 0) {
      throw Object.assign(
        new Error(`The Cookie is incomplete; missing ${parsed.missing.join(', ')}. In DevTools → Network, copy the full cookie line from a request to gemini.google.com.`),
        { status: 400, code: 'GOOGLE_COOKIES_INVALID' },
      );
    }
    header = parsed.header;
  } else {
    const psid = String(body.secure_1psid || '').trim();
    const psidts = String(body.secure_1psidts || '').trim();
    if (!psid || !psidts) {
      throw Object.assign(new Error('Both __Secure-1PSID and __Secure-1PSIDTS are required for pair mode.'), { status: 400 });
    }
    header = `__Secure-1PSID=${psid}; __Secure-1PSIDTS=${psidts}`;
  }

  const setup = readLocalSetup();
  if (!setup) throw Object.assign(new Error('Backend is not configured.'), { status: 500 });

  // The backend must support account proxy binding (capability check).
  const statusRes = await fetch(`${setup.origin}/`, { signal: AbortSignal.timeout(5000) });
  const statusData = await statusRes.json().catch(() => ({}));
  if (!statusData?.capabilities?.account_proxy_binding) {
    throw Object.assign(
      new Error('Backend does not support cookie login (account_proxy_binding missing). Restart the backend.'),
      { status: 500 },
    );
  }

  const label = `GeminiWeb ${new Date().toISOString().slice(0, 10)}`;
  const addRes = await adminRequest('cookies', {
    method: 'POST',
    body: { label, cookie: header, note: 'Added by geminiweb admin', authuser: authUser },
  });
  const addData = await addRes.json().catch(() => ({}));
  // The backend returns the added account directly ({id, label, ...}) —
  // NOT wrapped in {added: {...}}. The magpie base reads added.id at top
  // level (setup.mjs importCookie); the wrapped shape is kept only as a
  // fallback. A 200 without a top-level id used to throw "unknown error"
  // even though the cookie was accepted.
  const id = Number.isInteger(addData?.id)
    ? addData.id
    : (Number.isInteger(addData?.added?.id) ? addData.added.id : null);
  if (!addRes.ok || id === null) {
    const detail = addData?.error || JSON.stringify(addData || {}).slice(0, 200) || 'unknown error';
    throw Object.assign(
      new Error(`The backend rejected the cookie (HTTP ${addRes.status}): ${detail}`),
      { status: 502, code: 'GOOGLE_COOKIES_INVALID' },
    );
  }

  // Validate live: the backend itself fetches gemini.google.com with it.
  let checkData = null;
  try {
    const checkRes = await adminRequest(`cookies/${id}/check`, { method: 'POST', timeoutMs: 60_000 });
    checkData = await checkRes.json().catch(() => ({}));
  } catch (err) {
    checkData = { ok: false, detail: `check timed out: ${err.message}` };
  }
  if (!checkData || checkData.ok !== true) {
    // Remove the bad cookie (best effort) so it never lingers in the pool.
    try { await adminRequest(`cookies/${id}`, { method: 'DELETE' }); } catch { /* ignore */ }
    const detail = checkData?.detail || checkData?.error || 'validation failed';
    throw Object.assign(
      new Error(`This Cookie cannot sign in to Gemini: ${detail}`),
      { status: 422, code: 'GOOGLE_COOKIES_INVALID' },
    );
  }

  const now = new Date().toISOString();
  writeStatus({
    configured: true,
    source: 'admin_store',
    mode,
    authUser,
    fingerprint: fingerprint(header),
    cookieId: id,
    updatedAt: now,
    lastRefreshedAt: now,
  });

  let availableModels = null;
  try {
    const models = await listBackendModels();
    availableModels = models.map((m) => m.id);
  } catch { /* availability is best-effort */ }

  return { ...cookieStatus(), availableModels, detail: checkData.detail || '' };
}

// Re-validate the stored cookie against the live backend.
export async function refreshCookie() {
  const s = readStatus();
  if (!s.configured) {
    return { ...cookieStatus(), rotated: false };
  }
  const setup = readLocalSetup();
  if (!setup) throw Object.assign(new Error('Backend is not configured.'), { status: 500 });
  const state = await backendState(setup);
  if (state === 'up') {
    const now = new Date().toISOString();
    writeStatus({ ...s, lastRefreshedAt: now });
    let availableModels = null;
    try {
      availableModels = (await listBackendModels()).map((m) => m.id);
    } catch { /* ignore */ }
    // The backend rotates the cookies it holds on its own timer; a refresh
    // here re-validates the session. Nothing to rotate server-side.
    return { ...cookieStatus(), rotated: false, availableModels };
  }
  // Session is dead: clear the local record so the admin page shows it.
  writeStatus({
    configured: false, source: 'none', mode: null, authUser: null,
    fingerprint: null, updatedAt: null, lastRefreshedAt: null,
  });
  throw Object.assign(
    new Error('Google cookies are invalid or expired (backend returned 401/403). Paste a fresh cookie.'),
    { status: 422, code: 'GOOGLE_COOKIES_INVALID' },
  );
}

export async function clearCookie() {
  const s = readStatus();
  if (s.cookieId) {
    try { await adminRequest(`cookies/${s.cookieId}`, { method: 'DELETE' }); } catch { /* ignore */ }
  }
  writeStatus({
    configured: false, source: 'none', mode: null, authUser: null,
    fingerprint: null, updatedAt: null, lastRefreshedAt: null,
  });
  return cookieStatus();
}
