// Google cookie handling for geminiweb.
// The full cookie is pasted by the user (admin page), validated, and handed
// to the gemini-web2api-go backend's admin API, which stores it in its own
// pool (gemini.db). The cookie record (raw header included, AES-256-GCM
// encrypted when a storage secret is available) lives in MongoDB
// (cookie_sessions/active_session): cold-start loaded once into memory,
// served from cache, written back on admin save/delete (awaited) and in
// the background on refresh. Without MongoDB it falls back to the file
// store (data/cookie-status.json, metadata only). On cold start a
// MongoDB-held cookie is re-synced into the backend pool when the pool
// does not already hold it, so the /data volume is no longer required.
import crypto from 'node:crypto';
import fs from 'node:fs';
import { adminRequest, backendState, readLocalSetup, listBackendModels } from './binary.mjs';
import { dataPath } from './config.mjs';
import {
  decryptJsonBlob,
  decryptLegacyStd1Json,
  encryptJsonBlob,
  getDocStore,
  mongoConfigured as sharedMongoConfigured,
  mongoErrorMessage,
  storageSecretFromEnv,
  storageSecretsFromEnv,
} from './mongo.mjs';
import { buildPublicModels } from './models.mjs';

const STATUS_FILE = 'cookie-status.json';
const COOKIE_COLLECTION = 'cookie_sessions';
const COOKIE_DOC_ID = 'active_session';

// Cookies the backend requires (magpie REQUIRED_COOKIES; OSID mandatory).
export const REQUIRED_COOKIES = [
  'SID', 'HSID', 'SSID', 'APISID', 'SAPISID', '__Secure-1PSID', 'OSID',
];

const TOKEN_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;

const GEMINI_COOKIE_DOMAIN = /^\.?(gemini\.)?google\.com$/i;

function cookiePasteText(input) {
  const text = String(input ?? '').trim().replace(/^['"]|['"]$/g, '').trim();
  return text.replace(/^cookie\s*:\s*/i, '');
}

function pairsFromHeader(text) {
  const pairs = [];
  for (const part of text.split(/;|\r?\n/)) {
    const p = part.trim();
    const i = p.indexOf('=');
    if (i > 0) pairs.push([p.slice(0, i).trim(), p.slice(i + 1).trim()]);
  }
  return pairs;
}

function pairsFromTable(text) {
  const pairs = [];
  for (const line of text.split(/\r?\n/)) {
    const cols = line.split('\t').map((c) => c.trim());
    if (cols.length < 3 || !TOKEN_RE.test(cols[0]) || !cols[1]) continue;
    if (GEMINI_COOKIE_DOMAIN.test(cols[2])) pairs.push([cols[0], cols[1]]);
  }
  return pairs;
}

function pairsFromJSON(text) {
  let v;
  try { v = JSON.parse(text); } catch { return null; }
  if (Array.isArray(v)) {
    return v.filter((c) => c && typeof c.name === 'string' && typeof c.value === 'string' &&
      (typeof c.domain !== 'string' || GEMINI_COOKIE_DOMAIN.test(c.domain)))
      .map((c) => [c.name, c.value]);
  }
  if (v && typeof v === 'object') {
    if (typeof v.cookie === 'string') return pairsFromHeader(v.cookie);
    return Object.entries(v).filter(([k, val]) => k !== 'authuser' && typeof val === 'string');
  }
  return null;
}

// Magpie parseCookieInput parity: header (optional cookie: prefix), DevTools
// cookie-table rows, or JSON export. Full set required; no pair mode.
export function parseCookieInput(input) {
  const text = cookiePasteText(input);
  let pairs = null;
  if (text.startsWith('{') || text.startsWith('[')) pairs = pairsFromJSON(text);
  if (!pairs && text.includes('\t')) pairs = pairsFromTable(text);
  if (!pairs) pairs = pairsFromHeader(text);
  const cookies = new Map();
  for (const [name, value] of pairs) {
    if (!TOKEN_RE.test(name) || /[\x00-\x1f\x7f;]/.test(value) || !value) continue;
    if (!cookies.has(name)) cookies.set(name, value);
  }
  const missing = REQUIRED_COOKIES.filter((n) => !cookies.has(n));
  const header = [...cookies].map(([n, v]) => `${n}=${v}`).join('; ');
  return { header, missing, count: cookies.size };
}

// Magpie parseSignInPaste: JSON paste may carry authuser.
export function parseSignInPaste(input) {
  const text = cookiePasteText(input);
  let authuser;
  if (text.startsWith('{')) {
    try {
      const v = JSON.parse(text);
      if (v && typeof v === 'object' && !Array.isArray(v) &&
          v.authuser !== undefined && v.authuser !== null) authuser = v.authuser;
    } catch { /* raw header */ }
  }
  return { authuser };
}

export function sanitizeAuthUser(value) {
  const cleaned = String(value ?? '').trim();
  const m = cleaned.match(/\/u\/(\d+)/);
  if (m) return m[1];
  return /^\d+$/.test(cleaned) ? cleaned : '';
}

export function parseAuthUser(value) {
  const sanitized = sanitizeAuthUser(value);
  return sanitized ? Number.parseInt(sanitized, 10) : 0;
}

function cleanSingleCookieValue(rawVal, cookieName = '') {
  let val = String(rawVal || '').trim();
  if (cookieName && val.toLowerCase().startsWith(`${cookieName.toLowerCase()}=`)) {
    val = val.slice(cookieName.length + 1).trim();
  }
  if (val.endsWith(';')) val = val.slice(0, -1).trim();
  if (val.length >= 2 && val[0] === val.at(-1) && (val[0] === '"' || val[0] === "'")) {
    val = val.slice(1, -1).trim();
  }
  return val;
}

function fingerprint(psid, authUser = '') {
  return crypto.createHash('sha256').update(`${psid}|${authUser}`).digest('hex').slice(0, 12);
}

function envFallbackConfigured() {
  return Boolean(
    process.env.GEMINI_COOKIES || process.env.GEMINI_COOKIE_HEADER ||
    process.env.GEMINI_SECURE_1PSID || process.env.GEMINI_COOKIE_1PSID,
  );
}

function emptyRecord() {
  return {
    configured: false,
    source: 'none',
    mode: null,
    authUser: '',
    fingerprint: null,
    cookieId: null,
    updatedAt: null,
    lastRefreshedAt: null,
    cookie_header: '',
    secure_1psid: '',
    secure_1psidts: '',
  };
}

export function normalizeCookieRecord(data) {
  if (!data || typeof data !== 'object') return emptyRecord();
  const header = typeof data.cookie_header === 'string' ? data.cookie_header.trim() : '';
  const psid = cleanSingleCookieValue(data.secure_1psid, '__Secure-1PSID');
  const psidts = cleanSingleCookieValue(data.secure_1psidts, '__Secure-1PSIDTS');
  const authUser = sanitizeAuthUser(data.authUser ?? data.auth_user ?? '');
  const configured = Boolean(data.configured || header || psid);
  return {
    configured,
    source: configured ? 'admin_store' : 'none',
    mode: data.mode === 'pair' ? 'pair' : (configured ? 'header' : null),
    authUser,
    fingerprint: data.fingerprint
      || (psid ? fingerprint(psid, authUser) : null),
    cookieId: Number.isInteger(data.cookieId) ? data.cookieId
      : (Number.isInteger(data.cookie_id) ? data.cookie_id : null),
    updatedAt: data.updatedAt || data.updated_at || null,
    lastRefreshedAt: data.lastRefreshedAt || data.last_refreshed_at
      || data.updatedAt || data.updated_at || null,
    cookie_header: header,
    secure_1psid: psid,
    secure_1psidts: psidts,
  };
}

function readFileRecord(env = process.env) {
  try {
    const data = JSON.parse(fs.readFileSync(dataPath(STATUS_FILE), 'utf8'));
    if (data && typeof data.blob === 'string' && data.blob) {
      // Encrypted raw cookie in the file fallback (written when a storage
      // secret exists) so the cookie survives restarts without MongoDB.
      try {
        return decodeCookieDoc(data, storageSecretsFromEnv(env));
      } catch { /* fall through to metadata */ }
    }
    return normalizeCookieRecord(data);
  } catch {
    return emptyRecord();
  }
}

function writeFileRecord(record, env = process.env) {
  try {
    fs.mkdirSync(dataPath('.'), { recursive: true });
    const { cookie_header, secure_1psid, secure_1psidts, ...metadata } = record;
    const secret = storageSecretFromEnv(env);
    if (secret && record.configured && cookie_header) {
      metadata.blob = encryptJsonBlob(normalizeCookieRecord(record), secret);
    }
    fs.writeFileSync(dataPath(STATUS_FILE), JSON.stringify(metadata, null, 2));
  } catch { /* file fallback is best-effort when MongoDB is primary */ }
}

export function encodeCookieDoc(record, secret) {
  const normalized = normalizeCookieRecord(record);
  const doc = {
    _id: COOKIE_DOC_ID,
    mode: normalized.mode,
    auth_user: normalized.authUser,
    fingerprint: normalized.fingerprint,
    cookie_id: normalized.cookieId,
    updated_at: normalized.updatedAt,
    last_refreshed_at: normalized.lastRefreshedAt,
  };
  if (secret) doc.blob = encryptJsonBlob(normalized, secret);
  else doc.record = normalized;
  return doc;
}

export function decodeCookieDoc(doc, secret) {
  if (!doc || typeof doc !== 'object') return null;
  const secrets = (Array.isArray(secret) ? secret : [secret]).filter(Boolean);
  if (typeof doc.blob === 'string' && doc.blob) {
    if (!secrets.length) throw new Error('storage secret is required to read the stored cookie');
    let lastErr;
    for (const candidate of secrets) {
      try {
        return normalizeCookieRecord(decryptJsonBlob(doc.blob, candidate));
      } catch (err) { lastErr = err; }
    }
    throw lastErr;
  }
  if (typeof doc.encrypted_payload === 'string' && doc.encrypted_payload) {
    if (!secrets.length) throw new Error('storage secret is required to read the stored cookie');
    let lastErr;
    for (const candidate of secrets) {
      try {
        return normalizeCookieRecord(decryptLegacyStd1Json(doc.encrypted_payload, candidate));
      } catch (err) { lastErr = err; }
    }
    throw lastErr;
  }
  if (doc.record && typeof doc.record === 'object') {
    return normalizeCookieRecord({ ...doc.record, cookieId: doc.record.cookieId ?? doc.cookie_id });
  }
  if (doc.cookie && typeof doc.cookie === 'object') return normalizeCookieRecord(doc.cookie);
  if (doc.configured || doc.cookie_header || doc.secure_1psid || doc.fingerprint) {
    return normalizeCookieRecord(doc);
  }
  return null;
}

// In-memory cache, cold-loaded once from MongoDB (or the file fallback).
let cookieCache = null;
let cookieLoadPromise = null;
let cookieWriteChain = Promise.resolve();
let cookieEnv = process.env;
let lastSyncFailureAt = 0;
let lastSyncError = null;
let lastSyncAt = null;
let poolSynced = false;
// A sync whose backend check failed keeps its pool entry (generation may
// still work) but must not count as synced forever: after the retry
// window the stored cookie is re-added and re-checked. Trusting the
// entry by ID presence alone (even disabled) left image generation
// failing after redeploy with no self-heal.
let checkFailedCookieId = null;
let checkFailedAt = 0;
function cookieCheckRetryMs() {
  const n = Number(process.env.GEMINIWEB_COOKIE_CHECK_RETRY_MS || 300_000);
  return Number.isFinite(n) && n >= 0 ? n : 300_000;
}
function isEnabledPoolEntry(entry) {
  return Boolean(entry) && entry.status !== 'disabled' && entry.enabled !== false;
}
// Serializes sync/import/clear: concurrent boot + Admin syncs each added a
// pool entry and pruned the other's, leaving Pool Empty after deploy.
let cookieOpChain = Promise.resolve();
function runCookieOp(fn) {
  const run = cookieOpChain.then(fn, fn);
  cookieOpChain = run.catch(() => {});
  return run;
}

function cacheState(record, backend, mongoConnected, mongoError = null, loaded = true, retryDelayMs = 15_000, meta = {}) {
  cookieCache = {
    record: normalizeCookieRecord(record),
    backend,
    mongoConnected: Boolean(mongoConnected),
    mongoError,
    storedInMongo: meta.storedInMongo ?? cookieCache?.storedInMongo ?? false,
    decryptOk: meta.decryptOk ?? cookieCache?.decryptOk ?? true,
    loaded,
    // A failed cold load (MongoDB briefly unreachable, decrypt error) is
    // retried on a later init instead of bricking the cookie until the
    // next restart.
    retryAt: loaded ? 0 : Date.now() + retryDelayMs,
  };
  return cookieCache;
}

export function resetCookieCacheForTests() {
  cookieCache = null;
  cookieLoadPromise = null;
  cookieWriteChain = Promise.resolve();
  cookieEnv = process.env;
  lastSyncFailureAt = 0;
  lastSyncError = null;
  lastSyncAt = null;
  poolSynced = false;
  checkFailedCookieId = null;
  checkFailedAt = 0;
  cookieOpChain = Promise.resolve();
}

export async function flushCookieWrites() {
  await cookieWriteChain;
}

async function persistRecord(record, options = {}) {
  const env = options.env || process.env;
  cookieEnv = env;
  const normalized = normalizeCookieRecord(record);
  writeFileRecord(normalized, env);
  const injected = Boolean(options.store || options.collection);
  if (!injected && !sharedMongoConfigured(env)) {
    cacheState(normalized, 'file', false, null);
    return cookieCache;
  }
  const write = async () => {
    const store = await getDocStore(COOKIE_COLLECTION, env, options);
    if (!store) throw new Error('MongoDB is not configured.');
    if (normalized.configured) {
      await store.saveDoc(COOKIE_DOC_ID, encodeCookieDoc(normalized, storageSecretFromEnv(env)));
      // Read back before success is reported: a paste that did not land
      // in MongoDB must fail loudly now, not vanish on the next deploy.
      const verify = decodeCookieDoc(await store.loadDoc(COOKIE_DOC_ID), storageSecretsFromEnv(env));
      if (!verify || !verify.cookie_header) throw new Error('MongoDB write verification failed');
    } else {
      await store.deleteDoc(COOKIE_DOC_ID);
    }
  };
  const run = cookieWriteChain.then(write, write);
  cookieWriteChain = run.catch(() => {});
  try {
    await run;
    cacheState(normalized, 'mongodb', true, null, true, 15_000,
      { storedInMongo: normalized.configured, decryptOk: true });
  } catch (err) {
    cacheState(normalized, 'file', false, mongoErrorMessage(err));
    if (options.awaitWrite) {
      throw Object.assign(
        new Error(`Cookie was applied but saving it to MongoDB failed: ${mongoErrorMessage(err)}`),
        { status: 502, code: 'MONGO_WRITE_FAILED' },
      );
    }
  }
  return cookieCache;
}

function schedulePersistRecord(record, options = {}) {
  const snapshot = normalizeCookieRecord(record);
  cacheState(snapshot, cookieCache?.backend || 'file', cookieCache?.mongoConnected, cookieCache?.mongoError || null);
  void persistRecord(snapshot, { ...options, awaitWrite: false }).catch(() => {});
}

export async function initCookieStore(options = {}) {
  if (cookieCache && !options.force && !options.store && !options.collection
    && (cookieCache.loaded || Date.now() < (cookieCache.retryAt || 0))) {
    return cookieStatus();
  }
  if (cookieLoadPromise && !options.force && !options.store && !options.collection) {
    return cookieLoadPromise;
  }
  const env = options.env || process.env;
  cookieEnv = env;
  cookieLoadPromise = (async () => {
    const fileRecord = readFileRecord(env);
    const injected = Boolean(options.store || options.collection);
    if (!injected && !sharedMongoConfigured(env)) {
      cacheState(fileRecord, 'file', false, null);
      return cookieStatus();
    }
    try {
      const store = await getDocStore(COOKIE_COLLECTION, env, options);
      if (!store) throw new Error('MongoDB is not configured.');
      const doc = await store.loadDoc(COOKIE_DOC_ID);
      let mongoRecord = null;
      try {
        mongoRecord = decodeCookieDoc(doc, storageSecretsFromEnv(env));
      } catch (err) {
        // MongoDB answered but the stored blob cannot be decrypted with
        // any configured secret. Report that truthfully and never
        // overwrite the document from file/empty state.
        cacheState(fileRecord, 'mongodb', true,
          `Stored cookie cannot be decrypted (${mongoErrorMessage(err)}). Set the original COOKIE_ENCRYPTION_SECRET/APP_PASSWORD or paste the cookie again.`,
          true, 15_000, { storedInMongo: true, decryptOk: false });
        return cookieStatus();
      }
      if (mongoRecord && mongoRecord.configured && mongoRecord.cookie_header) {
        cacheState(mongoRecord, 'mongodb', true, null, true, 15_000, { storedInMongo: true, decryptOk: true });
        writeFileRecord(mongoRecord, env);
        // Rewrite legacy/plain documents in the encrypted blob shape.
        if (storageSecretFromEnv(env) && !doc.blob) {
          schedulePersistRecord(mongoRecord, options);
        }
      } else if (fileRecord.configured && fileRecord.cookie_header) {
        // One-time migration: a file record holding the raw cookie becomes
        // the MongoDB record. Metadata-only file records never overwrite
        // or create a MongoDB document (they cannot sign in).
        cacheState(fileRecord, 'mongodb', true, null);
        await persistRecord(fileRecord, { ...options, awaitWrite: false });
        console.log('[cookies] migrated cookie record from file store to MongoDB');
      } else if (fileRecord.configured) {
        cacheState(fileRecord, 'mongodb', true, null, true, 15_000, { storedInMongo: false, decryptOk: true });
      } else {
        cacheState(emptyRecord(), 'mongodb', true, null, true, 15_000, { storedInMongo: false, decryptOk: true });
      }
    } catch (err) {
      cacheState(fileRecord, 'file', false, mongoErrorMessage(err), false, options.retryDelayMs ?? 15_000);
      console.error('[cookies] MongoDB cold load failed, using file store:', mongoErrorMessage(err));
    }
    return cookieStatus();
  })();
  try {
    return await cookieLoadPromise;
  } finally {
    cookieLoadPromise = null;
  }
}

export function cookieStatus(extra = {}) {
  const record = cookieCache?.record || readFileRecord();
  const backend = cookieCache?.backend || 'file';
  return {
    configured: Boolean(record.configured),
    source: record.configured ? 'admin_store' : 'none',
    storageBackend: cookieCache?.loaded && backend === 'mongodb'
      ? 'mongodb'
      : (record.configured ? 'file' : 'none'),
    mongoConfigured: sharedMongoConfigured(cookieEnv),
    mongoConnected: Boolean(cookieCache?.mongoConnected),
    mongoError: cookieCache?.mongoError || null,
    mode: record.mode ?? null,
    authUser: record.authUser === null || record.authUser === undefined ? '' : String(record.authUser),
    fingerprint: record.fingerprint ?? null,
    updatedAt: record.updatedAt ?? null,
    lastRefreshedAt: record.lastRefreshedAt ?? record.updatedAt ?? null,
    storedInMongo: Boolean(cookieCache?.storedInMongo),
    decryptOk: cookieCache?.decryptOk !== false,
    storageSecretConfigured: Boolean(storageSecretFromEnv(cookieEnv)),
    lastSyncError,
    lastSyncAt,
    ephemeralStorage: !sharedMongoConfigured(cookieEnv),
    runtime: 'node',
    envFallbackConfigured: envFallbackConfigured(),
    ...extra,
  };
}

async function addCookieToBackend(header, authUser, { keepOnCheckFail = false, checkTimeoutMs = 60_000 } = {}) {
  const setup = readLocalSetup();
  if (!setup) throw Object.assign(new Error('Backend is not configured.'), { status: 500 });
  const statusRes = await fetch(`${setup.origin}/`, { signal: AbortSignal.timeout(5000) });
  const statusData = await statusRes.json().catch(() => ({}));
  if (!statusData?.capabilities?.account_proxy_binding) {
    throw Object.assign(
      new Error('Backend does not support cookie login (account_proxy_binding missing). Restart the backend.'),
      { status: 500 },
    );
  }
  const label = `Magpie ${new Date().toISOString().slice(0, 10)}`;
  const addRes = await adminRequest('cookies', {
    method: 'POST',
    body: { label, cookie: header, note: 'Added by Magpie one-click setup', authuser: authUser },
  });
  const addData = await addRes.json().catch(() => ({}));
  const id = Number.isInteger(addData?.id)
    ? addData.id
    : (Number.isInteger(addData?.added?.id) ? addData.added.id : null);
  if (!addRes.ok || id === null) {
    const detail = addData?.error || JSON.stringify(addData || {}).slice(0, 200) || 'unknown error';
    throw Object.assign(
      new Error(`The backend rejected the cookie (HTTP ${addRes.status}): ${detail}`),
      { status: 422, code: 'GOOGLE_COOKIES_INVALID' },
    );
  }
  let checkData = null;
  try {
    const checkRes = await adminRequest(`cookies/${id}/check`, { method: 'POST', timeoutMs: checkTimeoutMs });
    checkData = await checkRes.json().catch(() => ({}));
  } catch (err) {
    checkData = { ok: false, detail: `check timed out: ${err.message}` };
  }
  if (!checkData || checkData.ok !== true) {
    const detail = checkData?.detail || checkData?.error || 'validation failed';
    if (keepOnCheckFail) {
      // Stored cookie was validated at paste time; a failed re-check
      // (transient upstream/rotation) must not delete the only pool
      // entry and force a re-paste. Keep it; generation may still work.
      return { id, detail, checkFailed: true };
    }
    try { await adminRequest(`cookies/${id}`, { method: 'DELETE' }); } catch { /* ignore */ }
    throw Object.assign(
      new Error(`This Cookie cannot sign in to Gemini: ${detail}`),
      { status: 422, code: 'GOOGLE_COOKIES_INVALID' },
    );
  }
  return { id, detail: checkData.detail || '' };
}

// The real binary answers GET /admin/api/cookies with
// {enabled, total, items:[{id, ...}]} (verified against v4.33.1-magpie.2);
// the other shapes are tolerated for older builds. Missing `items` here
// made every cold-start sync bail out as "pool-list-unknown", so the
// stored cookie never reached a fresh backend pool.
export function backendPoolIds(data) {
  const list = Array.isArray(data) ? data
    : (Array.isArray(data?.items) ? data.items
      : (Array.isArray(data?.cookies) ? data.cookies
        : (Array.isArray(data?.data) ? data.data
          : (Array.isArray(data?.accounts) ? data.accounts : null))));
  if (!list) return null;
  return list.map((entry) => entry?.id).filter((id) => Number.isInteger(id));
}

async function listPoolEntries() {
  const listRes = await adminRequest('cookies', { method: 'GET', timeoutMs: 10_000 });
  if (!listRes.ok) return null;
  const data = await listRes.json().catch(() => null);
  const list = Array.isArray(data) ? data
    : (Array.isArray(data?.items) ? data.items
      : (Array.isArray(data?.cookies) ? data.cookies
        : (Array.isArray(data?.data) ? data.data
          : (Array.isArray(data?.accounts) ? data.accounts : null))));
  return list;
}

async function listPoolIds() {
  const entries = await listPoolEntries();
  if (!entries) return null;
  return entries.map((entry) => entry?.id).filter((id) => Number.isInteger(id));
}

// Pool reality for Admin status: a stored record is not enough — image
// generation fails ("image input needs a Google account cookie") when
// the binary pool holds no enabled account, whatever MongoDB says.
export async function cookiePoolStatus() {
  const record = cookieCache?.record;
  if (!readLocalSetup()) {
    return { poolConfigured: false, poolCount: 0, poolCookieId: null };
  }
  try {
    const entries = await listPoolEntries();
    if (!entries) return { poolConfigured: false, poolCount: 0, poolCookieId: null };
    const enabled = entries.filter(isEnabledPoolEntry);
    const ours = record?.cookieId != null
      ? enabled.find((entry) => entry.id === record.cookieId)
      : null;
    return {
      poolConfigured: Boolean(ours) || enabled.length > 0,
      poolCount: enabled.length,
      poolCookieId: ours ? ours.id : (enabled[0]?.id ?? null),
    };
  } catch {
    return { poolConfigured: false, poolCount: 0, poolCookieId: null };
  }
}

// Every paste/sync adds a pool entry; stale (dead) entries left enabled
// can be picked by the backend and fail generation. Keep only ours.
async function prunePoolExcept(keepId) {
  try {
    const ids = await listPoolIds();
    if (!ids) return;
    for (const id of ids) {
      if (id !== keepId) {
        try { await adminRequest(`cookies/${id}`, { method: 'DELETE' }); } catch { /* ignore */ }
      }
    }
  } catch { /* pruning is best-effort */ }
}

// Re-sync the MongoDB-held cookie into the Go backend pool at cold start
// when the pool does not already hold it (e.g. fresh /data volume).
async function syncCookieToBackendInner(options = {}) {
  await initCookieStore(options);
  const record = cookieCache?.record;
  if (!record?.configured || !record.cookie_header) return { synced: false, reason: 'no-stored-cookie' };
  if (!readLocalSetup()) return { synced: false, reason: 'backend-not-configured' };
  if (!options.force) {
    try {
      const entries = await listPoolEntries();
      if (!entries) return { synced: false, reason: 'pool-list-unknown' };
      const ours = record.cookieId !== null
        ? entries.find((entry) => entry?.id === record.cookieId)
        : null;
      if (ours && isEnabledPoolEntry(ours)) {
        if (checkFailedCookieId === ours.id &&
            Date.now() - checkFailedAt < cookieCheckRetryMs()) {
          return { synced: false, reason: 'check-recently-failed' };
        }
        if (checkFailedCookieId !== ours.id) {
          poolSynced = true;
          return { synced: false, reason: 'already-in-pool' };
        }
        // Check failed for this entry and the retry window passed:
        // fall through and re-add + re-check the stored cookie.
      }
      // A failed sync (stored cookie rejected upstream) is not retried on
      // every Admin status load; the check call can take a minute.
      if (Date.now() - lastSyncFailureAt < 60_000) {
        return { synced: false, reason: 'sync-recently-failed' };
      }
    } catch {
      return { synced: false, reason: 'pool-list-unavailable' };
    }
  }
  const authUser = record.authUser ? Number.parseInt(record.authUser, 10) : 0;
  let id;
  let checkFailed = false;
  let checkDetail = '';
  try {
    // Cap the check on the sync path: requireBackend() awaits this
    // before generating, so a 60 s check would eat the generate budget.
    ({ id, checkFailed, detail: checkDetail } = await addCookieToBackend(record.cookie_header, authUser, { keepOnCheckFail: true, checkTimeoutMs: 20_000 }));
  } catch (err) {
    lastSyncFailureAt = Date.now();
    lastSyncError = mongoErrorMessage(err);
    throw err;
  }
  lastSyncFailureAt = 0;
  lastSyncAt = new Date().toISOString();
  lastSyncError = checkFailed ? `Backend check failed${checkDetail ? `: ${checkDetail}` : ''}; stored cookie kept in pool. Paste a fresh cookie in Admin if it says expired/not signed in.` : null;
  if (checkFailed) {
    checkFailedCookieId = id;
    checkFailedAt = Date.now();
    poolSynced = false;
  } else {
    checkFailedCookieId = null;
    checkFailedAt = 0;
    poolSynced = true;
  }
  await prunePoolExcept(id);
  const now = new Date().toISOString();
  await persistRecord(
    { ...record, cookieId: id, lastRefreshedAt: now },
    { ...options, awaitWrite: false },
  );
  console.log('[cookies] synced stored cookie into backend pool');
  return { synced: true, cookieId: id, checkFailed };
}

export function syncCookieToBackend(options = {}) {
  return runCookieOp(() => syncCookieToBackendInner(options));
}

// Generate-path guard: after deploy the pool may still be empty if boot
// sync raced/failed. Cheap no-op once synced; otherwise one sync attempt
// (failure-throttled inside) so generation self-heals without Admin.
let lastEnsureAttemptAt = 0;
export async function ensureCookieInPool() {
  if (poolSynced) return { synced: false, reason: 'already-synced' };
  // Not synced (no stored cookie / sync failing): at most one attempt per
  // 15 s so generate never pays a pool-list call on every request.
  if (Date.now() - lastEnsureAttemptAt < 15_000) {
    return { synced: false, reason: 'ensure-throttled' };
  }
  lastEnsureAttemptAt = Date.now();
  try {
    return await syncCookieToBackend();
  } catch {
    return { synced: false, reason: 'sync-failed' };
  }
}

// Import a cookie into the backend pool and validate it live.
// body: { mode: 'header'|'pair', cookie_header, secure_1psid,
//         secure_1psidts, auth_user }
export function importCookie(body, options = {}) {
  return runCookieOp(() => importCookieInner(body, options));
}

async function importCookieInner(body, options = {}) {
  // Magpie-style: authuser field as typed; blank means slot 0.
  let authUserInput = body.auth_user ?? '';
  if ((authUserInput === '' || authUserInput === null) && body.cookie_header) {
    const fromPaste = parseSignInPaste(body.cookie_header).authuser;
    if (fromPaste !== undefined) authUserInput = fromPaste;
  }
  const authUserText = String(authUserInput ?? '').trim();
  if (authUserText && !/^[0-9]$/.test(authUserText)) {
    throw Object.assign(new Error(
      'The account index must be an integer from 0 to 9: use the N from /u/N/app in the same window you copied the Cookie from. A single-account session can be left blank (0).',
    ), { status: 400 });
  }
  const authUserRaw = authUserText;
  const authUser = authUserRaw ? Number.parseInt(authUserRaw, 10) : 0;
  let rawHeader = String(body.cookie_header || '').trim();
  let psid = cleanSingleCookieValue(body.secure_1psid, '__Secure-1PSID');
  let psidts = cleanSingleCookieValue(body.secure_1psidts, '__Secure-1PSIDTS');
  let mode = body.mode ? String(body.mode).trim() : null;
  if (!rawHeader && (psid.includes(';') || psid.includes('\t') ||
      psid.startsWith('[') || psid.startsWith('{'))) {
    rawHeader = psid;
    mode = 'header';
    psid = '';
  }
  const resolvedMode = mode || (rawHeader ? 'header' : 'pair');
  let header = '';
  if (resolvedMode === 'header') {
    if (!rawHeader) {
      throw Object.assign(new Error('Cookie header cannot be empty.'), { status: 400 });
    }
    const parsed = parseCookieInput(rawHeader);
    const pairs = Object.fromEntries(
      parsed.header.split('; ').filter(Boolean).map((part) => {
        const eq = part.indexOf('=');
        return [part.slice(0, eq), part.slice(eq + 1)];
      }),
    );
    psid = pairs['__Secure-1PSID'] || psid;
    psidts = pairs['__Secure-1PSIDTS'] || psidts;
    if (!psid) {
      throw Object.assign(
        new Error('Cookie header is missing __Secure-1PSID. Copy the full Cookie header from an authenticated gemini.google.com request.'),
        { status: 400 },
      );
    }
    if (parsed.missing.length > 0) {
      // The Go binary pool requires the full cookie set; geminiwebapi's
      // Python client does not. Same 422 + code as an invalid session.
      throw Object.assign(
        new Error(`The Cookie is incomplete; missing ${parsed.missing.join(', ')}. In DevTools \u2192 Network, copy the full cookie line from a request to gemini.google.com.`),
        { status: 422, code: 'GOOGLE_COOKIES_INVALID' },
      );
    }
    header = parsed.header;
  } else {
    if (!psid) {
      throw Object.assign(new Error('__Secure-1PSID is required.'), { status: 400 });
    }
    // Pair mode cannot satisfy the binary's full-cookie requirement.
    throw Object.assign(
      new Error('The Cookie is incomplete; missing SID, HSID, SSID, APISID, SAPISID, OSID. In DevTools \u2192 Network, copy the full cookie line from a request to gemini.google.com.'),
      { status: 422, code: 'GOOGLE_COOKIES_INVALID' },
    );
  }
  mode = resolvedMode;

  await initCookieStore(options);
  const { id } = await addCookieToBackend(header, authUser);
  await prunePoolExcept(id);

  const now = new Date().toISOString();
  await persistRecord({
    configured: true,
    source: 'admin_store',
    mode,
    authUser: authUserRaw,
    fingerprint: fingerprint(psid, authUserRaw),
    cookieId: id,
    updatedAt: now,
    lastRefreshedAt: now,
    cookie_header: header,
    secure_1psid: psid,
    secure_1psidts: psidts,
  }, { ...options, awaitWrite: true });
  poolSynced = true;
  checkFailedCookieId = null;
  checkFailedAt = 0;
  lastSyncError = null;

  let availableModels = null;
  try {
    const models = await listBackendModels();
    availableModels = buildPublicModels(models.map((m) => m.id)).map((m) => m.id);
  } catch { /* availability is best-effort */ }

  return { ...cookieStatus(await cookiePoolStatus()), availableModels };
}

// Re-validate the stored cookie against the live backend.
export async function refreshCookie() {
  await initCookieStore();
  const s = cookieCache.record;
  if (!s.configured) {
    throw Object.assign(
      new Error('No Google session cookies configured to refresh.'),
      { status: 400, code: 'COOKIES_MISSING' },
    );
  }
  const setup = readLocalSetup();
  if (!setup) throw Object.assign(new Error('Backend is not configured.'), { status: 500 });
  const state = await backendState(setup);
  if (state === 'up') {
    // Backend answering is not enough: after a restart with a fresh pool
    // our cookie may not be in it. Re-sync when the pool lost it.
    let inPool = false;
    try {
      const entries = await listPoolEntries();
      const ours = entries && s.cookieId !== null
        ? entries.find((entry) => entry?.id === s.cookieId)
        : null;
      inPool = Boolean(ours && isEnabledPoolEntry(ours) && checkFailedCookieId !== ours.id);
      if (entries && !inPool && s.cookie_header) {
        await syncCookieToBackend({ force: true });
        inPool = true;
      }
    } catch { /* fall through to the status return / error below */ }
    if (inPool || !s.cookie_header) {
      const now = new Date().toISOString();
      // Background write-back; the response does not wait on MongoDB.
      schedulePersistRecord({ ...cookieCache.record, lastRefreshedAt: now });
      // The backend rotates the cookies it holds on its own timer; a refresh
      // here re-validates the session. Nothing to rotate server-side.
      return { ...cookieStatus(), rotated: false };
    }
  } else if (s.cookie_header) {
    // Backend down/foreign or pool lost the cookie: try re-sync once.
    try {
      await syncCookieToBackend({ force: true });
      return { ...cookieStatus(), rotated: false };
    } catch { /* fall through to the error below */ }
  }
  // Never delete the stored record here: a transient backend failure (or
  // one failed re-sync) must not wipe the MongoDB cookie and force a
  // re-paste. Only explicit DELETE clears it.
  throw Object.assign(
    new Error('Google cookies could not be verified right now (backend unreachable or session expired). The stored cookie was kept — try Refresh again, or paste a fresh cookie if it keeps failing.'),
    { status: 422, code: 'GOOGLE_COOKIES_INVALID' },
  );
}

export function clearCookie() {
  return runCookieOp(clearCookieInner);
}

async function clearCookieInner() {
  poolSynced = false;
  await initCookieStore();
  const s = cookieCache.record;
  if (s.cookieId) {
    try { await adminRequest(`cookies/${s.cookieId}`, { method: 'DELETE' }); } catch { /* ignore */ }
  }
  await persistRecord(emptyRecord(), { awaitWrite: true });
  return cookieStatus();
}
