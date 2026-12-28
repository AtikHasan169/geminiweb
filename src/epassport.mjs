// e-Passport NID checker for geminiweb.
// Based on the live-verified Python reference
// (epassport-nid-check/epassport_nid_check.py): refresh-token exchange,
// save personal information (holder name + DOB + hardcoded defaults) on
// ONE dedicated check draft that is reused for every check, then run the
// portal's NID check on it. The portal account has an application/draft
// limit (maybe 5-6), so the check must occupy exactly one slot forever:
// the draft id is stored in the session state, and before each check the
// registration list is reconciled so duplicate holder-name INCOMPLETE
// check drafts are deleted (the stored one is kept; if its id was lost,
// one matching draft is adopted instead of creating another). Non-matching
// drafts are never deleted or hijacked. The kept draft is deleted only
// when it has become unusable (gone/locked/already verified), after
// which one fresh check draft is created and stored. Token state lives
// in MongoDB (collection
// "epassport_session", _id "active_session") in a format shared
// byte-compatibly with the Python project: either a plain
// {state:{refresh_token,access_token,access_expires_at,check_draft_id}}
// document or, when
// EPASSPORT_STATE_SECRET is set, an AES-256-GCM encrypted {blob} document.
// Admin-panel configuration (refresh-token seed, phone, check key) lives
// in the same collection under _id "config" in the same plain/encrypted
// shapes ({config:{refresh_token,phone,check_key}} or {blob}); a non-empty
// panel value wins over the matching env fallback. MongoDB is a
// cold-start load + write-back store, not a per-check database hit: the
// config and token state are loaded once into an in-memory cache, a check
// with a still-valid cached access token touches MongoDB zero times, the
// cached config is reloaded after a 60-second TTL (so panel changes made
// in the other project appear within a minute), and MongoDB is written
// back only when tokens rotate or the panel config changes here. When the
// cached access token has expired, the token state is re-read once before
// any refresh exchange (another writer may have rotated it), and once
// more if an exchange fails. The configured seed refresh token is used
// only when no stored session refresh token exists: once a rotation has
// been stored, the seed is consumed and is never exchanged again (reuse
// of a rotated-out token can revoke the whole grant); re-seeding is an
// Admin save, which deletes the stored session. A portal 401 mid-check
// (access token rejected before its recorded expiry) forces one refresh
// exchange and one check retry. A background worker tick (started by the
// server, every minute, unref'd) refreshes the access token before it
// expires so checks normally never wait on an exchange; it runs on the
// same FIFO queue as checks and admin operations, so it can never race
// a check into a double rotation. Admin can also log in to the portal
// with username + password + an hCaptcha token solved in the Admin card
// (password grant on the same token endpoint, optional verificationCode
// on the same request as in the portal bundle); the password is never
// logged or returned, and is stored only when the admin explicitly
// saves it — always AES-256-GCM encrypted in MongoDB (separate
// "login_credentials" document, EPASSPORT_STATE_SECRET or the existing
// storage-secret fallback chain; never plain). A blank password on a
// later login uses the saved one only with a fresh hCaptcha token.
// The returned
// access + refresh tokens replace the stored session (check draft id
// preserved, panel refresh-token seed cleared), and the worker owns
// rotation from there. Authorized panel devices get the same shared
// session through a saved-credentials-only login: the panel sends only
// an hCaptcha token (plus an optional verification code), never a
// username/password, and receives only login_needed / sitekey /
// credentials_saved / verification_required state — no username,
// password, phone, check key or token values.
// Nothing here logs NIDs, DOBs, passwords, tokens or the phone number.
import crypto from 'node:crypto';
import { normalizeBanglaDigits } from './digits.mjs';
import {
  decryptJsonBlob,
  encryptJsonBlob,
  getDocStore,
  mongoUriFromEnv as sharedMongoUriFromEnv,
  resolveMongoDbName as sharedResolveMongoDbName,
  storageSecretsFromEnv,
  trimmedEnv,
} from './mongo.mjs';

const BASE = 'https://www.epassport.gov.bd';
const API = `${BASE}/api/v1`;
// Public OAuth client credential from the portal's own web app, embedded
// exactly as in the reference implementation.
const CLIENT = 'b3JwLWNsaWVudDpvcnAtU2VjcmV0LTIwMTkh';
// Public hCaptcha sitekey from the portal bundle's recaptchaConfig. The
// Admin card renders the widget with it; hCaptcha may still restrict the
// key to the portal domain, which surfaces as a clear login error.
export const EPASSPORT_HCAPTCHA_SITEKEY = '12baaa15-55cb-409a-bbbe-900132d52afa';
const HOLDER_NAME = 'Siam Ahmed';
const PERSONAL = {
  gender: 'male',
  profession: 'student',
  religion: 'islam',
  placeOfBirth: 'Kushtia',
};
// Browser-like User-Agent is required; the refresh exchange fails without it.
const USER_AGENT = 'Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Mobile Safari/537.36';
const UPSTREAM_TIMEOUT_MS = 30_000;
const STATE_COLLECTION = 'epassport_session';
const STATE_ID = 'active_session';
const CONFIG_ID = 'config';
const CREDENTIALS_ID = 'login_credentials';
const LEASE_ID = 'refresh_lease';
const ATTEMPT_ID = 'refresh_attempt';
// How long the panel config may be served from memory before the next
// check reloads it from MongoDB once.
const CONFIG_CACHE_TTL_MS = 60_000;
// Background token worker: tick every minute, refresh when the access
// token has at most two minutes left, back off after a failed refresh
// instead of hammering a dead token every minute.
const TOKEN_WORKER_INTERVAL_MS = 60_000;
const TOKEN_REFRESH_LEAD_MS = 120_000;
const TOKEN_WORKER_FAILURE_BACKOFF_MS = 15 * 60_000;
// Cross-instance lease: renewed while held so slow portal/Mongo work
// cannot outlive it and let a second instance rotate the same token.
const LEASE_TTL_MS = 90_000;
const LEASE_RENEW_MS = 30_000;
const LEASE_WAIT_MS = 95_000;
// Whole-check / admin-mutation holders may legitimately run minutes
// (several 30s upstream timeouts); waiters for those paths wait longer.
const LEASE_WAIT_LONG_MS = 240_000;
const LEASE_MAX_HOLD_MS = 300_000;
// expires_in trust bounds: missing/invalid gets a short assumed life
// (worker refreshes well before it), absurd values are capped, and
// expiry is counted from request start, not response receipt.
const EXPIRES_IN_FALLBACK_S = 300;
const EXPIRES_IN_MAX_S = 3600;

function boundedExpiresIn(raw) {
  const parsed = typeof raw === 'number' ? raw
    : (typeof raw === 'string' && /^\d+$/.test(raw.trim()) ? Number(raw.trim()) : NaN);
  if (!Number.isInteger(parsed) || parsed <= 0) return EXPIRES_IN_FALLBACK_S;
  return Math.min(parsed, EXPIRES_IN_MAX_S);
}

function codedError(status, code, message) {
  return Object.assign(new Error(message), { status, code });
}

// A failure a fresh portal login can fix (dead/uncertain refresh token,
// no session at all, access token rejected even after a refresh, or an
// undecryptable stored session the login replaces). The check route
// surfaces these as login_needed:true + the public hCaptcha sitekey so
// the panel can offer its saved-credentials login; failures a login
// cannot fix (bad input, check key, phone/MongoDB/config problems,
// draft limit, queue busy) are never tagged.
function loginNeededError(status, code, message, extra = {}) {
  return Object.assign(codedError(status, code, message), { loginNeeded: true }, extra);
}

function errorPayload(status, code, message) {
  return { status, payload: { ok: false, error: message, code } };
}

function envString(env, name) {
  const value = env ? env[name] : undefined;
  return typeof value === 'string' ? value : '';
}

// ---------------------------------------------------------------------------
// Input validation: {nid, dob} or {nid, day, month, year}
// ---------------------------------------------------------------------------
function isRealDate(day, month, year) {
  if (!Number.isInteger(day) || !Number.isInteger(month) || !Number.isInteger(year)) return false;
  if (year < 1000 || year > 9999 || month < 1 || month > 12 || day < 1) return false;
  const leap = year % 4 === 0 && (year % 100 !== 0 || year % 400 === 0);
  const daysInMonth = [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
  return day <= daysInMonth[month - 1];
}

function isoDate(day, month, year) {
  return `${year}-${String(month).padStart(2, '0')}-${String(day).padStart(2, '0')}`;
}

function parseDob(body) {
  if (body.dob !== undefined && body.dob !== null && body.dob !== '') {
    if (typeof body.dob !== 'string' && typeof body.dob !== 'number') return null;
    const text = String(body.dob).trim();
    let m = text.match(/^(\d{1,2})[/-](\d{1,2})[/-](\d{4})$/);
    if (m) {
      const day = Number(m[1]);
      const month = Number(m[2]);
      const year = Number(m[3]);
      return isRealDate(day, month, year) ? isoDate(day, month, year) : null;
    }
    m = text.match(/^(\d{4})-(\d{1,2})-(\d{1,2})$/);
    if (m) {
      const year = Number(m[1]);
      const month = Number(m[2]);
      const day = Number(m[3]);
      return isRealDate(day, month, year) ? isoDate(day, month, year) : null;
    }
    return null;
  }
  const part = (value) => {
    if (typeof value === 'number' && Number.isInteger(value)) return value;
    if (typeof value === 'string' && /^\d+$/.test(value.trim())) return Number(value.trim());
    return null;
  };
  const day = part(body.day);
  const month = part(body.month);
  const year = part(body.year);
  if (day === null || month === null || year === null) return null;
  return isRealDate(day, month, year) ? isoDate(day, month, year) : null;
}

export function parseEpassportInput(body) {
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    throw codedError(400, 'bad_request', 'Request body must be a JSON object with nid and dob.');
  }
  const rawNid = (typeof body.nid === 'string' || typeof body.nid === 'number')
    ? normalizeBanglaDigits(body.nid).replace(/\s+/g, '')
    : '';
  if (!/^\d+$/.test(rawNid) || ![10, 12, 13, 17].includes(rawNid.length)) {
    throw codedError(400, 'bad_request', 'NID must be 10, 12, 13 or 17 digits.');
  }
  const dob = parseDob(body);
  if (!dob) {
    throw codedError(400, 'bad_request', 'Date of birth must be a real date (DD/MM/YYYY, DD-MM-YYYY or YYYY-MM-DD, or day/month/year).');
  }
  return { nid: rawNid, dob };
}

// BRN (portal BRC) input: {brn, dob} or {brn, day, month, year}.
// Exactly 17 digits, and the first four must be the DOB birth year
// (same identity rule as the Family Card panel): a mismatch stops
// before any queue/portal work.
export function parseEpassportBrnInput(body) {
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    throw codedError(400, 'bad_request', 'Request body must be a JSON object with brn and dob.');
  }
  const rawBrn = (typeof body.brn === 'string' || typeof body.brn === 'number')
    ? normalizeBanglaDigits(body.brn).replace(/\s+/g, '')
    : '';
  if (!/^\d{17}$/.test(rawBrn)) {
    throw codedError(400, 'bad_request', 'BRN must be 17 digits.');
  }
  const dob = parseDob(body);
  if (!dob) {
    throw codedError(400, 'bad_request', 'Date of birth must be a real date (DD/MM/YYYY, DD-MM-YYYY or YYYY-MM-DD, or day/month/year).');
  }
  if (rawBrn.slice(0, 4) !== dob.slice(0, 4)) {
    throw codedError(400, 'bad_request', 'BRN must start with the date-of-birth year.');
  }
  return { brn: rawBrn, dob };
}

export function normalizePhone(phone) {
  let digits = String(phone || '').replace(/\D/g, '');
  if (digits.startsWith('00880')) digits = digits.slice(2);
  else if (digits.startsWith('01')) digits = `880${digits.slice(1)}`;
  else if (digits.startsWith('1')) digits = `880${digits}`;
  return digits;
}

// ---------------------------------------------------------------------------
// Shared MongoDB state document (plain + AES-256-GCM encrypted shapes)
// ---------------------------------------------------------------------------
function normalizeState(state) {
  const source = state && typeof state === 'object' ? state : {};
  let expires = Number(source.access_expires_at);
  // Tolerate a millisecond epoch written by another implementation.
  if (Number.isFinite(expires) && expires > 4_102_444_800) expires /= 1000;
  // A stored expiry far beyond any plausible token life is not
  // trusted: treat as expired so the refresh token is exchanged.
  if (Number.isFinite(expires) && expires > Date.now() / 1000 + EXPIRES_IN_MAX_S + 60) {
    expires = 0;
  }
  const draftId = source.check_draft_id;
  return {
    refresh_token: typeof source.refresh_token === 'string' ? source.refresh_token.trim() : '',
    access_token: typeof source.access_token === 'string' ? source.access_token.trim() : '',
    access_expires_at: Number.isFinite(expires) ? expires : 0,
    // The one dedicated check draft reused by every check ('' = none yet).
    check_draft_id: (typeof draftId === 'string' || typeof draftId === 'number')
      ? String(draftId).trim()
      : '',
  };
}

export function normalizeConfig(config) {
  const source = config && typeof config === 'object' ? config : {};
  return {
    refresh_token: typeof source.refresh_token === 'string' ? source.refresh_token.trim() : '',
    phone: typeof source.phone === 'string' ? source.phone.trim() : '',
    check_key: typeof source.check_key === 'string' ? source.check_key.trim() : '',
  };
}

export function encryptStateBlob(state, secret) {
  return encryptJsonBlob(normalizeState(state), secret);
}

export function decryptStateBlob(blob, secret) {
  return normalizeState(decryptJsonBlob(blob, secret));
}

export function encryptConfigBlob(config, secret) {
  return encryptJsonBlob(normalizeConfig(config), secret);
}

export function decryptConfigBlob(blob, secret) {
  return normalizeConfig(decryptJsonBlob(blob, secret));
}

export function encodeStateDoc(state, secret) {
  const updatedAt = Date.now() / 1000;
  if (secret) {
    return { _id: STATE_ID, blob: encryptStateBlob(state, secret), updated_at: updatedAt };
  }
  return { _id: STATE_ID, state: normalizeState(state), updated_at: updatedAt };
}

export function decodeStateDoc(doc, secret) {
  if (!doc || typeof doc !== 'object') return normalizeState(null);
  if (typeof doc.blob === 'string' && doc.blob) {
    if (!secret) {
      throw loginNeededError(500, 'not_configured', 'e-Passport check not configured (EPASSPORT_STATE_SECRET is required to read the stored session).');
    }
    try {
      return decryptStateBlob(doc.blob, secret);
    } catch {
      throw loginNeededError(500, 'not_configured', 'e-Passport check not configured (stored session cannot be decrypted; check EPASSPORT_STATE_SECRET, or log in again to replace the session).');
    }
  }
  if (doc.state && typeof doc.state === 'object') return normalizeState(doc.state);
  // Tolerate a bare state object; the next save rewrites the shared shape.
  if (typeof doc.refresh_token === 'string' || typeof doc.access_token === 'string'
    || typeof doc.check_draft_id === 'string' || typeof doc.check_draft_id === 'number') {
    return normalizeState(doc);
  }
  return normalizeState(null);
}

export function encodeConfigDoc(config, secret) {
  const updatedAt = Date.now() / 1000;
  if (secret) {
    return { _id: CONFIG_ID, blob: encryptConfigBlob(config, secret), updated_at: updatedAt };
  }
  return { _id: CONFIG_ID, config: normalizeConfig(config), updated_at: updatedAt };
}

export function decodeConfigDoc(doc, secret) {
  if (!doc || typeof doc !== 'object') return normalizeConfig(null);
  if (typeof doc.blob === 'string' && doc.blob) {
    if (!secret) {
      throw codedError(500, 'not_configured', 'e-Passport check not configured (EPASSPORT_STATE_SECRET is required to read the stored configuration).');
    }
    try {
      return decryptConfigBlob(doc.blob, secret);
    } catch {
      throw codedError(500, 'not_configured', 'e-Passport check not configured (stored configuration cannot be decrypted; check EPASSPORT_STATE_SECRET, or Reset in Admin and save the configuration again).');
    }
  }
  if (doc.config && typeof doc.config === 'object') return normalizeConfig(doc.config);
  // Tolerate a bare config object; the next save rewrites the shared shape.
  if (typeof doc.refresh_token === 'string' || typeof doc.phone === 'string'
    || typeof doc.check_key === 'string') {
    return normalizeConfig(doc);
  }
  return normalizeConfig(null);
}

// Saved portal login credentials: ALWAYS encrypted (never the plain
// shape config/state allow), keyed by EPASSPORT_STATE_SECRET when set,
// else the existing storage-secret fallback chain. Decryption tries
// every secret in the chain so adding a new env secret later does not
// orphan a saved login.
function credentialSecrets(env) {
  const secrets = [];
  const preferred = envString(env, 'EPASSPORT_STATE_SECRET');
  if (preferred) secrets.push(preferred);
  for (const secret of storageSecretsFromEnv(env || {})) {
    if (!secrets.includes(secret)) secrets.push(secret);
  }
  return secrets;
}

function normalizeCredentials(credentials) {
  const source = credentials && typeof credentials === 'object' ? credentials : {};
  return {
    username: typeof source.username === 'string' ? source.username.trim() : '',
    password: typeof source.password === 'string' ? source.password : '',
  };
}

function encodeCredentialsDoc(credentials, env) {
  const secrets = credentialSecrets(env);
  if (!secrets.length) {
    throw codedError(500, 'not_configured',
      'Saved e-Passport login needs an encryption secret (set EPASSPORT_STATE_SECRET, or SESSION_SECRET / APP_PASSWORD).');
  }
  return {
    _id: CREDENTIALS_ID,
    blob: encryptJsonBlob(normalizeCredentials(credentials), secrets[0]),
    updated_at: Date.now() / 1000,
  };
}

function decodeCredentialsDoc(doc, env) {
  if (!doc || typeof doc !== 'object' || typeof doc.blob !== 'string' || !doc.blob) {
    return normalizeCredentials(null);
  }
  for (const secret of credentialSecrets(env)) {
    try {
      return normalizeCredentials(decryptJsonBlob(doc.blob, secret));
    } catch { /* try the next secret in the chain */ }
  }
  throw codedError(500, 'not_configured',
    'Saved e-Passport login cannot be decrypted (check EPASSPORT_STATE_SECRET / storage secret, or remove the saved login and save it again).');
}

function docUpdatedAt(doc) {
  if (!doc || typeof doc !== 'object') return null;
  const value = Number(doc.updated_at);
  return Number.isFinite(value) && value > 0 ? value : null;
}

export function mongoUriFromEnv(env) {
  return sharedMongoUriFromEnv(env || {});
}

// Env fallback values (panel config wins per-field when non-empty).
function envConfig(env) {
  return {
    refresh_token: trimmedEnv(env, 'EPASSPORT_REFRESH_TOKEN'),
    phone: trimmedEnv(env, 'EPASSPORT_PHONE'),
    // Exact value, as before: the env check key is not trimmed.
    check_key: envString(env, 'EPASSPORT_CHECK_KEY'),
  };
}

function effectiveConfig(panelConfig, env) {
  const panel = normalizeConfig(panelConfig);
  const fallback = envConfig(env);
  return {
    refresh_token: panel.refresh_token || fallback.refresh_token,
    phone: panel.phone || fallback.phone,
    check_key: panel.check_key || fallback.check_key,
  };
}

export function resolveMongoDbName(env, uri) {
  return sharedResolveMongoDbName(env || {}, uri || '');
}

// Document store over the epassport_session collection: loadDoc(id),
// saveDoc(id, doc), deleteDoc(id) for the "config" and "active_session"
// documents. Tests may inject any of:
//   options.store / options.collection — an object with loadDoc/saveDoc/
//     deleteDoc (or get/set/delete, or the MongoDB collection shape
//     findOne/replaceOne/deleteOne), covering both documents;
//   options.loadConfig/saveConfig/deleteDocs([ids]) and/or the original
//     options.loadState/saveState — per-document functions.
// When any injection is present the real MongoDB is never touched for a
// missing operation (a missing load reads as no document); with no
// injection the default store is the MongoDB collection.
function resolveDocStore(env, options) {
  const uri = mongoUriFromEnv(env);
  const dbName = resolveMongoDbName(env, uri);
  const injected = options.store || options.collection || null;
  const hasInjection = Boolean(
    injected
    || options.loadConfig || options.saveConfig
    || options.loadState || options.saveState
    || options.deleteDocs || options.deleteDoc
    || options.deleteConfig || options.deleteState,
  );

  async function mongoDocStore() {
    try {
      const store = await getDocStore(STATE_COLLECTION, env, { uri, dbName });
      if (!store) throw new Error('MongoDB is not configured.');
      return store;
    } catch (err) {
      if (err && err.code === 'mongo_unavailable') {
        throw codedError(502, 'upstream_error', 'MongoDB state store is unavailable.');
      }
      throw err;
    }
  }

  async function injectedLoad(id) {
    if (id === CONFIG_ID && options.loadConfig) return options.loadConfig();
    if (id === STATE_ID && options.loadState) return options.loadState();
    if (injected) {
      if (typeof injected.loadDoc === 'function') return injected.loadDoc(id);
      if (typeof injected.load === 'function') return injected.load(id);
      if (typeof injected.getDoc === 'function') return injected.getDoc(id);
      if (typeof injected.findOne === 'function') return injected.findOne({ _id: id });
      if (typeof injected.get === 'function') return injected.get(id);
      if (id === CONFIG_ID && typeof injected.loadConfig === 'function') return injected.loadConfig();
      if (id === STATE_ID && typeof injected.loadState === 'function') return injected.loadState();
    }
    return null;
  }

  async function injectedSave(id, doc) {
    if (id === CONFIG_ID && options.saveConfig) return options.saveConfig(doc);
    if (id === STATE_ID && options.saveState) return options.saveState(doc);
    if (injected) {
      if (typeof injected.saveDoc === 'function') return injected.saveDoc(id, doc);
      if (typeof injected.save === 'function') return injected.save(id, doc);
      if (typeof injected.putDoc === 'function') return injected.putDoc(id, doc);
      if (typeof injected.replaceOne === 'function') {
        return injected.replaceOne({ _id: id }, doc, { upsert: true });
      }
      if (typeof injected.set === 'function') return injected.set(id, doc);
      if (id === CONFIG_ID && typeof injected.saveConfig === 'function') return injected.saveConfig(doc);
      if (id === STATE_ID && typeof injected.saveState === 'function') return injected.saveState(doc);
    }
    throw new Error('e-Passport document store is not writable.');
  }

  async function injectedDelete(id) {
    if (options.deleteDocs) return options.deleteDocs([id]);
    if (typeof options.deleteDoc === 'function') return options.deleteDoc(id);
    if (id === CONFIG_ID && options.deleteConfig) return options.deleteConfig();
    if (id === STATE_ID && options.deleteState) return options.deleteState();
    if (injected) {
      if (typeof injected.deleteDoc === 'function') return injected.deleteDoc(id);
      if (typeof injected.deleteOne === 'function') return injected.deleteOne({ _id: id });
      if (typeof injected.deleteDocs === 'function') return injected.deleteDocs([id]);
      if (typeof injected.delete === 'function') return injected.delete(id);
      if (typeof injected.remove === 'function') return injected.remove(id);
    }
    // No delete was injected (e.g. loadState/saveState only): clearing the
    // state through saveState(null) is the closest available equivalent.
    if (id === STATE_ID && options.saveState) return options.saveState(null);
    return undefined;
  }

  if (!hasInjection) {
    return {
      loadDoc: async (id) => (await mongoDocStore()).loadDoc(id),
      saveDoc: async (id, doc) => (await mongoDocStore()).saveDoc(id, doc),
      deleteDoc: async (id) => (await mongoDocStore()).deleteDoc(id),
      // Fail closed: a real Mongo store without lease support must not
      // silently drop cross-instance protection.
      acquireLease: async (id, owner, ttlMs) => {
        const store = await mongoDocStore();
        if (!store.acquireLease) {
          throw codedError(502, 'upstream_error', 'MongoDB state store lease is unavailable.');
        }
        return store.acquireLease(id, owner, ttlMs);
      },
      releaseLease: async (id, owner) => {
        const store = await mongoDocStore();
        if (store.releaseLease) return store.releaseLease(id, owner);
        return undefined;
      },
      supportsAuxDocs: true,
    };
  }
  return {
    loadDoc: injectedLoad, saveDoc: injectedSave, deleteDoc: injectedDelete,
    acquireLease: injected && injected.acquireLease
      ? (id, owner, ttlMs) => injected.acquireLease(id, owner, ttlMs) : undefined,
    releaseLease: injected && injected.releaseLease
      ? (id, owner) => injected.releaseLease(id, owner) : undefined,
    // Per-document load/saveState-only test stores cannot hold the
    // attempt-marker doc; a store with saveDoc can, and marker
    // failures there fail closed.
    supportsAuxDocs: Boolean(injected && typeof injected.saveDoc === 'function'),
  };
}

// ---------------------------------------------------------------------------
// Portal HTTP helpers (same headers / call sequence as the reference)
// ---------------------------------------------------------------------------
async function readJsonResponse(res) {
  const status = res && Number.isInteger(res.status) ? res.status : 0;
  let body = {};
  if (res && typeof res.text === 'function') {
    const text = await res.text();
    if (text && text.trim()) {
      try {
        body = JSON.parse(text);
      } catch {
        body = { raw: text };
      }
    }
  } else if (res && typeof res.json === 'function') {
    try {
      body = await res.json();
    } catch {
      body = {};
    }
  }
  return { status, body: body && typeof body === 'object' ? body : {} };
}

async function exchangeRefreshToken(fetchImpl, refreshToken) {
  const startedAtS = Date.now() / 1000;
  let res;
  try {
    res = await fetchImpl(`${BASE}/auth/v1/oauth/token`, {
      method: 'POST',
      headers: {
        Authorization: `Basic ${CLIENT}`,
        'Content-Type': 'application/x-www-form-urlencoded',
        Accept: 'application/json, text/plain, */*',
        Origin: BASE,
        Referer: `${BASE}/applications`,
        'User-Agent': USER_AGENT,
      },
      body: new URLSearchParams({
        refresh_token: refreshToken,
        grant_type: 'refresh_token',
      }).toString(),
      signal: AbortSignal.timeout(UPSTREAM_TIMEOUT_MS),
    });
  } catch {
    // Ambiguous: upstream may have rotated before the response was lost.
    throw loginNeededError(
      502,
      'upstream_error',
      'e-Passport token refresh result is uncertain (response lost); the same refresh token will not be retried automatically. Log in again with hCaptcha to refresh the shared session.',
      { ambiguousRefresh: true },
    );
  }
  let status;
  let body;
  try {
    ({ status, body } = await readJsonResponse(res));
  } catch {
    throw loginNeededError(
      502,
      'upstream_error',
      'e-Passport token refresh result is uncertain (response lost); the same refresh token will not be retried automatically. Log in again with hCaptcha to refresh the shared session.',
      { ambiguousRefresh: true },
    );
  }
  const accessToken = typeof body.access_token === 'string' ? body.access_token.trim() : '';
  if (status < 200 || status >= 300 || !accessToken) {
    // 400/401 from the token endpoint means the refresh token itself is
    // dead (rotated elsewhere, revoked, or never valid) — distinct from
    // a portal/network failure, and only a fresh login/seed can fix it.
    if (status === 400 || status === 401) {
      throw loginNeededError(
        502,
        'upstream_error',
        'e-Passport refresh token is no longer valid (it may have rotated elsewhere). '
        + 'Log in again with hCaptcha to refresh the shared session, or save a fresh '
        + 'auth.refreshToken in Admin -> e-Passport NID; after that, do not use the '
        + 'token in the browser or any script, the server owns its rotation.',
      );
    }
    // Only 400/401 above prove the token dead. 403/404/429/5xx/2xx-
    // without-token may mean upstream rotated (or a WAF intervened):
    // ambiguous, never auto-retry the same token.
    const ambiguousRefresh = true;
    throw Object.assign(
      codedError(
        502,
        'upstream_error',
        status ? `e-Passport token refresh failed (HTTP ${status}); the same refresh token will not be retried automatically. Log in again with hCaptcha to refresh the shared session.` : 'e-Passport token refresh failed.',
      ),
      { ambiguousRefresh, loginNeeded: ambiguousRefresh },
    );
  }
  const expiresIn = boundedExpiresIn(body.expires_in);
  return {
    accessToken,
    refreshToken: typeof body.refresh_token === 'string' && body.refresh_token.trim()
      ? body.refresh_token.trim()
      : refreshToken,
    expiresIn,
    accessExpiresAt: startedAtS + expiresIn,
  };
}

async function callPortal(fetchImpl, method, url, token, payload = undefined) {
  const headers = {
    Authorization: `Bearer ${token}`,
    Accept: 'application/json, text/plain, */*',
    Origin: BASE,
    Referer: `${BASE}/applications`,
    'User-Agent': USER_AGENT,
  };
  const init = { method, headers, signal: AbortSignal.timeout(UPSTREAM_TIMEOUT_MS) };
  if (payload !== undefined) {
    headers['Content-Type'] = 'application/json';
    init.body = JSON.stringify(payload);
  }
  try {
    const res = await fetchImpl(url, init);
    return await readJsonResponse(res);
  } catch {
    return { status: 0, body: {} };
  }
}

// A portal 401 means the access token was rejected before its recorded
// expiry (revoked / session rotated elsewhere). It is neither a draft
// problem nor a generic upstream failure: the caller forces one refresh
// exchange and retries the check once. In particular a 401 must never
// fall through to the draft-unusable path and delete the check draft.
function portalAuthError() {
  return Object.assign(
    codedError(502, 'upstream_error', 'e-Passport access token was rejected by the portal (HTTP 401).'),
    { portalAuth: true },
  );
}

function throwIfPortalAuth(status) {
  if (status === 401) throw portalAuthError();
}

// Match a common-data entry by text against data/value/name/country/
// countryName/countryAbbr: exact match first, then substring (reference
// behaviour). A failed lookup is non-fatal and returns null. Successful
// matches are cached in memory (these lists are static): with several
// users queueing on one account, a steady-state check is then just the
// list + save + NID-check calls, no common-data round trips. Keyed by fetch
// implementation so injected test fetches never share entries.
const commonIdCache = new WeakMap();

async function commonId(fetchImpl, token, path, text) {
  let byKey = commonIdCache.get(fetchImpl);
  if (!byKey) {
    byKey = new Map();
    commonIdCache.set(fetchImpl, byKey);
  }
  const cacheKey = `${path}\n${String(text).trim().toLowerCase()}`;
  if (byKey.has(cacheKey)) return byKey.get(cacheKey);
  const { status, body } = await callPortal(fetchImpl, 'GET', `${API}${path}`, token);
  throwIfPortalAuth(status);
  if (status < 200 || status >= 300 || !Array.isArray(body.content)) return null;
  const needle = String(text).trim().toLowerCase();
  const items = [];
  for (const item of body.content) {
    if (!item || typeof item !== 'object') continue;
    const texts = ['data', 'value', 'name', 'country', 'countryName', 'countryAbbr']
      .map((key) => (item[key] === null || item[key] === undefined ? '' : String(item[key])));
    items.push({
      id: item.identifier || item.id,
      value: texts[0] || texts[3],
      abbr: item.countryAbbr ? String(item.countryAbbr) : '',
      texts: texts.map((value) => value.trim().toLowerCase()).filter(Boolean),
    });
  }
  for (const item of items) {
    if (item.texts.includes(needle)) { byKey.set(cacheKey, item); return item; }
  }
  for (const item of items) {
    if (needle && item.texts.some((value) => value.includes(needle))) {
      byKey.set(cacheKey, item);
      return item;
    }
  }
  return null;
}

// Draft list shapes: grouped [{location, registrations:[...]}], a dict
// {registrations:[...]}, or a flat list of drafts. Returns null when the
// content shape is unusable.
export function extractDrafts(content) {
  if (Array.isArray(content)) {
    const drafts = [];
    for (const group of content) {
      if (!group || typeof group !== 'object') continue;
      if (Array.isArray(group.registrations)) drafts.push(...group.registrations);
      else if (group.id !== null && group.id !== undefined) drafts.push(group);
    }
    return drafts;
  }
  if (content && typeof content === 'object') {
    if (Array.isArray(content.registrations)) return content.registrations;
    if (!('registrations' in content)) return [];
    return null;
  }
  return null;
}

function normalizeDraftText(value) {
  return String(value ?? '').trim().replace(/\s+/g, ' ').toLowerCase();
}

// A draft is one of our check drafts only when the list explicitly says
// so: holder name (name/fullName/applicantName) AND status INCOMPLETE.
// A missing status is never enough to delete or adopt a draft — it may
// be a real application — unless it is the stored draft being kept.
function isMatchingCheckDraft(draft) {
  if (!draft || typeof draft !== 'object') return false;
  if (draft.id === null || draft.id === undefined || String(draft.id).trim() === '') {
    return false;
  }
  const name = [draft.name, draft.fullName, draft.applicantName]
    .map(normalizeDraftText)
    .find(Boolean);
  if (name !== normalizeDraftText(HOLDER_NAME)) return false;
  const rawStatus = draft.status && typeof draft.status === 'object'
    ? (draft.status.name ?? draft.status.code ?? draft.status.value)
    : draft.status;
  return normalizeDraftText(rawStatus) === 'incomplete';
}

function oldestMatchingDraft(matching) {
  let oldest = null;
  let oldestAt = Infinity;
  for (const draft of matching) {
    const at = Date.parse(draft.creationDateTime ?? '');
    if (Number.isFinite(at) && at < oldestAt) {
      oldest = draft;
      oldestAt = at;
    }
  }
  return oldest || matching[0];
}

// Reconcile duplicate check drafts before save/check. The stored draft
// is kept whenever it is listed or no matching draft exists; matching
// extras are deleted best-effort (a delete failure, including 404 for
// already-gone, never fails the check — cleanup retries next check).
// If the stored id is missing/not listed and matching drafts exist, the
// oldest is adopted and persisted instead of creating another draft.
// A non-auth list failure proceeds on the stored draft when there is
// one; a list 401 surfaces as portalAuth for the refresh-retry path.
async function reconcileCheckDrafts(fetchImpl, token, draftStore) {
  const storedId = draftStore.id ? String(draftStore.id) : '';
  const list = await callPortal(fetchImpl, 'GET', `${API}/registrations`, token);
  throwIfPortalAuth(list.status);
  if (list.status < 200 || list.status >= 300) {
    if (storedId) return { draftId: storedId, drafts: null };
    throw upstreamFailure('draft list', list.status);
  }
  const drafts = extractDrafts(list.body.content);
  if (drafts === null) {
    if (storedId) return { draftId: storedId, drafts: null };
    throw codedError(502, 'upstream_error', 'e-Passport draft list returned no usable content.');
  }

  const listedIds = new Set();
  const matchingById = new Map();
  for (const draft of drafts) {
    if (!draft || typeof draft !== 'object') continue;
    if (draft.id === null || draft.id === undefined) continue;
    const id = String(draft.id);
    listedIds.add(id);
    if (isMatchingCheckDraft(draft) && !matchingById.has(id)) {
      matchingById.set(id, draft);
    }
  }
  const matching = [...matchingById.values()];

  let keepId = storedId;
  if (matching.length > 0 && (!storedId || !listedIds.has(storedId))) {
    keepId = String(oldestMatchingDraft(matching).id);
    await draftStore.persist(keepId);
  }
  for (const draft of matching) {
    const id = String(draft.id);
    if (id === keepId) continue;
    // Best effort only: result deliberately ignored (404 = already
    // gone; any other failure retries on the next check's reconcile).
    await callPortal(
      fetchImpl, 'DELETE', `${API}/registrations/${encodeURIComponent(id)}`, token,
    );
  }
  return { draftId: keepId, drafts };
}

function upstreamFailure(what, status) {
  return codedError(
    502,
    'upstream_error',
    status ? `e-Passport ${what} failed (HTTP ${status}).` : `e-Passport ${what} failed.`,
  );
}

// Flatten an upstream error body into searchable text (message fields
// only; never logged, only matched against known patterns).
function upstreamErrorText(body) {
  const parts = [];
  const walk = (value, depth) => {
    if (depth > 3 || value === null || value === undefined) return;
    if (typeof value === 'string') { parts.push(value); return; }
    if (Array.isArray(value)) { value.forEach((item) => walk(item, depth + 1)); return; }
    if (typeof value === 'object') {
      for (const key of ['message', 'error', 'detail', 'title', 'description', 'code']) {
        if (key in value) walk(value[key], depth + 1);
      }
    }
  };
  walk(body, 0);
  return parts.join(' ').toLowerCase();
}

const DRAFT_LIMIT_PATTERN = /limit|maximum|max\b|exceed|too many|quota|already have|not allowed to create/;
const DRAFT_UNUSABLE_PATTERN = /not found|does not exist|no such (registration|application|draft)|already (verified|submitted|completed|checked)|(registration|application|draft) (is )?(locked|submitted|completed)|not editable|cannot (be )?(edited|modified|updated)/;

// A save/check failure that PROVES this draft can no longer be reused
// (gone, locked, submitted, or its NID already verified). Only 404/410
// prove that alone; 400/409/422 need proven-gone/locked/submitted text
// (a bare validation error must never delete the sole draft), and
// auth/403/429/5xx/network failures are never draft problems.
function isDraftUnusable(status, body) {
  if (status === 404 || status === 410) return true;
  if ([400, 409, 422].includes(status)) {
    return DRAFT_UNUSABLE_PATTERN.test(upstreamErrorText(body));
  }
  return false;
}

function draftUnusableError(what, status) {
  return Object.assign(upstreamFailure(what, status), { draftUnusable: true });
}

async function buildPersonalPayload(fetchImpl, token, dobIso, phone) {
  const words = HOLDER_NAME.split(' ');
  const payload = {
    applyForMyself: true,
    fullName: HOLDER_NAME,
    givenName: words.slice(0, -1).join(' '),
    surname: words[words.length - 1],
    dob: dobIso,
    placeOfBirth: PERSONAL.placeOfBirth,
  };
  const lookups = [
    ['profession', '/common-data/professions', PERSONAL.profession],
    ['religion', '/common-data/religions', PERSONAL.religion],
    ['citizenshipType', '/common-data/citizenship-types', 'birth'],
    ['nationality', '/common-data/nationalities', 'bangladesh'],
    ['district', '/common-data/districts', PERSONAL.placeOfBirth],
  ];
  // All lookups in parallel (and cached after the first check): queued
  // users wait on this check, so it must not serialize round trips.
  const [gender, country, ...lookupItems] = await Promise.all([
    commonId(fetchImpl, token, '/common-data/genders', PERSONAL.gender),
    commonId(fetchImpl, token, '/common-data/countries/phone-codes/new', 'bangladesh'),
    ...lookups.map(([, path, text]) => commonId(fetchImpl, token, path, text)),
  ]);
  if (gender && gender.id !== null && gender.id !== undefined) {
    payload.gender = gender.id;
    payload.genderId = gender.id;
  }
  lookups.forEach(([field], index) => {
    const item = lookupItems[index];
    if (item && item.id !== null && item.id !== undefined) {
      payload[field] = { id: item.id };
    }
  });
  if (country) {
    payload.country = { id: country.abbr || 'BGD' };
    if (country.id !== null && country.id !== undefined) payload.phoneCode = country.id;
    payload.phoneNumber = normalizePhone(phone);
  }
  return payload;
}

// Save + check on one draft. Throws a draftUnusable-coded error when the
// draft itself is the problem, so the caller may recreate it once.
async function saveAndCheckDraft(fetchImpl, token, draftId, idNumber, dobIso, phone, kind = 'nid') {
  const payload = await buildPersonalPayload(fetchImpl, token, dobIso, phone);
  const saved = await callPortal(
    fetchImpl,
    'PUT',
    `${API}/registrations/${encodeURIComponent(String(draftId))}/personal-information`,
    token,
    payload,
  );
  throwIfPortalAuth(saved.status);
  if (saved.status < 200 || saved.status >= 300) {
    if (isDraftUnusable(saved.status, saved.body)) {
      throw draftUnusableError('personal-information save', saved.status);
    }
    throw upstreamFailure('personal-information save', saved.status);
  }

  const checked = await callPortal(
    fetchImpl,
    'GET',
    `${API}/registrations/${encodeURIComponent(String(draftId))}/${kind === 'brc' ? 'brc' : 'nid'}?${kind === 'brc' ? 'BRC' : 'NID'}=${encodeURIComponent(idNumber)}`,
    token,
  );
  throwIfPortalAuth(checked.status);
  // HTTP success gate: a 403/429/5xx body containing PASSED is not a
  // result. Proven draft-gone still recreates; anything else fails.
  if (checked.status < 200 || checked.status >= 300) {
    if (isDraftUnusable(checked.status, checked.body)) {
      throw draftUnusableError(kind === 'brc' ? 'BRN check' : 'NID check', checked.status);
    }
    throw upstreamFailure(kind === 'brc' ? 'BRN check' : 'NID check', checked.status);
  }
  const content = checked.body.content;
  if (!content || typeof content !== 'object' || Array.isArray(content)
    || content.checkStatus === null || content.checkStatus === undefined
    || String(content.checkStatus).trim() === '') {
    if (isDraftUnusable(checked.status, checked.body)) {
      throw draftUnusableError(kind === 'brc' ? 'BRN check' : 'NID check', checked.status);
    }
    throw upstreamFailure(kind === 'brc' ? 'BRN check' : 'NID check', checked.status);
  }
  const result = {
    status: content.checkStatus,
    fullName: content.fullName ?? null,
    fatherFullName: content.fatherFullName ?? null,
    motherFullName: content.motherFullName ?? null,
    dateOfBirth: content.dateOfBirth ?? null,
    placeOfBirth: content.placeOfBirth ?? null,
    // BRC only: the bookmarklet NID result shape stays byte-identical.
    ...(kind === 'brc' ? { checkType: 'BRC' } : {}),
  };
  const passed = String(content.checkStatus).trim().toUpperCase() === 'PASSED';
  return { status: 200, payload: { ok: passed, result } };
}

// Create the one dedicated check draft and persist its id before use.
// Matching check drafts have already been reconciled by the caller;
// existing non-matching drafts are listed (for limit detection) but
// NEVER deleted or reused: they may be real applications. If the
// account is at its application/draft limit, that is a clear upstream
// error — freeing a slot is the account owner's call in the portal,
// not ours. knownDrafts reuses the reconcile list when available.
async function createCheckDraft(fetchImpl, token, persistDraftId, knownDrafts = null) {
  let drafts = knownDrafts;
  if (drafts === null) {
    const list = await callPortal(fetchImpl, 'GET', `${API}/registrations`, token);
    throwIfPortalAuth(list.status);
    if (list.status < 200 || list.status >= 300) throw upstreamFailure('draft list', list.status);
    drafts = extractDrafts(list.body.content);
    if (drafts === null) {
      throw codedError(502, 'upstream_error', 'e-Passport draft list returned no usable content.');
    }
  }

  const created = await callPortal(fetchImpl, 'POST', `${API}/registrations`, token, {
    registrationType: 'NEW_PASSPORT',
  });
  const rawDraftId = created.body.content && typeof created.body.content === 'object'
    ? created.body.content.id
    : undefined;
  const draftId = (typeof rawDraftId === 'string' || typeof rawDraftId === 'number')
    && String(rawDraftId).trim() !== ''
    ? rawDraftId
    : undefined;
  throwIfPortalAuth(created.status);
  if (created.status < 200 || created.status >= 300 || draftId === undefined) {
    // Ambiguous create (response lost / 5xx / 2xx without id): the
    // draft may exist upstream. Reconcile once and adopt a matching
    // check draft instead of orphaning a slot and creating another.
    if (created.status === 0 || created.status >= 500
      || (created.status >= 200 && created.status < 300)) {
      const relist = await callPortal(fetchImpl, 'GET', `${API}/registrations`, token);
      throwIfPortalAuth(relist.status);
      if (relist.status >= 200 && relist.status < 300) {
        const listed = extractDrafts(relist.body.content) || [];
        const knownIds = new Set((drafts || []).map((draft) => String(draft && draft.id)));
        const matching = listed.filter(
          (draft) => draft && isMatchingCheckDraft(draft)
            && (typeof draft.id === 'string' || typeof draft.id === 'number')
            && String(draft.id).trim() !== ''
            && !knownIds.has(String(draft.id)),
        );
        if (matching.length > 0) {
          const adoptedId = String(oldestMatchingDraft(matching).id);
          await persistDraftId(adoptedId);
          return adoptedId;
        }
      }
    }
    const limitLike = DRAFT_LIMIT_PATTERN.test(upstreamErrorText(created.body))
      || (drafts.length >= 5 && [400, 409, 422].includes(created.status));
    if (limitLike) {
      throw codedError(
        502,
        'upstream_error',
        'e-Passport application limit reached: the portal account already holds '
        + 'the maximum number of applications/drafts, so no check draft could be '
        + 'created. Delete an old application/draft in the e-Passport portal, then retry.',
      );
    }
    throw upstreamFailure('draft create', created.status);
  }

  try {
    await persistDraftId(String(draftId));
  } catch (err) {
    // The id could not be stored; delete the just-created draft rather
    // than leak an application slot nobody can reuse.
    try {
      await callPortal(
        fetchImpl, 'DELETE', `${API}/registrations/${encodeURIComponent(String(draftId))}`, token,
      );
    } catch { /* best effort */ }
    throw err;
  }
  return String(draftId);
}

// One dedicated check draft, reused forever: each check first lists and
// reconciles duplicate matching drafts, then saves + checks on the kept
// draft with no create. Only when that draft has become unusable is it
// (and only it) deleted and replaced, with the check retried once on
// the fresh draft.
async function runPortalCheck(fetchImpl, token, idNumber, dobIso, phone, draftStore, kind = 'nid') {
  const reconciled = await reconcileCheckDrafts(fetchImpl, token, draftStore);
  const storedId = reconciled.draftId;
  if (storedId) {
    try {
      return await saveAndCheckDraft(fetchImpl, token, storedId, idNumber, dobIso, phone, kind);
    } catch (err) {
      if (!err || !err.draftUnusable) throw err;
      // fall through to recreate-once below
    }
    const deleted = await callPortal(
      fetchImpl, 'DELETE', `${API}/registrations/${encodeURIComponent(storedId)}`, token,
    );
    throwIfPortalAuth(deleted.status);
    if ((deleted.status < 200 || deleted.status >= 300) && deleted.status !== 404) {
      throw upstreamFailure('draft delete', deleted.status);
    }
    await draftStore.persist('');
    const draftId = await createCheckDraft(fetchImpl, token, draftStore.persist);
    return saveAndCheckDraft(fetchImpl, token, draftId, idNumber, dobIso, phone, kind);
  }
  const draftId = await createCheckDraft(
    fetchImpl, token, draftStore.persist, reconciled.drafts,
  );
  return saveAndCheckDraft(fetchImpl, token, draftId, idNumber, dobIso, phone, kind);
}

// ---------------------------------------------------------------------------
// Main entry points. Each returns {status, payload} for every expected
// outcome. Checks and admin operations share one FIFO queue: several
// users share the one portal account and its one check draft, so checks
// run strictly in arrival order (fair queueing), and an admin save
// must not interleave with a check rotating the session. The reuse
// path is kept fast (list + save + check) so queue wait stays well
// inside client timeouts. Check jobs are bounded (running + waiting):
// past the bound a check answers a clear 429 busy error at once
// instead of queueing unboundedly behind a stuck portal. Admin and
// token-worker jobs are never bounded.
// options: {fetchImpl, env, checkKey, store/collection,
//           loadConfig, saveConfig, deleteDocs, loadState, saveState}
//   checkKey is the value of the x-epassport-key request header.
//   Store injection is described at resolveDocStore; defaults use MongoDB.
// ---------------------------------------------------------------------------
export const EPASSPORT_MAX_QUEUED_CHECKS = 10;

// FIFO queue with a bound on check jobs. enqueue(task, {bounded})
// returns null when a bounded job would exceed the bound (the
// caller answers busy); unbounded jobs (admin/worker) always run.
export function createBoundedCheckQueue(maxQueued = EPASSPORT_MAX_QUEUED_CHECKS) {
  let tail = Promise.resolve();
  let boundedInFlight = 0;
  return {
    enqueue(task, { bounded = true } = {}) {
      if (bounded && boundedInFlight >= maxQueued) return null;
      if (bounded) boundedInFlight += 1;
      const run = tail.then(task);
      tail = run.catch(() => {});
      if (bounded) {
        run.then(
          () => { boundedInFlight -= 1; },
          () => { boundedInFlight -= 1; },
        );
      }
      return run;
    },
    get boundedInFlight() { return boundedInFlight; },
  };
}

const checkQueue = createBoundedCheckQueue();

// Internal default is unbounded (admin/worker); the check route
// opts into the bound explicitly.
function enqueueCheck(task, options = { bounded: false }) {
  return checkQueue.enqueue(task, options);
}

function checkKeyGate(requiredKey, options) {
  // A valid EPASSPORT_API_KEY was already verified by the server's
  // identity guard; it is sufficient without x-epassport-key.
  if (options.apiKeyAuthorized) return null;
  if (!requiredKey) return null;
  const givenRaw = options.checkKey ?? options.header
    ?? (options.headers ? options.headers['x-epassport-key'] : undefined);
  const given = Array.isArray(givenRaw) ? String(givenRaw[0] ?? '') : String(givenRaw ?? '');
  const expectedBuf = Buffer.from(requiredKey, 'utf8');
  const givenBuf = Buffer.from(given, 'utf8');
  if (givenBuf.length !== expectedBuf.length || !crypto.timingSafeEqual(givenBuf, expectedBuf)) {
    return errorPayload(401, 'unauthorized', 'Missing or invalid x-epassport-key header.');
  }
  return null;
}

async function loadDocOr502(store, id) {
  try {
    return await store.loadDoc(id);
  } catch (err) {
    if (err && err.code && err.status) throw err;
    throw codedError(502, 'upstream_error', 'MongoDB state store is unreachable.');
  }
}

async function storeWriteOr502(write) {
  try {
    return await write();
  } catch (err) {
    if (err && err.code && err.status) throw err;
    throw codedError(502, 'upstream_error', 'MongoDB state store is unreachable.');
  }
}

// ---------------------------------------------------------------------------
// In-memory cache over the MongoDB documents. Loaded lazily on first use
// (cold start), then served from memory: the config entry is reloaded
// after CONFIG_CACHE_TTL_MS, the token-state entry only when the cached
// access token is no longer usable (re-read once before exchanging, so a
// rotation saved by the other project is picked up) or after a failed
// exchange. Writes (token rotation, admin save/reset) update the cache
// immediately. All access happens inside the shared queue above, so no
// locking beyond that serialization is needed.
//
// The cache is keyed by the store identity: in production that is the
// MongoDB URI / database / state secret (one cache for the process); an
// injected test store (or injected load/save functions) gets its own
// cache, so separate stores never see each other's cached values. Env
// fallback values are applied on top of the cached panel config on every
// use, so they are not part of the identity.
// ---------------------------------------------------------------------------
let epassportCache = null;

function cacheIdentity(env, options) {
  const uri = mongoUriFromEnv(env);
  return {
    uri,
    dbName: resolveMongoDbName(env, uri),
    secret: envString(env, 'EPASSPORT_STATE_SECRET'),
    credentialSecrets: credentialSecrets(env).join('\n'),
    injected: options.store || options.collection || null,
    fns: [
      options.loadConfig, options.saveConfig,
      options.loadState, options.saveState,
      options.deleteDocs, options.deleteDoc,
      options.deleteConfig, options.deleteState,
    ],
  };
}

function sameCacheIdentity(a, b) {
  return a.uri === b.uri
    && a.dbName === b.dbName
    && a.secret === b.secret
    && a.credentialSecrets === b.credentialSecrets
    && a.injected === b.injected
    && a.fns.every((fn, index) => fn === b.fns[index]);
}

function getEpassportCache(env, options) {
  const identity = cacheIdentity(env, options);
  if (!epassportCache || !sameCacheIdentity(epassportCache.identity, identity)) {
    epassportCache = {
      identity,
      config: null,
      state: null,
      credentials: null,
      // Background-worker bookkeeping for Admin status; reset whenever
      // the cache identity changes (process restart / different store).
      tokenWorker: {
        lastOkAt: null, lastErrorAt: null, lastError: null, nextAttemptAtMs: 0,
        // Set when a refresh/check failure proves a fresh portal login
        // is needed, cleared by any successful exchange/login/seed.
        loginNeeded: false,
      },
    };
  }
  return epassportCache;
}

function configEntry(panel, updatedAt, error = null) {
  return { panel, updatedAt, error, loadedAtMs: Date.now() };
}

function stateEntry(value, present, updatedAt, error = null) {
  return { value, present, updatedAt, error, loadedAtMs: Date.now() };
}

function emptyConfigEntry() {
  return configEntry(normalizeConfig(null), null);
}

function credentialsEntry(value, present, updatedAt, error = null) {
  return { value, present, updatedAt, error, loadedAtMs: Date.now() };
}

function emptyCredentialsEntry() {
  return credentialsEntry(normalizeCredentials(null), false, null);
}

function emptyStateEntry() {
  return stateEntry(normalizeState(null), false, null);
}

// One MongoDB read of the config document. A transport failure throws
// (502); an undecryptable stored blob is returned as an entry carrying
// the coded error, so callers can cache/report it without losing the
// document timestamp.
async function fetchConfigEntry(store, stateSecret) {
  const doc = await loadDocOr502(store, CONFIG_ID);
  try {
    return configEntry(decodeConfigDoc(doc, stateSecret), docUpdatedAt(doc));
  } catch (err) {
    return configEntry(null, docUpdatedAt(doc), err);
  }
}

async function fetchStateEntry(store, stateSecret) {
  const doc = await loadDocOr502(store, STATE_ID);
  try {
    return stateEntry(decodeStateDoc(doc, stateSecret), Boolean(doc), docUpdatedAt(doc));
  } catch (err) {
    return stateEntry(normalizeState(null), Boolean(doc), docUpdatedAt(doc), err);
  }
}

async function fetchCredentialsEntry(store, env) {
  const doc = await loadDocOr502(store, CREDENTIALS_ID);
  try {
    return credentialsEntry(decodeCredentialsDoc(doc, env), Boolean(doc), docUpdatedAt(doc));
  } catch (err) {
    return credentialsEntry(normalizeCredentials(null), Boolean(doc), docUpdatedAt(doc), err);
  }
}

function configEntryStale(entry) {
  return !entry || Date.now() - entry.loadedAtMs >= CONFIG_CACHE_TTL_MS;
}

// Panel config for a check: from memory within the TTL (zero MongoDB
// calls), reloaded once after it. A reload failure keeps serving the
// previously loaded config (the check-key gate still applies to it, so
// nothing is bypassed) and retries on the next check; only a cold-load
// failure fails the check, exactly as before caching.
async function cachedPanelConfig(cache, store, stateSecret) {
  const entry = cache.config;
  if (entry && !configEntryStale(entry)) {
    if (entry.error) throw entry.error;
    return entry.panel;
  }
  let fresh;
  try {
    fresh = await fetchConfigEntry(store, stateSecret);
  } catch (err) {
    if (entry && !entry.error) return entry.panel;
    throw err;
  }
  if (fresh.error && entry && !entry.error) return entry.panel;
  cache.config = fresh;
  if (fresh.error) throw fresh.error;
  return fresh.panel;
}

function hasUsableAccessToken(state) {
  return Boolean(state && state.access_token
    && Date.now() / 1000 < state.access_expires_at - 60);
}

// Refresh exchange when no usable access token is cached. Exchanges the
// freshest stored refresh token (or the configured seed only when no
// stored refresh token exists — once a rotation is stored the seed is
// consumed and must never be exchanged again), persists the rotated
// state to MongoDB before the access token is used, and updates the
// cache. If an exchange fails, the token state is re-read from MongoDB
// once and retried with whatever is there now (another writer may have
// rotated between our read and the exchange: a fresh access token is
// used as-is, a different refresh token is exchanged). A token that
// already failed is never exchanged twice.
// Cross-instance lease: the in-process FIFO cannot stop a redeploy
// overlap / second replica exchanging the same one-time refresh token.
// Real Mongo stores provide an atomic lease; injected single-process
// test stores may omit it (the FIFO already serializes them).
// In-process reentrancy: every e-Passport operation already runs on
// the one FIFO queue, so a nested lease request from the holder (whole
// check -> exchange / draft persist) is the same critical section, not
// a second instance. Cross-instance exclusion is the Mongo lease.
const heldLeases = new Map();

async function acquireStateLease(store, waitMs = LEASE_WAIT_MS) {
  if (!store.acquireLease) {
    return { leased: false, assertHeld: () => {}, release: async () => {} };
  }
  const held = heldLeases.get(LEASE_ID);
  if (held) {
    held.count += 1;
    let released = false;
    return {
      leased: true,
      assertHeld: held.assertHeld,
      release: async () => {
        if (released) return;
        released = true;
        await held.releaseEntry();
      },
    };
  }
  const owner = crypto.randomUUID();
  const deadline = Date.now() + waitMs;
  for (;;) {
    let acquired;
    try {
      acquired = await store.acquireLease(LEASE_ID, owner, LEASE_TTL_MS);
    } catch (err) {
      if (err && err.code && err.status) throw err;
      throw codedError(502, 'upstream_error', 'MongoDB state store is unreachable.');
    }
    if (acquired) {
      const entry = { count: 1, lost: false, timer: null, assertHeld: null };
      entry.assertHeld = () => {
        if (entry.lost) {
          throw codedError(
            502,
            'upstream_error',
            'e-Passport session lease was lost to another instance; the operation was stopped before writing shared state. Try again shortly.',
          );
        }
      };
      // Renewal (same owner re-acquire extends expiry in Mongo). A
      // failed renewal fences later writes via assertHeld.
      const heldSinceMs = Date.now();
      entry.timer = setInterval(() => {
        // Max-hold cap: a hung holder must not renew forever and
        // permanently block the other instance.
        if (Date.now() - heldSinceMs > LEASE_MAX_HOLD_MS) {
          entry.lost = true;
          clearInterval(entry.timer);
          return;
        }
        store.acquireLease(LEASE_ID, owner, LEASE_TTL_MS)
          .then((renewed) => { if (!renewed) entry.lost = true; })
          .catch(() => { entry.lost = true; });
      }, LEASE_RENEW_MS);
      if (typeof entry.timer.unref === 'function') entry.timer.unref();
      entry.releaseEntry = async () => {
        entry.count -= 1;
        if (entry.count > 0) return;
        clearInterval(entry.timer);
        heldLeases.delete(LEASE_ID);
        try { await store.releaseLease(LEASE_ID, owner); } catch { /* expires */ }
      };
      heldLeases.set(LEASE_ID, entry);
      let released = false;
      return {
        leased: true,
        assertHeld: entry.assertHeld,
        release: async () => {
          if (released) return;
          released = true;
          await entry.releaseEntry();
        },
      };
    }
    if (Date.now() >= deadline) {
      throw codedError(502, 'upstream_error', 'e-Passport token refresh is busy in another instance. Try again shortly.');
    }
    await new Promise((resolve) => { setTimeout(resolve, 250); });
  }
}

async function withStateLease(store, task, waitMs = LEASE_WAIT_MS) {
  const lease = await acquireStateLease(store, waitMs);
  try {
    return await task(lease.leased, lease);
  } finally {
    await lease.release();
  }
}

function refreshHash(token) {
  return crypto.createHash('sha256').update(String(token)).digest('hex');
}

// Attempt-marker doc: {markers: {refreshHash: attempted_at_s}} plus
// legacy {refresh_hash, attempted_at}. Multiple quarantined hashes
// coexist: a new attempt never overwrites another token's quarantine,
// and clearing one hash never deletes another instance's marker.
function markerHashes(doc) {
  const hashes = new Map();
  if (doc && typeof doc === 'object') {
    if (doc.markers && typeof doc.markers === 'object') {
      for (const [hash, at] of Object.entries(doc.markers)) {
        if (hash) hashes.set(hash, Number(at) || 0);
      }
    }
    if (typeof doc.refresh_hash === 'string' && doc.refresh_hash) {
      if (!hashes.has(doc.refresh_hash)) {
        hashes.set(doc.refresh_hash, Number(doc.attempted_at) || 0);
      }
    }
  }
  return hashes;
}

async function readAttemptMarkers(store) {
  try {
    return markerHashes(await loadDocOr502(store, ATTEMPT_ID));
  } catch (err) {
    // Fail closed where the store can hold aux docs: an unreadable
    // quarantine must not become "no quarantine". Per-document test
    // stores without aux docs keep the old no-marker behaviour.
    if (store.supportsAuxDocs) throw err;
    return new Map();
  }
}

async function writeAttemptMarkers(store, hashes) {
  if (hashes.size === 0) {
    await store.deleteDoc(ATTEMPT_ID);
    return;
  }
  const markers = {};
  for (const [hash, at] of hashes) markers[hash] = at;
  const [firstHash, firstAt] = hashes.entries().next().value;
  await store.saveDoc(ATTEMPT_ID, {
    _id: ATTEMPT_ID,
    markers,
    refresh_hash: firstHash,
    attempted_at: firstAt,
  });
}

async function clearAttemptMarker(store, hash) {
  try {
    const hashes = await readAttemptMarkers(store);
    if (!hashes.delete(hash)) return;
    await writeAttemptMarkers(store, hashes);
  } catch { /* quarantine stays; login/seed replacement clears it */ }
}

async function exchangeForAccessToken({
  fetchImpl, store, stateSecret, cache, storedRefreshToken, seedRefreshToken,
  forceExchange = false, alreadyLeased = null, heldLease = null, visitedRefreshHashes = new Set(),
}) {
  const run = async (leased, lease = { assertHeld: () => {} }) => {
    // Fresh read inside a real cross-instance lease: another instance
    // may have rotated while this job waited in either queue. Without
    // a lease the in-process FIFO + caller re-read already serialize.
    let fresh = cache.state;
    const preLeaseAccess = cache.state && cache.state.value.access_token;
    if (leased) {
      fresh = await fetchStateEntry(store, stateSecret);
      if (fresh.error) throw fresh.error;
      if (!cache.pendingStatePersist) cache.state = fresh;
    }
    if ((!forceExchange
      || (leased && cache.state.value.access_token !== preLeaseAccess))
      && hasUsableAccessToken(cache.state.value)) {
      if (cache.pendingStatePersist) {
        // Retry the outstanding persist before using the token; a
        // newer stored rotation (different refresh token) wins and
        // the pending copy is dropped instead of overwriting it.
        if (leased && fresh && fresh.present && !fresh.error
          && fresh.value.refresh_token
          && fresh.value.refresh_token !== cache.state.value.refresh_token
          && hasUsableAccessToken(fresh.value)) {
          cache.state = fresh;
          cache.pendingStatePersist = false;
          return fresh.value.access_token;
        }
        lease.assertHeld();
        const doc = encodeStateDoc(cache.state.value, stateSecret);
        await storeWriteOr502(() => store.saveDoc(STATE_ID, doc));
        cache.pendingStatePersist = false;
      }
      return cache.state.value.access_token;
    }
    const firstCandidate = cache.state.value.refresh_token
      || storedRefreshToken || seedRefreshToken;
    if (!firstCandidate) {
      if (cache.tokenWorker) cache.tokenWorker.loginNeeded = true;
      throw loginNeededError(
        500,
        'not_configured',
        'e-Passport check not configured (no stored session and no refresh token configured).',
      );
    }
    // Quarantine: a previous attempt with this exact token may have
    // rotated upstream before its response/persist was lost. Retrying
    // it can revoke the grant, so require a fresh portal login.
    const candidateHash = refreshHash(firstCandidate);
    if (visitedRefreshHashes.has(candidateHash)) {
      throw loginNeededError(
        502,
        'upstream_error',
        'e-Passport token refresh already failed for this token in this attempt; '
        + 'it will not be exchanged again. Log in again with hCaptcha to refresh the shared session.',
      );
    }
    const markers = await readAttemptMarkers(store);
    if (markers.has(candidateHash)) {
      if (cache.tokenWorker) cache.tokenWorker.loginNeeded = true;
      throw loginNeededError(
        502,
        'upstream_error',
        'e-Passport token refresh result is uncertain from a previous attempt; '
        + 'the same refresh token will not be retried automatically. '
        + 'Log in again with hCaptcha to refresh the shared session.',
      );
    }
    // Marker first: if this process dies after upstream rotation but
    // before persisting, the next instance quarantines instead of reuse.
    markers.set(candidateHash, Date.now() / 1000);
    try {
      lease.assertHeld();
      await writeAttemptMarkers(store, markers);
    } catch (err) {
      if (err && err.code && err.status) throw err;
      // Injected per-document test stores may not accept extra docs;
      // the real Mongo store does. Where aux docs are supported a
      // marker write failure aborts before exchanging, so no
      // rotation can be lost unquarantined.
      if (store.supportsAuxDocs || !/not writable/i.test(String(err && err.message))) {
        throw codedError(502, 'upstream_error', 'MongoDB state store is unreachable.');
      }
    }
    let exchanged;
    try {
      exchanged = await exchangeRefreshToken(fetchImpl, firstCandidate);
    } catch (err) {
      if (cache.tokenWorker) {
        cache.tokenWorker.lastErrorAt = Date.now() / 1000;
        cache.tokenWorker.lastError = err.message;
        if (err.loginNeeded) cache.tokenWorker.loginNeeded = true;
      }
      if (!err.ambiguousRefresh) {
        // Definitive rejection (400/401): token is dead, its marker
        // is moot; other quarantined hashes stay.
        await clearAttemptMarker(store, candidateHash);
        // Another writer may have rotated meanwhile: one fallback with
        // the freshest stored state, never the failed token again.
        const reread = await fetchStateEntry(store, stateSecret).catch(() => null);
        if (reread && !reread.error && !cache.pendingStatePersist) {
          cache.state = reread;
          if (hasUsableAccessToken(reread.value)) {
            if (cache.tokenWorker) cache.tokenWorker.loginNeeded = false;
            return reread.value.access_token;
          }
          if (reread.value.refresh_token
            && reread.value.refresh_token !== firstCandidate
            && visitedRefreshHashes.size < 1) {
            return exchangeForAccessToken({
              fetchImpl, store, stateSecret, cache,
              storedRefreshToken: reread.value.refresh_token,
              seedRefreshToken: '',
              alreadyLeased: leased,
              heldLease: lease,
              visitedRefreshHashes: new Set([...visitedRefreshHashes, candidateHash]),
            });
          }
        }
      }
      throw err;
    }
    const nextState = {
      refresh_token: exchanged.refreshToken,
      access_token: exchanged.accessToken,
      access_expires_at: exchanged.accessExpiresAt,
      check_draft_id: (cache.state && cache.state.value.check_draft_id)
        || (fresh && fresh.value.check_draft_id) || '',
    };
    cache.state = stateEntry(nextState, true, Date.now() / 1000);
    const doc = encodeStateDoc(nextState, stateSecret);
    try {
      lease.assertHeld();
      await storeWriteOr502(() => store.saveDoc(STATE_ID, doc));
      cache.pendingStatePersist = false;
    } catch (err) {
      // Retain rotated tokens in memory; next call retries only the
      // persist, never exchanges the old token again.
      cache.pendingStatePersist = true;
      throw err;
    }
    await clearAttemptMarker(store, candidateHash);
    if (cache.tokenWorker) {
      cache.tokenWorker.lastOkAt = Date.now() / 1000;
      cache.tokenWorker.lastErrorAt = null;
      cache.tokenWorker.lastError = null;
      cache.tokenWorker.nextAttemptAtMs = 0;
      cache.tokenWorker.loginNeeded = false;
    }
    return exchanged.accessToken;
  };
  return alreadyLeased === null
    ? withStateLease(store, run)
    : run(alreadyLeased, heldLease || { assertHeld: () => {} });
}

// kind 'nid' is the bookmarklet contract (POST /api/nid/epassport);
// kind 'brc' is POST /api/brn/epassport. Same queue, draft, session
// and personal-information save; only the input field, validation
// and the final check call differ.
async function epassportCheck(body, options, kind) {
  const parseInput = kind === 'brc' ? parseEpassportBrnInput : parseEpassportInput;
  const env = options.env || process.env;
  const fetchImpl = options.fetchImpl || fetch;
  const mongoUri = mongoUriFromEnv(env);

  // Without MongoDB there is nowhere to read panel config from or persist
  // the rotated session: env-only, gate with the env key first, then the
  // same not_configured outcome as before.
  if (!mongoUri) {
    const gate = checkKeyGate(envString(env, 'EPASSPORT_CHECK_KEY'), options);
    if (gate) return gate;
    try {
      parseInput(body);
    } catch (err) {
      return errorPayload(err.status || 400, err.code || 'bad_request', err.message);
    }
    const phone = trimmedEnv(env, 'EPASSPORT_PHONE');
    const missing = ['MONGODB_URI (or Railway MONGO_URL)'];
    if (!phone || !normalizePhone(phone)) missing.push('EPASSPORT_PHONE');
    return errorPayload(
      500,
      'not_configured',
      `e-Passport check not configured (${missing.join(', ')}).`,
    );
  }

  const stateSecret = envString(env, 'EPASSPORT_STATE_SECRET');
  const store = resolveDocStore(env, options);

  // Serialized, and the cache is only touched inside the queue, so an
  // admin save cannot land between reading the config and using the
  // session. Bounded: past EPASSPORT_MAX_QUEUED_CHECKS running+waiting
  // checks, answer busy at once instead of queueing without limit.
  const queued = enqueueCheck(async () => {
    let checkLease = null;
    try {
      const cache = getEpassportCache(env, options);
      // Panel config first (from memory within its TTL, reloaded once
      // after it): the check-key gate uses the effective key, so a
      // cold-load config failure must fail the check (502, or 500 when
      // the stored blob cannot be decrypted) rather than bypass a
      // possible panel check key. A previously loaded cached config is
      // fine to gate on.
      const panelConfig = await cachedPanelConfig(cache, store, stateSecret);
      const effective = effectiveConfig(panelConfig, env);

      const gate = checkKeyGate(effective.check_key, options);
      if (gate) return gate;

      let input;
      try {
        input = parseInput(body);
      } catch (err) {
        return errorPayload(err.status || 400, err.code || 'bad_request', err.message);
      }

      const phone = effective.phone;
      if (!phone || !normalizePhone(phone)) {
        return errorPayload(
          500,
          'not_configured',
          'e-Passport check not configured (EPASSPORT_PHONE).',
        );
      }
      const seedRefreshToken = effective.refresh_token;
      // Whole-check cross-instance lease: token exchange, draft
      // reconcile/create/delete and the check itself are one critical
      // section, so a redeploy overlap cannot interleave draft/session
      // work. Nested exchange/draft-persist leases reenter this hold.
      checkLease = await acquireStateLease(store, LEASE_WAIT_LONG_MS);

      // Token state: cold-loaded once, then served from memory. A
      // still-valid cached access token means this check makes zero
      // MongoDB calls.
      let stateJustLoaded = false;
      if (!cache.state) {
        cache.state = await fetchStateEntry(store, stateSecret);
        stateJustLoaded = true;
        if (cache.state.error) throw cache.state.error;
      }

      let accessToken = '';
      if (hasUsableAccessToken(cache.state.value) && !cache.pendingStatePersist) {
        accessToken = cache.state.value.access_token;
      } else {
        // Refresh needed. Unless the state was just cold-loaded above,
        // re-read it from MongoDB once first: the other project may
        // have rotated and saved a fresh access token, which is then
        // used with no exchange at all.
        if (!stateJustLoaded && !cache.pendingStatePersist) {
          cache.state = await fetchStateEntry(store, stateSecret);
          if (cache.state.error) throw cache.state.error;
        }
        if (hasUsableAccessToken(cache.state.value) && !cache.pendingStatePersist) {
          accessToken = cache.state.value.access_token;
        } else {
          // Pending persist: exchangeForAccessToken retries only the
          // persist before the token is used, never re-exchanges.
          accessToken = await exchangeForAccessToken({
            fetchImpl,
            store,
            stateSecret,
            cache,
            storedRefreshToken: cache.state.value.refresh_token,
            seedRefreshToken,
          });
        }
      }

      // The dedicated check draft id rides in the same state document;
      // persisting it is the only MongoDB write a first/adopted/recreated
      // draft needs, steady-state reuse writes nothing.
      const draftStore = {
        id: cache.state.value.check_draft_id || '',
        persist: async (id) => {
          await withStateLease(store, async (leased, lease) => {
            // Merge onto freshest state so a rotation by another
            // instance is never overwritten with stale tokens.
            let base = cache.state.value;
            if (leased && !cache.pendingStatePersist) {
              const fresh = await fetchStateEntry(store, stateSecret);
              if (!fresh.error && fresh.present) base = fresh.value;
            }
            const nextState = { ...base, check_draft_id: id };
            const doc = encodeStateDoc(nextState, stateSecret);
            lease.assertHeld();
            await storeWriteOr502(() => store.saveDoc(STATE_ID, doc));
            cache.state = stateEntry(nextState, true, docUpdatedAt(doc));
            cache.pendingStatePersist = false;
          });
          draftStore.id = id;
        },
      };
      try {
        return await runPortalCheck(
          fetchImpl, accessToken, input.nid || input.brn, input.dob, phone, draftStore, kind,
        );
      } catch (err) {
        if (!err || !err.portalAuth) throw err;
        // Access token rejected before its recorded expiry: re-read the
        // stored state once (another writer may already have rotated),
        // otherwise force one refresh exchange — rotation persisted
        // before use — and retry the check exactly once.
        // Never discard a pending unpersisted rotation on reload:
        // it is the newest session; force-exchange its refresh token.
        if (!cache.pendingStatePersist) {
          cache.state = await fetchStateEntry(store, stateSecret);
          if (cache.state.error) throw cache.state.error;
        }
        let retryToken = '';
        if (!cache.pendingStatePersist
          && hasUsableAccessToken(cache.state.value)
          && cache.state.value.access_token !== accessToken) {
          retryToken = cache.state.value.access_token;
        } else {
          retryToken = await exchangeForAccessToken({
            fetchImpl,
            store,
            stateSecret,
            cache,
            storedRefreshToken: cache.state.value.refresh_token,
            seedRefreshToken,
            forceExchange: true,
          });
        }
        // The first attempt may have created/deleted the check draft;
        // the persisted id in the freshest state is the truth.
        draftStore.id = cache.state.value.check_draft_id || draftStore.id;
        try {
          return await runPortalCheck(
            fetchImpl, retryToken, input.nid || input.brn, input.dob, phone, draftStore, kind,
          );
        } catch (retryErr) {
          if (retryErr && retryErr.portalAuth) {
            if (cache.tokenWorker) cache.tokenWorker.loginNeeded = true;
            throw loginNeededError(
              502,
              'upstream_error',
              'e-Passport access token was rejected again after a token refresh. '
              + 'Log in again with hCaptcha to refresh the shared session, or save '
              + 'a fresh auth.refreshToken in Admin -> e-Passport NID.',
            );
          }
          throw retryErr;
        }
      }
    } catch (err) {
      if (err && Number.isInteger(err.status) && err.code) {
        const result = errorPayload(err.status, err.code, err.message);
        // Only failures a fresh login can fix carry the panel-login
        // signal; the sitekey is public, no session detail is exposed.
        if (err.loginNeeded) {
          result.payload.login_needed = true;
          result.payload.sitekey = EPASSPORT_HCAPTCHA_SITEKEY;
        }
        return result;
      }
      return errorPayload(502, 'upstream_error', 'e-Passport check failed.');
    } finally {
      if (checkLease) await checkLease.release();
    }
  }, { bounded: true });
  if (!queued) {
    return {
      status: 429,
      payload: {
        ok: false,
        error: 'e-Passport check queue is busy. Try again in a few seconds.',
        code: 'busy',
        retry_after: 5,
      },
    };
  }
  return queued;
}

export async function epassportNidCheck(body, options = {}) {
  return epassportCheck(body, options, 'nid');
}

export async function epassportBrnCheck(body, options = {}) {
  return epassportCheck(body, options, 'brc');
}

// ---------------------------------------------------------------------------
// Background token worker (in-process; no separate Railway cron service).
// Ticks every minute and refreshes the access token when it has at most
// TOKEN_REFRESH_LEAD_MS left (or is missing while a refresh token is
// configured), so the portal session stays alive between checks. Each
// tick runs on the same FIFO queue as checks and admin operations —
// single-flight with them, never a double rotation — and the rotated
// refresh token is persisted to MongoDB before the new access token is
// used (exchangeForAccessToken). Failures are logged without token
// values and backed off for TOKEN_WORKER_FAILURE_BACKOFF_MS; Admin
// status reports last/next refresh. The timer is unref'd so it never
// keeps the process alive on shutdown.
// ---------------------------------------------------------------------------
let tokenWorkerTimer = null;

export async function epassportTokenWorkerTick(options = {}) {
  const env = options.env || process.env;
  const fetchImpl = options.fetchImpl || fetch;
  if (!mongoUriFromEnv(env)) return { refreshed: false, skipped: 'not_configured' };
  const stateSecret = envString(env, 'EPASSPORT_STATE_SECRET');
  const store = resolveDocStore(env, options);
  return enqueueCheck(async () => {
    const cache = getEpassportCache(env, options);
    try {
      const panelConfig = await cachedPanelConfig(cache, store, stateSecret);
      const effective = effectiveConfig(panelConfig, env);
      let stateJustLoaded = false;
      if (!cache.state) {
        cache.state = await fetchStateEntry(store, stateSecret);
        stateJustLoaded = true;
        if (cache.state.error) throw cache.state.error;
      }
      const dueAtMs = (state) => (state.access_token && state.access_expires_at > 0
        ? state.access_expires_at * 1000 - TOKEN_REFRESH_LEAD_MS
        : 0);
      if (!cache.pendingStatePersist && Date.now() < dueAtMs(cache.state.value)) {
        return { refreshed: false, next_refresh_at: dueAtMs(cache.state.value) / 1000 };
      }
      if (!cache.pendingStatePersist && cache.tokenWorker && cache.tokenWorker.nextAttemptAtMs > Date.now()) {
        return {
          refreshed: false,
          backoff: true,
          next_refresh_at: cache.tokenWorker.nextAttemptAtMs / 1000,
        };
      }
      if (!cache.state.value.refresh_token && !effective.refresh_token) {
        return { refreshed: false, skipped: 'no_refresh_token' };
      }
      // Due: re-read the stored state once before exchanging (unless it
      // was just cold-loaded), in case another writer rotated meanwhile.
      if (!stateJustLoaded && !cache.pendingStatePersist) {
        cache.state = await fetchStateEntry(store, stateSecret);
        if (cache.state.error) throw cache.state.error;
        if (Date.now() < dueAtMs(cache.state.value)) {
          return { refreshed: false, next_refresh_at: dueAtMs(cache.state.value) / 1000 };
        }
      }
      await exchangeForAccessToken({
        fetchImpl,
        store,
        stateSecret,
        cache,
        storedRefreshToken: cache.state.value.refresh_token,
        seedRefreshToken: effective.refresh_token,
        forceExchange: !cache.pendingStatePersist,
      });
      return {
        refreshed: true,
        access_expires_at: cache.state.value.access_expires_at,
        next_refresh_at: dueAtMs(cache.state.value) / 1000,
      };
    } catch (err) {
      if (cache.tokenWorker) {
        cache.tokenWorker.lastErrorAt = Date.now() / 1000;
        cache.tokenWorker.lastError = err && err.message ? err.message : 'token refresh failed';
        cache.tokenWorker.nextAttemptAtMs = Date.now() + TOKEN_WORKER_FAILURE_BACKOFF_MS;
        if (err && err.loginNeeded) cache.tokenWorker.loginNeeded = true;
      }
      console.error(
        '[epassport] background token refresh failed:',
        err && err.message ? err.message : 'unknown error',
      );
      return { refreshed: false, error: err && err.message ? err.message : 'token refresh failed' };
    }
  });
}

export function startEpassportTokenWorker(options = {}) {
  if (tokenWorkerTimer) return tokenWorkerTimer;
  const intervalMs = options.intervalMs > 0 ? options.intervalMs : TOKEN_WORKER_INTERVAL_MS;
  const tick = () => {
    epassportTokenWorkerTick(options).catch((err) => {
      console.error(
        '[epassport] background token refresh failed:',
        err && err.message ? err.message : 'unknown error',
      );
    });
  };
  tokenWorkerTimer = setInterval(tick, intervalMs);
  if (typeof tokenWorkerTimer.unref === 'function') tokenWorkerTimer.unref();
  tick();
  return tokenWorkerTimer;
}

export function stopEpassportTokenWorker() {
  if (tokenWorkerTimer) clearInterval(tokenWorkerTimer);
  tokenWorkerTimer = null;
}

// ---------------------------------------------------------------------------
// Admin-panel configuration. Status never contains secret values: only
// presence flags, sources, the effective phone and timestamps.
// ---------------------------------------------------------------------------
// Reload config/state/credentials into the cache once past the config
// TTL (cold start included). Returns true on a MongoDB transport
// failure; previously loaded values are kept then, a cold-load failure
// leaves the cache empty. Callers run inside the shared queue.
async function refreshStatusCache(cache, store, env, stateSecret) {
  const configStale = configEntryStale(cache.config);
  const stateStale = !cache.state || configStale;
  let transportFailed = false;
  // Credentials too: a check primes config/state without ever loading
  // them, and status must not report credentials_saved from a null entry.
  if (configStale || stateStale || !cache.credentials) {
    const hadCache = Boolean(cache.config || cache.state);
    let freshConfig = null;
    let freshState = null;
    let freshCredentials = null;
    if (configStale) {
      try {
        freshConfig = await fetchConfigEntry(store, stateSecret);
      } catch {
        transportFailed = true;
      }
    }
    if (stateStale) {
      try {
        freshState = await fetchStateEntry(store, stateSecret);
      } catch {
        transportFailed = true;
      }
    }
    if (configStale || !cache.credentials) {
      try {
        freshCredentials = await fetchCredentialsEntry(store, env);
      } catch {
        transportFailed = true;
      }
    }
    if (!transportFailed || hadCache) {
      if (freshConfig) cache.config = freshConfig;
      // A pending unpersisted rotation is newer than the stored doc;
      // a status reload must never discard it.
      if (freshState && !cache.pendingStatePersist) cache.state = freshState;
      if (freshCredentials) cache.credentials = freshCredentials;
    }
  }
  return transportFailed;
}

async function buildAdminStatus(env, options) {
  const mongoUri = mongoUriFromEnv(env);
  const stateSecret = envString(env, 'EPASSPORT_STATE_SECRET');
  const fallback = envConfig(env);
  let panelConfig = normalizeConfig(null);
  let state = normalizeState(null);
  let configUpdatedAt = null;
  let statePresent = false;
  let stateUpdatedAt = null;
  let savedLogin = normalizeCredentials(null);
  let savedLoginPresent = false;
  let savedLoginUpdatedAt = null;
  let savedLoginError = null;
  let mongoReachable = null;
  let error = null;
  let tokenWorker = null;

  if (mongoUri) {
    // Served from the in-memory cache within the config TTL; after it
    // (or on cold start) both documents are reloaded once. A reload
    // transport failure reports unreachable but keeps showing the
    // previously loaded values; a cold-load failure shows env fallback
    // only, as before caching.
    const cache = getEpassportCache(env, options);
    tokenWorker = cache.tokenWorker || null;
    const store = resolveDocStore(env, options);
    const transportFailed = await refreshStatusCache(cache, store, env, stateSecret);
    mongoReachable = !transportFailed;
    if (transportFailed) {
      error = 'MongoDB state store is unreachable.';
    }
    if (cache.config) {
      if (cache.config.panel) panelConfig = cache.config.panel;
      configUpdatedAt = cache.config.updatedAt;
      if (!error && cache.config.error) error = cache.config.error.message;
    }
    if (cache.state) {
      state = cache.state.value;
      statePresent = cache.state.present;
      stateUpdatedAt = cache.state.updatedAt;
      if (!error && cache.state.error) error = cache.state.error.message;
    }
    if (cache.credentials) {
      savedLogin = cache.credentials.value;
      savedLoginPresent = cache.credentials.present;
      savedLoginUpdatedAt = cache.credentials.updatedAt;
      if (cache.credentials.error) savedLoginError = cache.credentials.error.message;
    }
    if (transportFailed && !cache.config && !cache.state) {
      panelConfig = normalizeConfig(null);
      state = normalizeState(null);
      configUpdatedAt = null;
      statePresent = false;
      stateUpdatedAt = null;
    }
  }

  const phone = panelConfig.phone || fallback.phone;
  const phoneSource = panelConfig.phone ? 'panel' : fallback.phone ? 'env' : null;
  const refreshTokenSource = panelConfig.refresh_token ? 'panel'
    : fallback.refresh_token ? 'env'
    : state.refresh_token ? 'state'
    : null;
  const checkKeySource = panelConfig.check_key ? 'panel'
    : fallback.check_key ? 'env'
    : null;
  const hasUsableAccess = hasUsableAccessToken(state);
  const configured = Boolean(
    mongoUri
    && mongoReachable
    && !error
    && phone
    && normalizePhone(phone)
    && (refreshTokenSource || hasUsableAccess),
  );

  const nowSeconds = Date.now() / 1000;
  let nextTokenRefreshAt = null;
  if (refreshTokenSource || state.refresh_token) {
    nextTokenRefreshAt = state.access_token && state.access_expires_at > 0
      ? Math.max(state.access_expires_at - TOKEN_REFRESH_LEAD_MS / 1000, nowSeconds)
      : nowSeconds;
    if (tokenWorker && tokenWorker.nextAttemptAtMs > Date.now()) {
      nextTokenRefreshAt = Math.max(nextTokenRefreshAt, tokenWorker.nextAttemptAtMs / 1000);
    }
  }
  const payload = {
    ok: true,
    configured,
    mongo_configured: Boolean(mongoUri),
    mongo_reachable: mongoReachable,
    encryption_on: Boolean(stateSecret),
    has_refresh_token: Boolean(refreshTokenSource),
    refresh_token_source: refreshTokenSource,
    phone: phone || '',
    phone_source: phoneSource,
    has_check_key: Boolean(checkKeySource),
    check_key_source: checkKeySource,
    token_state_present: statePresent,
    has_check_draft: Boolean(state.check_draft_id),
    token_state_updated_at: stateUpdatedAt,
    access_expires_at: state.access_expires_at > 0 ? state.access_expires_at : null,
    last_token_refresh_ok_at: tokenWorker ? tokenWorker.lastOkAt : null,
    last_token_refresh_error_at: tokenWorker ? tokenWorker.lastErrorAt : null,
    last_token_refresh_error: tokenWorker ? tokenWorker.lastError : null,
    next_token_refresh_at: nextTokenRefreshAt,
    config_updated_at: configUpdatedAt,
    // Saved portal login: presence + username for prefill only; the
    // password is never returned to the browser.
    has_saved_login: Boolean(savedLoginPresent && savedLogin.username && savedLogin.password),
    saved_login_username: savedLogin.username || '',
    saved_login_updated_at: savedLoginUpdatedAt,
    saved_login_encryption_available: credentialSecrets(env).length > 0,
  };
  if (savedLoginError) payload.saved_login_error = savedLoginError;
  if (error) payload.error = error;
  return { status: 200, payload };
}

export async function epassportAdminStatus(options = {}) {
  const env = options.env || process.env;
  return enqueueCheck(() => buildAdminStatus(env, options));
}

// ---------------------------------------------------------------------------
// Panel session status (authorized panel device / Admin session route).
// Minimal disclosure: only whether a fresh hCaptcha login is needed,
// the public sitekey to render it with, whether saved credentials exist
// for that login, and whether the check is configured. No username,
// phone, check key, draft id or token detail ever leaves here.
// login_needed means the shared session cannot be used or refreshed
// as-is: no usable access token and (no refresh token/seed, a refresh
// failure already proved the token dead/uncertain, or the stored
// session is undecryptable and a login would replace it). An expired
// access token with a refresh token is NOT login_needed — the check /
// worker refreshes it. This never calls the portal: a refresh token
// that died elsewhere is only proven by the next check/worker tick,
// whose failure then carries login_needed and flips this status.
// ---------------------------------------------------------------------------
function panelSessionPayload(fields) {
  return {
    ok: fields.ok,
    ...(fields.error ? { error: fields.error } : {}),
    ...(fields.code ? { code: fields.code } : {}),
    configured: Boolean(fields.configured),
    login_needed: Boolean(fields.loginNeeded),
    sitekey: EPASSPORT_HCAPTCHA_SITEKEY,
    credentials_saved: Boolean(fields.credentialsSaved),
    verification_required: Boolean(fields.verificationRequired),
  };
}

export async function epassportPanelSession(options = {}) {
  const env = options.env || process.env;
  if (!mongoUriFromEnv(env)) {
    return {
      status: 500,
      payload: panelSessionPayload({
        ok: false,
        error: 'e-Passport check is not configured. Ask Admin to configure it.',
        code: 'not_configured',
      }),
    };
  }
  const stateSecret = envString(env, 'EPASSPORT_STATE_SECRET');
  const store = resolveDocStore(env, options);
  return enqueueCheck(async () => {
    const cache = getEpassportCache(env, options);
    const transportFailed = await refreshStatusCache(cache, store, env, stateSecret);
    const credentials = cache.credentials;
    const credentialsSaved = Boolean(
      credentials && !credentials.error && credentials.present
      && credentials.value.username && credentials.value.password,
    );
    if (transportFailed) {
      // Status would be stale and a login could not be stored either:
      // do not prompt for a captcha that cannot succeed.
      return {
        status: 502,
        payload: panelSessionPayload({
          ok: false,
          error: 'e-Passport session store is unreachable. Try again shortly.',
          code: 'upstream_error',
          credentialsSaved,
        }),
      };
    }
    if (cache.config && cache.config.error) {
      // A login cannot preserve an undecryptable panel config; Admin
      // must fix the secret/config first.
      return {
        status: 500,
        payload: panelSessionPayload({
          ok: false,
          error: 'e-Passport check is not configured. Ask Admin to configure it.',
          code: 'not_configured',
          credentialsSaved,
        }),
      };
    }
    const panelConfig = cache.config && cache.config.panel
      ? cache.config.panel : normalizeConfig(null);
    const effective = effectiveConfig(panelConfig, env);
    const state = cache.state ? cache.state.value : normalizeState(null);
    const stateError = Boolean(cache.state && cache.state.error);
    const usable = !stateError && hasUsableAccessToken(state);
    const hasRefresh = !stateError && Boolean(state.refresh_token || effective.refresh_token);
    const knownDead = Boolean(cache.tokenWorker && cache.tokenWorker.loginNeeded);
    const loginNeeded = !usable && (stateError || !hasRefresh || knownDead);
    const configured = Boolean(
      effective.phone && normalizePhone(effective.phone)
      && (usable || hasRefresh) && !loginNeeded,
    );
    return {
      status: 200,
      payload: panelSessionPayload({
        ok: true,
        // Exact branch for the panel: a login is needed but cannot be
        // run until Admin saves credentials.
        code: loginNeeded && !credentialsSaved ? 'credentials_not_saved' : null,
        configured,
        loginNeeded,
        credentialsSaved,
      }),
    };
  });
}

function badAdminRequest(message) {
  return errorPayload(400, 'bad_request', message);
}

// Validates a save body into {updates} where each present field is the new
// value ('' clears) and omitted fields are absent. Returns {error} with a
// {status, payload} result on invalid input. Nothing is mutated here, so
// an invalid field rejects the whole save.
function parseAdminSaveBody(body) {
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    return { error: badAdminRequest('Request body must be a JSON object.') };
  }
  const updates = {};
  for (const field of ['refresh_token', 'phone', 'check_key']) {
    if (!Object.prototype.hasOwnProperty.call(body, field)) continue;
    const value = body[field];
    if (value === null || value === '') {
      updates[field] = '';
      continue;
    }
    if (typeof value !== 'string') {
      return { error: badAdminRequest(`${field} must be a string.`) };
    }
    if (field === 'refresh_token') {
      const unquoted = value.replace(/^(['"])(.*)\1$/, '$2');
      if (/\s/.test(unquoted) || unquoted.length < 8) {
        return {
          error: badAdminRequest('refresh_token must be at least 8 characters with no whitespace.'),
        };
      }
      updates[field] = unquoted;
    } else if (field === 'phone') {
      const trimmed = value.trim();
      if (!trimmed) {
        updates[field] = '';
        continue;
      }
      if (!/^\+?[\d\s\-()]+$/.test(trimmed)) {
        return { error: badAdminRequest('phone must contain digits only (with optional +880 prefix).') };
      }
      const normalized = normalizePhone(trimmed);
      if (!normalized.startsWith('880') || normalized.length < 10 || normalized.length > 15) {
        return { error: badAdminRequest('phone must be a Bangladeshi number (880…).') };
      }
      updates[field] = normalized;
    } else {
      const trimmed = value.trim();
      if (trimmed.length > 200) {
        return { error: badAdminRequest('check_key must be at most 200 characters.') };
      }
      updates[field] = trimmed;
    }
  }
  return { updates };
}

const MONGO_NOT_CONFIGURED_MESSAGE = 'e-Passport admin panel not configured '
  + '(MONGODB_URI is required — Railway MongoDB MONGO_URL / MONGO_PUBLIC_URL '
  + 'also work; set the same MongoDB URI in Railway in both projects).';

export async function epassportAdminSave(body, options = {}) {
  const env = options.env || process.env;
  const { updates, error } = parseAdminSaveBody(body);
  if (error) return error;
  if (!mongoUriFromEnv(env)) {
    return errorPayload(500, 'not_configured', MONGO_NOT_CONFIGURED_MESSAGE);
  }
  const stateSecret = envString(env, 'EPASSPORT_STATE_SECRET');
  const store = resolveDocStore(env, options);
  return enqueueCheck(async () => {
    let adminLease = null;
    try {
      // Cross-instance: admin mutation must not interleave with a
      // check/login in another instance (reset resurrection, stale
      // session surviving a new seed).
      adminLease = await acquireStateLease(store, LEASE_WAIT_LONG_MS);
      const cache = getEpassportCache(env, options);
      // Read the stored config fresh for the merge (admin saves are
      // rare, and merging onto a within-TTL cached copy could revert a
      // panel change just made in the other project). An undecryptable
      // stored config cannot be merged with omitted fields: it throws
      // 500 not_configured (fix the secret or reset) instead of silently
      // discarding panel values.
      const currentEntry = await fetchConfigEntry(store, stateSecret);
      cache.config = currentEntry;
      if (currentEntry.error) throw currentEntry.error;
      const next = { ...currentEntry.panel, ...updates };
      // Saving or clearing the refresh token invalidates the stored
      // session: delete it first so a failed config save still leaves the
      // previous seed able to re-exchange.
      if (Object.prototype.hasOwnProperty.call(updates, 'refresh_token')) {
        await storeWriteOr502(() => store.deleteDoc(STATE_ID));
        try { await store.deleteDoc(ATTEMPT_ID); } catch { /* ignore */ }
        cache.state = emptyStateEntry();
        cache.pendingStatePersist = false;
        // A fresh seed must not wait out the worker's failure backoff.
        if (cache.tokenWorker) {
          cache.tokenWorker.lastErrorAt = null;
          cache.tokenWorker.lastError = null;
          cache.tokenWorker.nextAttemptAtMs = 0;
          cache.tokenWorker.loginNeeded = false;
        }
      }
      const configDoc = encodeConfigDoc(next, stateSecret);
      await storeWriteOr502(() => store.saveDoc(CONFIG_ID, configDoc));
      // This project's own panel change applies immediately, no TTL wait.
      cache.config = configEntry(next, docUpdatedAt(configDoc));
      return await buildAdminStatus(env, options);
    } catch (err) {
      if (err && Number.isInteger(err.status) && err.code) {
        return errorPayload(err.status, err.code, err.message);
      }
      return errorPayload(502, 'upstream_error', 'e-Passport admin save failed.');
    } finally {
      if (adminLease) await adminLease.release();
    }
  });
}

export async function epassportAdminReset(options = {}) {
  const env = options.env || process.env;
  if (!mongoUriFromEnv(env)) {
    return errorPayload(500, 'not_configured', MONGO_NOT_CONFIGURED_MESSAGE);
  }
  const store = resolveDocStore(env, options);
  return enqueueCheck(async () => {
    const cache = getEpassportCache(env, options);
    let adminLease = null;
    try {
      adminLease = await acquireStateLease(store, LEASE_WAIT_LONG_MS);
      await storeWriteOr502(() => store.deleteDoc(CONFIG_ID));
      await storeWriteOr502(() => store.deleteDoc(STATE_ID));
      await storeWriteOr502(() => store.deleteDoc(CREDENTIALS_ID));
      try { await store.deleteDoc(ATTEMPT_ID); } catch { /* ignore */ }
      cache.pendingStatePersist = false;
      // Both documents are gone; the cache now holds the empty values,
      // so the next check/status needs no MongoDB read to learn that.
      cache.config = emptyConfigEntry();
      cache.state = emptyStateEntry();
      cache.credentials = emptyCredentialsEntry();
      if (cache.tokenWorker) {
        cache.tokenWorker.lastOkAt = null;
        cache.tokenWorker.lastErrorAt = null;
        cache.tokenWorker.lastError = null;
        cache.tokenWorker.nextAttemptAtMs = 0;
        cache.tokenWorker.loginNeeded = false;
      }
      return await buildAdminStatus(env, options);
    } catch (err) {
      // A half-finished reset may have deleted one document; drop the
      // cache so the next use cold-loads whatever actually remains.
      cache.config = null;
      cache.state = null;
      cache.credentials = null;
      if (err && Number.isInteger(err.status) && err.code) {
        return errorPayload(err.status, err.code, err.message);
      }
      return errorPayload(502, 'upstream_error', 'e-Passport admin reset failed.');
    } finally {
      if (adminLease) await adminLease.release();
    }
  });
}

// Explicit saved-login controls. Saving requires an encryption secret
// (the password is never written plain); removing deletes the document.
// Neither response ever contains the password.
function parseCredentialsBody(body) {
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    return { error: badAdminRequest('Request body must be a JSON object.') };
  }
  const username = typeof body.username === 'string' ? body.username.trim() : '';
  if (!username || username.length > 200) {
    return { error: badAdminRequest('username is required (at most 200 characters).') };
  }
  const password = typeof body.password === 'string' ? body.password : '';
  if (!password || password.length > 512) {
    return { error: badAdminRequest('password is required (at most 512 characters).') };
  }
  return { values: { username, password } };
}

export async function epassportAdminSaveCredentials(body, options = {}) {
  const env = options.env || process.env;
  const { values, error } = parseCredentialsBody(body);
  if (error) return error;
  if (!mongoUriFromEnv(env)) {
    values.password = '';
    return errorPayload(500, 'not_configured', MONGO_NOT_CONFIGURED_MESSAGE);
  }
  const store = resolveDocStore(env, options);
  return enqueueCheck(async () => {
    const cache = getEpassportCache(env, options);
    let adminLease = null;
    try {
      adminLease = await acquireStateLease(store, LEASE_WAIT_LONG_MS);
      const doc = encodeCredentialsDoc(values, env);
      await storeWriteOr502(() => store.saveDoc(CREDENTIALS_ID, doc));
      cache.credentials = credentialsEntry(
        normalizeCredentials(values), true, docUpdatedAt(doc),
      );
      const result = await buildAdminStatus(env, options);
      result.payload.credentials_saved = true;
      return result;
    } catch (err) {
      if (err && Number.isInteger(err.status) && err.code) {
        return errorPayload(err.status, err.code, err.message);
      }
      return errorPayload(502, 'upstream_error', 'Saved e-Passport login could not be stored.');
    } finally {
      if (adminLease) await adminLease.release();
      values.password = '';
    }
  });
}

export async function epassportAdminRemoveCredentials(options = {}) {
  const env = options.env || process.env;
  if (!mongoUriFromEnv(env)) {
    return errorPayload(500, 'not_configured', MONGO_NOT_CONFIGURED_MESSAGE);
  }
  const store = resolveDocStore(env, options);
  return enqueueCheck(async () => {
    const cache = getEpassportCache(env, options);
    let adminLease = null;
    try {
      adminLease = await acquireStateLease(store, LEASE_WAIT_LONG_MS);
      await storeWriteOr502(() => store.deleteDoc(CREDENTIALS_ID));
      cache.credentials = emptyCredentialsEntry();
      const result = await buildAdminStatus(env, options);
      result.payload.credentials_removed = true;
      return result;
    } catch (err) {
      cache.credentials = null;
      if (err && Number.isInteger(err.status) && err.code) {
        return errorPayload(err.status, err.code, err.message);
      }
      return errorPayload(502, 'upstream_error', 'Saved e-Passport login could not be removed.');
    } finally {
      if (adminLease) await adminLease.release();
    }
  });
}

// ---------------------------------------------------------------------------
// Admin portal login (username + password + hCaptcha). Mirrors the portal
// bundle's makeLoginRequest: form-encoded grant_type=password with
// username/password/recaptcha and, only when supplied, verificationCode
// (the bundle's validator accepts length 6 or 8; there is no separate
// two-factor endpoint). The password and captcha token are used for this
// one upstream request only — never stored, never logged, never echoed
// in a response. Upstream failures map to generic messages (never the
// raw portal body, never HTTP 401, which the Admin UI reads as its own
// session expiring); verification/captcha failures carry distinct codes
// so the card can reveal the code field / explain the domain limit.
// ---------------------------------------------------------------------------
function parseAdminLoginBody(body) {
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    return { error: badAdminRequest('Request body must be a JSON object.') };
  }
  // Username/password may be blank when a saved login exists (resolved
  // server-side inside the queue, before any upstream call).
  const username = typeof body.username === 'string' ? body.username.trim() : '';
  if (username.length > 200) {
    return { error: badAdminRequest('username must be at most 200 characters.') };
  }
  // Password is never trimmed: leading/trailing spaces may be real.
  const password = typeof body.password === 'string' ? body.password : '';
  if (password.length > 512) {
    return { error: badAdminRequest('password must be at most 512 characters.') };
  }
  const saveCredentials = body.save_credentials === true
    || body.saveCredentials === true;
  const captchaRaw = body.captcha_token ?? body.recaptcha ?? body.hcaptcha_token;
  const captchaToken = typeof captchaRaw === 'string' ? captchaRaw.trim() : '';
  if (!captchaToken || captchaToken.length < 10 || captchaToken.length > 8192) {
    return { error: badAdminRequest('Solve the hCaptcha in the Admin card, then log in.') };
  }
  const codeRaw = body.verification_code ?? body.verificationCode;
  const verificationCode = typeof codeRaw === 'string' ? codeRaw.trim() : '';
  if (codeRaw !== undefined && codeRaw !== null && codeRaw !== ''
    && ![6, 8].includes(verificationCode.length)) {
    return { error: badAdminRequest('verification_code must be 6 or 8 characters.') };
  }
  return { values: { username, password, captchaToken, verificationCode, saveCredentials } };
}

function loginFailure(status, code, message, extra = {}) {
  return Object.assign(codedError(status, code, message), extra);
}

async function loginWithPassword(fetchImpl, values) {
  const startedAtS = Date.now() / 1000;
  const form = {
    username: values.username,
    password: values.password,
    grant_type: 'password',
    recaptcha: values.captchaToken,
  };
  if (values.verificationCode) form.verificationCode = values.verificationCode;
  let res;
  try {
    res = await fetchImpl(`${BASE}/auth/v1/oauth/token`, {
      method: 'POST',
      headers: {
        Authorization: `Basic ${CLIENT}`,
        'Content-Type': 'application/x-www-form-urlencoded',
        Accept: 'application/json, text/plain, */*',
        Origin: BASE,
        Referer: `${BASE}/authorization/login`,
        'User-Agent': USER_AGENT,
      },
      body: new URLSearchParams(form).toString(),
      signal: AbortSignal.timeout(UPSTREAM_TIMEOUT_MS),
    });
  } catch {
    throw loginFailure(502, 'upstream_error', 'e-Passport login failed (portal unreachable). Solve hCaptcha again and retry.');
  }
  let status;
  let body;
  try {
    ({ status, body } = await readJsonResponse(res));
  } catch {
    throw loginFailure(502, 'upstream_error', 'e-Passport login failed (portal unreachable). Solve hCaptcha again and retry.');
  }
  const accessToken = typeof body.access_token === 'string' ? body.access_token.trim() : '';
  const refreshToken = typeof body.refresh_token === 'string' ? body.refresh_token.trim() : '';
  if (status >= 200 && status < 300 && accessToken && refreshToken) {
    const expiresIn = boundedExpiresIn(body.expires_in);
    return {
      accessToken,
      refreshToken,
      expiresIn,
      accessExpiresAt: startedAtS + expiresIn,
    };
  }
  if (status >= 200 && status < 300) {
    // A login answer without both tokens cannot seed the worker.
    throw loginFailure(502, 'upstream_error', 'e-Passport login did not return a refresh token. Solve hCaptcha again and retry, or save a refresh token manually below.');
  }
  const description = [body.error_description, body.error, body.message]
    .filter((value) => typeof value === 'string')
    .join(' ')
    .toLowerCase();
  if (description.includes('invalid verification code')) {
    throw loginFailure(
      422,
      'verification_invalid',
      'e-Passport verification code is invalid. Enter a fresh code, solve hCaptcha again, and retry.',
      { verificationRequired: true },
    );
  }
  if (description.includes('verification')) {
    throw loginFailure(
      422,
      'verification_required',
      'e-Passport needs a verification code for this login. Enter it, solve hCaptcha again, and retry.',
      { verificationRequired: true },
    );
  }
  if (/captcha|recaptcha|hcaptcha|sitekey|site key/.test(description)) {
    throw loginFailure(
      422,
      'captcha_failed',
      'e-Passport rejected the hCaptcha token. The hCaptcha sitekey may be restricted '
      + 'to the e-Passport domain, so the widget here may not be accepted; solve it '
      + 'again and retry once, or save a refresh token manually below.',
    );
  }
  if (description.includes('locked')) {
    throw loginFailure(
      422,
      'account_locked',
      'e-Passport account is locked. Wait for the lock to clear, then solve hCaptcha and retry.',
    );
  }
  if (status >= 500 || status === 0) {
    throw loginFailure(502, 'upstream_error', 'e-Passport login failed (portal error). Solve hCaptcha again and retry.');
  }
  // Bad credentials / expired / not-activated / access denied and every
  // other 4xx collapse into one generic answer: no raw portal text, and
  // never 401 (the Admin UI treats 401 as its own session expiring).
  throw loginFailure(
    422,
    'login_failed',
    'e-Passport login failed. Check the username and password, solve hCaptcha again, and retry.',
  );
}

// options.savedCredentialsOnly (panel login): username/password in the
// body are ignored by construction — the wrapper never forwards them —
// and the login runs only with the encrypted saved credentials, or
// fails credentials_not_saved before any upstream call (the one-shot
// captcha is not burned). Everything else (queue, lease, preflight,
// shared-session store, seed clear, worker handover) is identical.
export async function epassportAdminLogin(body, options = {}) {
  const env = options.env || process.env;
  const fetchImpl = options.fetchImpl || fetch;
  const savedCredentialsOnly = options.savedCredentialsOnly === true;
  const { values, error } = parseAdminLoginBody(body);
  if (error) return error;
  if (!mongoUriFromEnv(env)) {
    values.password = '';
    return errorPayload(500, 'not_configured', MONGO_NOT_CONFIGURED_MESSAGE);
  }
  const stateSecret = envString(env, 'EPASSPORT_STATE_SECRET');
  const store = resolveDocStore(env, options);
  return enqueueCheck(async () => {
    const cache = getEpassportCache(env, options);
    let lease = null;
    let credentialsSavedKnown = null;
    try {
      lease = await acquireStateLease(store);
      // Preflight MongoDB before burning the one-shot captcha/login:
      // both documents are read fresh (admin logins are rare). An
      // undecryptable config fails here (phone/check key could not be
      // preserved); an undecryptable session is fine — the login
      // replaces it, and the next check re-adopts the check draft.
      const configEntryFresh = await fetchConfigEntry(store, stateSecret);
      cache.config = configEntryFresh;
      if (configEntryFresh.error) throw configEntryFresh.error;
      const stateEntryFresh = await fetchStateEntry(store, stateSecret);
      // Keep a pending unpersisted rotation until this login actually
      // succeeds; a failed login must not discard the newest session.
      if (!cache.pendingStatePersist) cache.state = stateEntryFresh;
      const credentialsFresh = await fetchCredentialsEntry(store, env);
      cache.credentials = credentialsFresh;
      const saved = credentialsFresh.value;
      const hasSaved = Boolean(
        !credentialsFresh.error && credentialsFresh.present
        && saved.username && saved.password,
      );
      credentialsSavedKnown = hasSaved;
      if (savedCredentialsOnly) {
        if (credentialsFresh.error) {
          throw loginFailure(
            500,
            'not_configured',
            'Saved e-Passport login cannot be decrypted. Ask Admin to save it again.',
            { credentialsSaved: false },
          );
        }
        if (!hasSaved) {
          throw loginFailure(
            409,
            'credentials_not_saved',
            'No saved e-Passport login. Admin must save the login credentials first.',
            { credentialsSaved: false, loginNeeded: true },
          );
        }
        values.username = saved.username;
        values.password = saved.password;
        values.usedSavedPassword = true;
        values.saveCredentials = false;
      } else {
        if (!values.username && hasSaved) values.username = saved.username;
        if (!values.password && hasSaved && values.username === saved.username) {
          // Blank password + fresh hCaptcha + admin session (route gate):
          // the saved password is used server-side only.
          values.password = saved.password;
          values.usedSavedPassword = true;
        }
        if (!values.username || !values.password) {
          if (credentialsFresh.error && !values.password) throw credentialsFresh.error;
          throw loginFailure(400, 'bad_request',
            'username and password are required (or save the login first, then leave the password blank).');
        }
      }

      const exchanged = await loginWithPassword(fetchImpl, values);

      const nextState = {
        refresh_token: exchanged.refreshToken,
        access_token: exchanged.accessToken,
        access_expires_at: exchanged.accessExpiresAt,
        // Re-login must not lose the dedicated check draft.
        check_draft_id: (cache.state && cache.state.value.check_draft_id)
          || (stateEntryFresh.value && stateEntryFresh.value.check_draft_id) || '',
      };
      const stateDoc = encodeStateDoc(nextState, stateSecret);
      try {
        lease.assertHeld();
        await storeWriteOr502(() => store.saveDoc(STATE_ID, stateDoc));
      } catch {
        cache.state = stateEntry(nextState, true, Date.now() / 1000);
        cache.pendingStatePersist = true;
        // Tokens are retained in memory and usable; only the persist
        // is outstanding, so no fresh login is needed for this session.
        if (cache.tokenWorker) cache.tokenWorker.loginNeeded = false;
        throw loginFailure(
          502,
          'storage_failed',
          'e-Passport login succeeded but the tokens could not be stored in MongoDB. '
          + 'Solve hCaptcha again and retry.',
        );
      }
      cache.state = stateEntry(nextState, true, docUpdatedAt(stateDoc));
      cache.pendingStatePersist = false;
      try { await store.deleteDoc(ATTEMPT_ID); } catch { /* ignore */ }
      if (cache.tokenWorker) {
        cache.tokenWorker.lastOkAt = Date.now() / 1000;
        cache.tokenWorker.lastErrorAt = null;
        cache.tokenWorker.lastError = null;
        cache.tokenWorker.nextAttemptAtMs = 0;
        cache.tokenWorker.loginNeeded = false;
      }
      // Clear the panel refresh-token seed so a dead seed can never be
      // exchanged if the stored session is later lost; phone and check
      // key are preserved. The login already succeeded and the state is
      // stored, so a failure here only flags the response.
      let seedClearFailed = false;
      if (configEntryFresh.panel && configEntryFresh.panel.refresh_token) {
        const nextConfig = { ...configEntryFresh.panel, refresh_token: '' };
        const configDoc = encodeConfigDoc(nextConfig, stateSecret);
        try {
          await storeWriteOr502(() => store.saveDoc(CONFIG_ID, configDoc));
          cache.config = configEntry(nextConfig, docUpdatedAt(configDoc));
        } catch {
          seedClearFailed = true;
          cache.config = null;
        }
      }
      // Optional encrypted save, only on successful login and only
      // when the admin chose it (checkbox). Failure flags the response;
      // the login itself already succeeded.
      let credentialsSaveFailed = false;
      if (values.saveCredentials && !values.usedSavedPassword) {
        try {
          const doc = encodeCredentialsDoc(
            { username: values.username, password: values.password }, env,
          );
          await storeWriteOr502(() => store.saveDoc(CREDENTIALS_ID, doc));
          cache.credentials = credentialsEntry(
            { username: values.username, password: values.password },
            true, docUpdatedAt(doc),
          );
        } catch {
          credentialsSaveFailed = true;
          cache.credentials = null;
        }
      }
      const result = await buildAdminStatus(env, options);
      result.payload.login_ok = true;
      result.payload.credentials_saved = Boolean(
        result.payload.has_saved_login || values.usedSavedPassword,
      );
      if (seedClearFailed) result.payload.seed_clear_failed = true;
      if (credentialsSaveFailed) result.payload.credentials_save_failed = true;
      return result;
    } catch (err) {
      if (err && Number.isInteger(err.status) && err.code) {
        const payload = { ok: false, error: err.message, code: err.code };
        if (err.verificationRequired) payload.verification_required = true;
        if (err.loginNeeded) payload.login_needed = true;
        if (typeof err.credentialsSaved === 'boolean') {
          payload.credentials_saved = err.credentialsSaved;
        } else if (credentialsSavedKnown !== null) {
          payload.credentials_saved = credentialsSavedKnown;
        }
        return { status: err.status, payload };
      }
      return errorPayload(502, 'upstream_error', 'e-Passport login failed. Solve hCaptcha again and retry.');
    } finally {
      if (lease) await lease.release();
      values.password = '';
      values.captchaToken = '';
      values.verificationCode = '';
    }
  });
}

// ---------------------------------------------------------------------------
// Panel login (authorized panel device / Admin session route): refresh
// the ONE shared portal session with the saved credentials only. The
// body is exactly {captcha_token, verification_code?} — a username or
// password field is rejected outright, never accepted, used, returned
// or logged, and no other field is forwarded. The actual login is
// epassportAdminLogin in savedCredentialsOnly mode (same queue, lease,
// preflight, session store and worker handover); this wrapper only
// validates the panel body and sanitizes the answer to the panel
// contract, so Admin status detail (phone, saved username, sources,
// timestamps) never reaches a panel device. Exact failure codes are
// preserved: credentials_not_saved, verification_required,
// verification_invalid, captcha_failed, account_locked, login_failed,
// upstream_error, storage_failed, not_configured, bad_request.
// ---------------------------------------------------------------------------
const PANEL_LOGIN_ERRORS = {
  credentials_not_saved: 'No saved e-Passport login. Admin must save the login credentials first.',
  verification_required: 'e-Passport needs a verification code for this login. Enter it, solve hCaptcha again, and retry.',
  verification_invalid: 'e-Passport verification code is invalid. Enter a fresh code, solve hCaptcha again, and retry.',
  captcha_failed: 'e-Passport rejected the hCaptcha token. The hCaptcha sitekey may be restricted to the e-Passport domain, so the widget here may not be accepted; solve it again and retry once, or ask Admin to log in.',
  account_locked: 'e-Passport account is locked. Wait for the lock to clear, then solve hCaptcha and retry.',
  login_failed: 'Saved e-Passport login was rejected. Ask Admin to update the saved login, then solve hCaptcha again and retry.',
  upstream_error: 'e-Passport login failed (portal unreachable or error). Solve hCaptcha again and retry.',
  storage_failed: 'e-Passport login succeeded but the session could not be stored. Try the check again, or ask Admin to check the server.',
  not_configured: 'e-Passport login is not configured. Ask Admin to configure it.',
  bad_request: 'Solve the hCaptcha, then log in.',
};

async function panelLoginBadRequest(message, options) {
  // Fill the state fields from the session status (authorized caller
  // can read them there anyway) so a validation answer never guesses
  // credentials_saved. The supplied body is never forwarded.
  let loginNeeded = true;
  let credentialsSaved = false;
  try {
    const session = await epassportPanelSession(options);
    if (session && session.payload) {
      loginNeeded = Boolean(session.payload.login_needed);
      credentialsSaved = Boolean(session.payload.credentials_saved);
    }
  } catch { /* keep the defaults */ }
  return {
    status: 400,
    payload: {
      ...panelSessionPayload({
        ok: false, error: message, code: 'bad_request', loginNeeded, credentialsSaved,
      }),
    },
  };
}

export async function epassportPanelLogin(body, options = {}) {
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    return panelLoginBadRequest(
      'Request body must be a JSON object with captcha_token.', options,
    );
  }
  const keys = Object.keys(body);
  if (keys.includes('username') || keys.includes('password')) {
    return panelLoginBadRequest(
      'username and password are not accepted here; the saved e-Passport login is used.',
      options,
    );
  }
  if (keys.some((key) => key !== 'captcha_token' && key !== 'verification_code')) {
    return panelLoginBadRequest(
      'Request body must only contain captcha_token and optional verification_code.',
      options,
    );
  }
  const captchaToken = typeof body.captcha_token === 'string'
    ? body.captcha_token.trim() : '';
  if (!captchaToken || captchaToken.length < 10 || captchaToken.length > 8192) {
    return panelLoginBadRequest('Solve the hCaptcha, then log in.', options);
  }
  let verificationCode = '';
  if (body.verification_code !== undefined && body.verification_code !== null
    && body.verification_code !== '') {
    verificationCode = typeof body.verification_code === 'string'
      ? body.verification_code.trim() : '';
    if (![6, 8].includes(verificationCode.length)) {
      return panelLoginBadRequest(
        'verification_code must be 6 or 8 characters.', options,
      );
    }
  }

  const result = await epassportAdminLogin(
    {
      username: '',
      password: '',
      captcha_token: captchaToken,
      ...(verificationCode ? { verification_code: verificationCode } : {}),
    },
    { ...options, savedCredentialsOnly: true },
  );
  const payload = result.payload || {};
  if (result.status >= 200 && result.status < 300 && payload.login_ok) {
    return {
      status: 200,
      payload: {
        ...panelSessionPayload({
          ok: true,
          configured: payload.configured,
          loginNeeded: false,
          credentialsSaved: true,
        }),
        login_ok: true,
      },
    };
  }
  const code = typeof payload.code === 'string' && PANEL_LOGIN_ERRORS[payload.code]
    ? payload.code : 'upstream_error';
  const status = Number.isInteger(result.status) ? result.status : 502;
  return {
    status,
    payload: panelSessionPayload({
      ok: false,
      error: PANEL_LOGIN_ERRORS[code],
      code,
      // storage_failed retained usable tokens in memory and
      // not_configured cannot be fixed by another captcha; every
      // other failure leaves the shared session still needing login.
      loginNeeded: code !== 'storage_failed' && code !== 'not_configured',
      credentialsSaved: typeof payload.credentials_saved === 'boolean'
        ? payload.credentials_saved
        : code !== 'credentials_not_saved' && code !== 'not_configured',
      verificationRequired: Boolean(payload.verification_required)
        || code === 'verification_required' || code === 'verification_invalid',
    }),
  };
}
