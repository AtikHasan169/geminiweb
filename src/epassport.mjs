// e-Passport NID checker for geminiweb.
// Faithful port of the live-verified Python reference
// (epassport-nid-check/epassport_nid_check.py): refresh-token exchange,
// delete ALL existing drafts, create a draft, save personal information
// (holder name + DOB + hardcoded defaults), run the NID check, then delete
// the check draft. Token state lives in MongoDB (collection
// "epassport_session", _id "active_session") in a format shared
// byte-compatibly with the Python project: either a plain
// {state:{refresh_token,access_token,access_expires_at}} document or, when
// EPASSPORT_STATE_SECRET is set, an AES-256-GCM encrypted {blob} document.
// Admin-panel configuration (refresh-token seed, phone, check key) lives
// in the same collection under _id "config" in the same plain/encrypted
// shapes ({config:{refresh_token,phone,check_key}} or {blob}); a non-empty
// panel value wins over the matching env fallback, read fresh per check.
// Nothing here logs NIDs, DOBs, tokens or the phone number.
import crypto from 'node:crypto';

const BASE = 'https://www.epassport.gov.bd';
const API = `${BASE}/api/v1`;
// Public OAuth client credential from the portal's own web app, embedded
// exactly as in the reference implementation.
const CLIENT = 'b3JwLWNsaWVudDpvcnAtU2VjcmV0LTIwMTkh';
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
const DEFAULT_DB_NAME = 'gemini_gateway';

function codedError(status, code, message) {
  return Object.assign(new Error(message), { status, code });
}

function errorPayload(status, code, message) {
  return { status, payload: { ok: false, error: message, code } };
}

function envString(env, name) {
  const value = env ? env[name] : undefined;
  return typeof value === 'string' ? value : '';
}

function trimmedEnv(env, name) {
  return envString(env, name).trim();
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
    ? String(body.nid).replace(/\s+/g, '')
    : '';
  if (!/^\d+$/.test(rawNid) || ![10, 13, 17].includes(rawNid.length)) {
    throw codedError(400, 'bad_request', 'NID must be 10, 13 or 17 digits.');
  }
  const dob = parseDob(body);
  if (!dob) {
    throw codedError(400, 'bad_request', 'Date of birth must be a real date (DD/MM/YYYY, DD-MM-YYYY or YYYY-MM-DD, or day/month/year).');
  }
  return { nid: rawNid, dob };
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
  const expires = Number(source.access_expires_at);
  return {
    refresh_token: typeof source.refresh_token === 'string' ? source.refresh_token.trim() : '',
    access_token: typeof source.access_token === 'string' ? source.access_token.trim() : '',
    access_expires_at: Number.isFinite(expires) ? expires : 0,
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

// AES-256-GCM blob shared by the state and config documents:
// base64(iv12 | tag16 | ciphertext), key = SHA256(secret), plaintext is
// the JSON encoding of the given object.
function encryptJsonBlob(value, secret) {
  const key = crypto.createHash('sha256').update(String(secret), 'utf8').digest();
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const ciphertext = Buffer.concat([
    cipher.update(JSON.stringify(value), 'utf8'),
    cipher.final(),
  ]);
  const tag = cipher.getAuthTag();
  return Buffer.concat([iv, tag, ciphertext]).toString('base64');
}

function decryptJsonBlob(blob, secret) {
  const raw = Buffer.from(String(blob), 'base64');
  if (raw.length < 12 + 16) throw new Error('blob too short');
  const iv = raw.subarray(0, 12);
  const tag = raw.subarray(12, 28);
  const ciphertext = raw.subarray(28);
  const key = crypto.createHash('sha256').update(String(secret), 'utf8').digest();
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
  decipher.setAuthTag(tag);
  const plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  return JSON.parse(plaintext.toString('utf8'));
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
      throw codedError(500, 'not_configured', 'e-Passport check not configured (EPASSPORT_STATE_SECRET is required to read the stored session).');
    }
    try {
      return decryptStateBlob(doc.blob, secret);
    } catch {
      throw codedError(500, 'not_configured', 'e-Passport check not configured (stored session cannot be decrypted; check EPASSPORT_STATE_SECRET).');
    }
  }
  if (doc.state && typeof doc.state === 'object') return normalizeState(doc.state);
  // Tolerate a bare state object; the next save rewrites the shared shape.
  if (typeof doc.refresh_token === 'string' || typeof doc.access_token === 'string') {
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
      throw codedError(500, 'not_configured', 'e-Passport check not configured (stored configuration cannot be decrypted; check EPASSPORT_STATE_SECRET).');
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

function docUpdatedAt(doc) {
  if (!doc || typeof doc !== 'object') return null;
  const value = Number(doc.updated_at);
  return Number.isFinite(value) && value > 0 ? value : null;
}

function mongoUriFromEnv(env) {
  return trimmedEnv(env, 'MONGODB_URI')
    || trimmedEnv(env, 'MONGO_URI')
    || trimmedEnv(env, 'MONGODB_URL');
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
  const fromEnv = trimmedEnv(env, 'MONGODB_DB_NAME') || trimmedEnv(env, 'MONGODB_DATABASE');
  if (fromEnv) return fromEnv;
  const match = String(uri || '').match(/^mongodb(?:\+srv)?:\/\/[^/]+\/([^/?]+)/);
  if (match) {
    try {
      const name = decodeURIComponent(match[1]).trim();
      if (name) return name;
    } catch { /* fall through to the default */ }
  }
  return DEFAULT_DB_NAME;
}

// Cached Mongo client; the driver is imported dynamically so unit tests
// with an injected store never need the package installed.
let mongoCache = null;

async function mongoCollection(uri, dbName) {
  if (mongoCache && mongoCache.uri === uri && mongoCache.dbName === dbName) {
    return mongoCache.collection;
  }
  let MongoClient;
  try {
    ({ MongoClient } = await import('mongodb'));
  } catch {
    throw codedError(502, 'upstream_error', 'MongoDB state store is unavailable.');
  }
  const client = new MongoClient(uri, {
    serverSelectionTimeoutMS: 10_000,
    connectTimeoutMS: 10_000,
  });
  try {
    await client.connect();
  } catch (err) {
    try { await client.close(); } catch { /* ignore */ }
    throw err;
  }
  const collection = client.db(dbName).collection(STATE_COLLECTION);
  const previous = mongoCache;
  mongoCache = { uri, dbName, client, collection };
  if (previous && previous.client !== client) {
    try { await previous.client.close(); } catch { /* ignore */ }
  }
  return collection;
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
    const collection = await mongoCollection(uri, dbName);
    return {
      loadDoc: (id) => collection.findOne({ _id: id }),
      saveDoc: (id, doc) => collection.replaceOne({ _id: id }, doc, { upsert: true }),
      deleteDoc: (id) => collection.deleteOne({ _id: id }),
    };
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
    };
  }
  return { loadDoc: injectedLoad, saveDoc: injectedSave, deleteDoc: injectedDelete };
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
    throw codedError(502, 'upstream_error', 'e-Passport token refresh failed.');
  }
  let status;
  let body;
  try {
    ({ status, body } = await readJsonResponse(res));
  } catch {
    throw codedError(502, 'upstream_error', 'e-Passport token refresh failed.');
  }
  const accessToken = typeof body.access_token === 'string' ? body.access_token.trim() : '';
  if (status < 200 || status >= 300 || !accessToken) {
    throw codedError(
      502,
      'upstream_error',
      status ? `e-Passport token refresh failed (HTTP ${status}).` : 'e-Passport token refresh failed.',
    );
  }
  const parsedExpires = Number.parseInt(body.expires_in, 10);
  return {
    accessToken,
    refreshToken: typeof body.refresh_token === 'string' && body.refresh_token.trim()
      ? body.refresh_token.trim()
      : refreshToken,
    expiresIn: Number.isFinite(parsedExpires) && parsedExpires > 0 ? parsedExpires : 899,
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

// Match a common-data entry by text against data/value/name/country/
// countryName/countryAbbr: exact match first, then substring (reference
// behaviour). A failed lookup is non-fatal and returns null.
async function commonId(fetchImpl, token, path, text) {
  const { status, body } = await callPortal(fetchImpl, 'GET', `${API}${path}`, token);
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
    if (item.texts.includes(needle)) return item;
  }
  for (const item of items) {
    if (needle && item.texts.some((value) => value.includes(needle))) return item;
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

function upstreamFailure(what, status) {
  return codedError(
    502,
    'upstream_error',
    status ? `e-Passport ${what} failed (HTTP ${status}).` : `e-Passport ${what} failed.`,
  );
}

async function runPortalCheck(fetchImpl, token, nid, dobIso, phone) {
  // Delete ALL existing drafts first.
  const list = await callPortal(fetchImpl, 'GET', `${API}/registrations`, token);
  if (list.status < 200 || list.status >= 300) throw upstreamFailure('draft list', list.status);
  const drafts = extractDrafts(list.body.content);
  if (drafts === null) {
    throw codedError(502, 'upstream_error', 'e-Passport draft list returned no usable content.');
  }
  for (const draft of drafts) {
    if (!draft || typeof draft !== 'object' || draft.id === null || draft.id === undefined) continue;
    const deleted = await callPortal(
      fetchImpl, 'DELETE', `${API}/registrations/${encodeURIComponent(String(draft.id))}`, token,
    );
    if ((deleted.status < 200 || deleted.status >= 300) && deleted.status !== 404) {
      throw upstreamFailure('draft delete', deleted.status);
    }
  }

  const created = await callPortal(fetchImpl, 'POST', `${API}/registrations`, token, {
    registrationType: 'NEW_PASSPORT',
  });
  const draftId = created.body.content && typeof created.body.content === 'object'
    ? created.body.content.id
    : undefined;
  if (created.status < 200 || created.status >= 300 || draftId === null || draftId === undefined) {
    throw upstreamFailure('draft create', created.status);
  }

  try {
    const words = HOLDER_NAME.split(' ');
    const payload = {
      applyForMyself: true,
      fullName: HOLDER_NAME,
      givenName: words.slice(0, -1).join(' '),
      surname: words[words.length - 1],
      dob: dobIso,
      placeOfBirth: PERSONAL.placeOfBirth,
    };
    const gender = await commonId(fetchImpl, token, '/common-data/genders', PERSONAL.gender);
    if (gender && gender.id !== null && gender.id !== undefined) {
      payload.gender = gender.id;
      payload.genderId = gender.id;
    }
    const lookups = [
      ['profession', '/common-data/professions', PERSONAL.profession],
      ['religion', '/common-data/religions', PERSONAL.religion],
      ['citizenshipType', '/common-data/citizenship-types', 'birth'],
      ['nationality', '/common-data/nationalities', 'bangladesh'],
      ['district', '/common-data/districts', PERSONAL.placeOfBirth],
    ];
    for (const [field, path, text] of lookups) {
      const item = await commonId(fetchImpl, token, path, text);
      if (item && item.id !== null && item.id !== undefined) {
        payload[field] = { id: item.id };
      }
    }
    const country = await commonId(
      fetchImpl, token, '/common-data/countries/phone-codes/new', 'bangladesh',
    );
    if (country) {
      payload.country = { id: country.abbr || 'BGD' };
      if (country.id !== null && country.id !== undefined) payload.phoneCode = country.id;
      payload.phoneNumber = normalizePhone(phone);
    }

    const saved = await callPortal(
      fetchImpl,
      'PUT',
      `${API}/registrations/${encodeURIComponent(String(draftId))}/personal-information`,
      token,
      payload,
    );
    if (saved.status < 200 || saved.status >= 300) {
      throw upstreamFailure('personal-information save', saved.status);
    }

    const checked = await callPortal(
      fetchImpl,
      'GET',
      `${API}/registrations/${encodeURIComponent(String(draftId))}/nid?NID=${encodeURIComponent(nid)}`,
      token,
    );
    const content = checked.body.content;
    if (!content || typeof content !== 'object' || Array.isArray(content)
      || content.checkStatus === null || content.checkStatus === undefined
      || String(content.checkStatus).trim() === '') {
      throw upstreamFailure('NID check', checked.status);
    }
    const result = {
      status: content.checkStatus,
      fullName: content.fullName ?? null,
      fatherFullName: content.fatherFullName ?? null,
      motherFullName: content.motherFullName ?? null,
      dateOfBirth: content.dateOfBirth ?? null,
      placeOfBirth: content.placeOfBirth ?? null,
    };
    const passed = String(content.checkStatus).trim().toUpperCase() === 'PASSED';
    return { status: 200, payload: { ok: passed, result } };
  } finally {
    // Always delete the check draft once created; a failure here must not
    // mask the check outcome (the next run deletes all drafts first).
    try {
      await callPortal(
        fetchImpl, 'DELETE', `${API}/registrations/${encodeURIComponent(String(draftId))}`, token,
      );
    } catch { /* best effort */ }
  }
}

// ---------------------------------------------------------------------------
// Main entry points. Each returns {status, payload} for every expected
// outcome. Checks and admin operations share one queue: token state is
// shared, the portal account holds one draft set, and an admin save must
// not interleave with a check rotating the session.
// options: {fetchImpl, env, checkKey, store/collection,
//           loadConfig, saveConfig, deleteDocs, loadState, saveState}
//   checkKey is the value of the x-epassport-key request header.
//   Store injection is described at resolveDocStore; defaults use MongoDB.
// ---------------------------------------------------------------------------
let checkQueue = Promise.resolve();

function enqueueCheck(task) {
  const run = checkQueue.then(task);
  checkQueue = run.catch(() => {});
  return run;
}

function checkKeyGate(requiredKey, options) {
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

export async function epassportNidCheck(body, options = {}) {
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
      parseEpassportInput(body);
    } catch (err) {
      return errorPayload(err.status || 400, err.code || 'bad_request', err.message);
    }
    const phone = trimmedEnv(env, 'EPASSPORT_PHONE');
    const missing = ['MONGODB_URI'];
    if (!phone || !normalizePhone(phone)) missing.push('EPASSPORT_PHONE');
    return errorPayload(
      500,
      'not_configured',
      `e-Passport check not configured (${missing.join(', ')}).`,
    );
  }

  const stateSecret = envString(env, 'EPASSPORT_STATE_SECRET');
  const store = resolveDocStore(env, options);

  // Serialized: panel config is read fresh inside the queue so an admin
  // save cannot land between reading the config and using the session.
  return enqueueCheck(async () => {
    try {
      // Panel config first: the check-key gate uses the effective key, so
      // a config load failure must fail the check (502, or 500 when the
      // stored blob cannot be decrypted) rather than bypass a possible
      // panel check key.
      const configDoc = await loadDocOr502(store, CONFIG_ID);
      const panelConfig = decodeConfigDoc(configDoc, stateSecret);
      const effective = effectiveConfig(panelConfig, env);

      const gate = checkKeyGate(effective.check_key, options);
      if (gate) return gate;

      let input;
      try {
        input = parseEpassportInput(body);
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

      const doc = await loadDocOr502(store, STATE_ID);
      const state = decodeStateDoc(doc, stateSecret);

      let accessToken = '';
      const nowSeconds = Date.now() / 1000;
      if (state.access_token && nowSeconds < state.access_expires_at - 60) {
        accessToken = state.access_token;
      } else {
        const candidates = [];
        if (state.refresh_token) candidates.push(state.refresh_token);
        if (seedRefreshToken && seedRefreshToken !== state.refresh_token) {
          candidates.push(seedRefreshToken);
        }
        if (!candidates.length) {
          throw codedError(
            500,
            'not_configured',
            'e-Passport check not configured (no stored session and no refresh token configured).',
          );
        }
        let lastError = null;
        for (const candidate of candidates) {
          let exchanged;
          try {
            exchanged = await exchangeRefreshToken(fetchImpl, candidate);
          } catch (err) {
            lastError = err;
            continue;
          }
          // Persist the rotated tokens BEFORE using the access token.
          const nextState = {
            refresh_token: exchanged.refreshToken,
            access_token: exchanged.accessToken,
            access_expires_at: Date.now() / 1000 + exchanged.expiresIn,
          };
          await storeWriteOr502(
            () => store.saveDoc(STATE_ID, encodeStateDoc(nextState, stateSecret)),
          );
          accessToken = exchanged.accessToken;
          lastError = null;
          break;
        }
        if (!accessToken) throw lastError || upstreamFailure('token refresh', 0);
      }

      return await runPortalCheck(fetchImpl, accessToken, input.nid, input.dob, phone);
    } catch (err) {
      if (err && Number.isInteger(err.status) && err.code) {
        return errorPayload(err.status, err.code, err.message);
      }
      return errorPayload(502, 'upstream_error', 'e-Passport check failed.');
    }
  });
}

// ---------------------------------------------------------------------------
// Admin-panel configuration. Status never contains secret values: only
// presence flags, sources, the effective phone and timestamps.
// ---------------------------------------------------------------------------
async function buildAdminStatus(env, options) {
  const mongoUri = mongoUriFromEnv(env);
  const stateSecret = envString(env, 'EPASSPORT_STATE_SECRET');
  const fallback = envConfig(env);
  let panelConfig = normalizeConfig(null);
  let state = normalizeState(null);
  let configDoc = null;
  let stateDoc = null;
  let mongoReachable = null;
  let error = null;

  if (mongoUri) {
    const store = resolveDocStore(env, options);
    let transportFailed = false;
    try {
      configDoc = await store.loadDoc(CONFIG_ID);
    } catch {
      transportFailed = true;
    }
    try {
      stateDoc = await store.loadDoc(STATE_ID);
    } catch {
      transportFailed = true;
    }
    mongoReachable = !transportFailed;
    if (transportFailed) {
      error = 'MongoDB state store is unreachable.';
      configDoc = null;
      stateDoc = null;
    } else {
      try {
        panelConfig = decodeConfigDoc(configDoc, stateSecret);
      } catch (err) {
        error = err.message;
      }
      try {
        state = decodeStateDoc(stateDoc, stateSecret);
      } catch (err) {
        if (!error) error = err.message;
      }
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
  const nowSeconds = Date.now() / 1000;
  const hasUsableAccess = Boolean(
    state.access_token && nowSeconds < state.access_expires_at - 60,
  );
  const configured = Boolean(
    mongoUri
    && mongoReachable
    && !error
    && phone
    && normalizePhone(phone)
    && (refreshTokenSource || hasUsableAccess),
  );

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
    token_state_present: Boolean(stateDoc),
    token_state_updated_at: docUpdatedAt(stateDoc),
    access_expires_at: state.access_expires_at > 0 ? state.access_expires_at : null,
    config_updated_at: docUpdatedAt(configDoc),
  };
  if (error) payload.error = error;
  return { status: 200, payload };
}

export async function epassportAdminStatus(options = {}) {
  const env = options.env || process.env;
  return enqueueCheck(() => buildAdminStatus(env, options));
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
      if (/\s/.test(value) || value.length < 8) {
        return {
          error: badAdminRequest('refresh_token must be at least 8 characters with no whitespace.'),
        };
      }
      updates[field] = value;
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
  + '(MONGODB_URI is required; set the same MONGODB_URI in Railway in both projects).';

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
    try {
      const configDoc = await loadDocOr502(store, CONFIG_ID);
      // An undecryptable stored config cannot be merged with omitted
      // fields; decodeConfigDoc throws 500 not_configured (fix the secret
      // or reset) instead of silently discarding panel values.
      const current = decodeConfigDoc(configDoc, stateSecret);
      const next = { ...current, ...updates };
      // Saving or clearing the refresh token invalidates the stored
      // session: delete it first so a failed config save still leaves the
      // previous seed able to re-exchange.
      if (Object.prototype.hasOwnProperty.call(updates, 'refresh_token')) {
        await storeWriteOr502(() => store.deleteDoc(STATE_ID));
      }
      await storeWriteOr502(
        () => store.saveDoc(CONFIG_ID, encodeConfigDoc(next, stateSecret)),
      );
      return await buildAdminStatus(env, options);
    } catch (err) {
      if (err && Number.isInteger(err.status) && err.code) {
        return errorPayload(err.status, err.code, err.message);
      }
      return errorPayload(502, 'upstream_error', 'e-Passport admin save failed.');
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
    try {
      await storeWriteOr502(() => store.deleteDoc(CONFIG_ID));
      await storeWriteOr502(() => store.deleteDoc(STATE_ID));
      return await buildAdminStatus(env, options);
    } catch (err) {
      if (err && Number.isInteger(err.status) && err.code) {
        return errorPayload(err.status, err.code, err.message);
      }
      return errorPayload(502, 'upstream_error', 'e-Passport admin reset failed.');
    }
  });
}
