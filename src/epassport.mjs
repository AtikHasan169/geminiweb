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

export function encryptStateBlob(state, secret) {
  const key = crypto.createHash('sha256').update(String(secret), 'utf8').digest();
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const ciphertext = Buffer.concat([
    cipher.update(JSON.stringify(normalizeState(state)), 'utf8'),
    cipher.final(),
  ]);
  const tag = cipher.getAuthTag();
  return Buffer.concat([iv, tag, ciphertext]).toString('base64');
}

export function decryptStateBlob(blob, secret) {
  const raw = Buffer.from(String(blob), 'base64');
  if (raw.length < 12 + 16) throw new Error('state blob too short');
  const iv = raw.subarray(0, 12);
  const tag = raw.subarray(12, 28);
  const ciphertext = raw.subarray(28);
  const key = crypto.createHash('sha256').update(String(secret), 'utf8').digest();
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
  decipher.setAuthTag(tag);
  const plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  return normalizeState(JSON.parse(plaintext.toString('utf8')));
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

function defaultLoadState(uri, dbName) {
  return async () => {
    const collection = await mongoCollection(uri, dbName);
    return collection.findOne({ _id: STATE_ID });
  };
}

function defaultSaveState(uri, dbName) {
  return async (doc) => {
    const collection = await mongoCollection(uri, dbName);
    await collection.replaceOne({ _id: STATE_ID }, doc, { upsert: true });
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
// Main entry point. Returns {status, payload} for every expected outcome.
// options: {fetchImpl, loadState, saveState, env, checkKey}
//   loadState() -> raw stored document (or null); saveState(doc) persists
//   the whole document. Defaults read/write MongoDB.
//   checkKey is the value of the x-epassport-key request header.
// ---------------------------------------------------------------------------
let checkQueue = Promise.resolve();

function enqueueCheck(task) {
  const run = checkQueue.then(task);
  checkQueue = run.catch(() => {});
  return run;
}

export async function epassportNidCheck(body, options = {}) {
  const env = options.env || process.env;
  const fetchImpl = options.fetchImpl || fetch;

  // 1. Optional shared-key gate, before anything else.
  const requiredKey = envString(env, 'EPASSPORT_CHECK_KEY');
  if (requiredKey) {
    const givenRaw = options.checkKey ?? options.header
      ?? (options.headers ? options.headers['x-epassport-key'] : undefined);
    const given = Array.isArray(givenRaw) ? String(givenRaw[0] ?? '') : String(givenRaw ?? '');
    const expectedBuf = Buffer.from(requiredKey, 'utf8');
    const givenBuf = Buffer.from(given, 'utf8');
    if (givenBuf.length !== expectedBuf.length || !crypto.timingSafeEqual(givenBuf, expectedBuf)) {
      return errorPayload(401, 'unauthorized', 'Missing or invalid x-epassport-key header.');
    }
  }

  // 2. Input validation.
  let input;
  try {
    input = parseEpassportInput(body);
  } catch (err) {
    return errorPayload(err.status || 400, err.code || 'bad_request', err.message);
  }

  // 3. Configuration.
  const mongoUri = trimmedEnv(env, 'MONGODB_URI')
    || trimmedEnv(env, 'MONGO_URI')
    || trimmedEnv(env, 'MONGODB_URL');
  const phone = trimmedEnv(env, 'EPASSPORT_PHONE');
  const missing = [];
  if (!mongoUri) missing.push('MONGODB_URI');
  if (!phone || !normalizePhone(phone)) missing.push('EPASSPORT_PHONE');
  if (missing.length) {
    return errorPayload(
      500,
      'not_configured',
      `e-Passport check not configured (${missing.join(', ')}).`,
    );
  }
  const seedRefreshToken = trimmedEnv(env, 'EPASSPORT_REFRESH_TOKEN');
  const stateSecret = envString(env, 'EPASSPORT_STATE_SECRET');
  const dbName = resolveMongoDbName(env, mongoUri);
  const loadState = options.loadState || defaultLoadState(mongoUri, dbName);
  const saveState = options.saveState || defaultSaveState(mongoUri, dbName);

  // 4. Serialized stateful section: token state is shared, and the portal
  //    account holds one draft set, so checks run one at a time.
  return enqueueCheck(async () => {
    try {
      let doc;
      try {
        doc = await loadState();
      } catch (err) {
        if (err && err.code && err.status) throw err;
        throw codedError(502, 'upstream_error', 'MongoDB state store is unreachable.');
      }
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
            'e-Passport check not configured (no stored session and no EPASSPORT_REFRESH_TOKEN seed).',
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
          try {
            await saveState(encodeStateDoc(nextState, stateSecret));
          } catch (err) {
            if (err && err.code && err.status) throw err;
            throw codedError(502, 'upstream_error', 'MongoDB state store is unreachable.');
          }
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
