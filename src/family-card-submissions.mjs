// Successful Family Card submission storage.
//
// The bookmarklet sends the complete submitted family JSON only after
// the bhata server returns a successful final Submit with Family ID +
// official score. The sensitive payload (complete family data, sanitized
// submit response and bhata user) is AES-256-GCM encrypted with the
// existing Mongo storage-secret helper before it reaches MongoDB; if no
// encryption secret is configured the write is refused rather than
// falling back to plaintext. Photo binary/data URLs and credential-like
// fields are stripped recursively even if a client sends them. Stored
// photo paths are ordinary strings and are preserved.
//
// Dedupe is deterministic by family_id + device id + bhata-user key, so
// a retry/update from the same bookmarklet user upserts one record.
import crypto from 'node:crypto';
import { sanitizeBhataUser } from './devices.mjs';
import {
  cleanEnvValue,
  decryptJsonBlob,
  encryptJsonBlob,
  getMongoCollection,
} from './mongo.mjs';

export const FAMILY_CARD_SUBMISSION_COLLECTION = 'family_card_submissions';
export const FAMILY_CARD_SUBMISSION_MAX_BODY_BYTES = 1024 * 1024;
export const FAMILY_CARD_SUBMISSION_MAX_PAYLOAD_BYTES = 768 * 1024;

const MAX_DEPTH = 20;
const MAX_NODES = 10_000;
const MAX_ARRAY_ITEMS = 500;
const MAX_OBJECT_KEYS = 500;
const MAX_STRING_CHARS = 10_000;
const MAX_KEY_CHARS = 128;

const TOP_LEVEL_KEYS = new Set([
  'family_id', 'familyId',
  'score',
  'family', 'family_data', 'familyData',
  'submit_response', 'submitResponse',
  'bhata_user', 'bhataUser',
  'submitted_at', 'submittedAt',
  'panel_version', 'panelVersion',
  'source',
]);

const SECRET_KEY_PARTS = [
  'password', 'passwd', 'passphrase', 'token', 'secret', 'cookie',
  'authorization', 'apikey', 'privatekey', 'sessionid', 'otp',
  'captcha', 'activationkey', 'devicekey', 'bearertoken',
];
const SECRET_KEYS = new Set([
  'auth', 'bearer', 'pwd', 'session', 'credentials', 'credential',
]);
const BINARY_KEY_PARTS = [
  'dataurl', 'base64', 'blob', 'binary', 'filedata', 'photodata',
  'imagedata', 'signaturedata',
];
const PHOTO_KEY_PARTS = [
  'photo', 'image', 'signature', 'avatar', 'picture', 'housephoto',
  'applicantphoto',
];

const indexedCollections = new WeakSet();

function result(status, payload) {
  return { status, payload };
}

function errorResult(status, code, error) {
  return result(status, { ok: false, error, code });
}

function validationError(error) {
  return errorResult(400, 'validation_error', error);
}

function isPlainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function normalizedKey(key) {
  return String(key).toLowerCase().replace(/[^a-z0-9]/g, '');
}

function isSecretKey(key) {
  const normalized = normalizedKey(key);
  return SECRET_KEYS.has(normalized)
    || SECRET_KEY_PARTS.some((part) => normalized.includes(part));
}

function isBinaryKey(key) {
  const normalized = normalizedKey(key);
  return BINARY_KEY_PARTS.some((part) => normalized.includes(part));
}

function isPhotoKey(key) {
  const normalized = normalizedKey(key);
  return PHOTO_KEY_PARTS.some((part) => normalized.includes(part));
}

function looksLikeBase64(value) {
  const text = String(value).trim();
  return text.length >= 512
    && text.length % 4 === 0
    && /^[A-Za-z0-9+/]+={0,2}$/.test(text);
}

function sanitizeKey(rawKey) {
  const key = String(rawKey).trim();
  if (!key || key.length > MAX_KEY_CHARS) {
    throw Object.assign(new Error('JSON object key is empty or too long.'), {
      code: 'validation_error',
    });
  }
  if (key === '__proto__' || key === 'prototype' || key === 'constructor') return null;
  // MongoDB dotted/$ keys are ambiguous in queries; preserve the value
  // under a safe equivalent key instead of rejecting complete data.
  return key.replace(/\./g, '_').replace(/^\$/, '_');
}

// Recursive sanitizer shared by the family payload and submit response.
// It returns a fresh JSON-safe value and counts stripped fields. Size /
// shape limits reject the whole record: silently truncating "complete"
// data would make later score calibration misleading.
export function sanitizeSubmissionValue(value, stats = { stripped: 0 }, state = null) {
  const ctx = state || { depth: 0, nodes: 0 };
  ctx.nodes += 1;
  if (ctx.nodes > MAX_NODES) {
    throw Object.assign(new Error('Submitted JSON has too many values.'), {
      code: 'validation_error',
    });
  }
  if (value === null || typeof value === 'boolean') return value;
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) {
      throw Object.assign(new Error('Submitted JSON contains a non-finite number.'), {
        code: 'validation_error',
      });
    }
    return value;
  }
  if (typeof value === 'string') {
    if (/^\s*data:[^;,]+;base64,/i.test(value)) {
      stats.stripped += 1;
      return undefined;
    }
    if (value.length > MAX_STRING_CHARS) {
      throw Object.assign(new Error('Submitted JSON contains an oversized text value.'), {
        code: 'validation_error',
      });
    }
    return value;
  }
  if (Array.isArray(value)) {
    if (ctx.depth >= MAX_DEPTH) {
      throw Object.assign(new Error('Submitted JSON is nested too deeply.'), {
        code: 'validation_error',
      });
    }
    if (value.length > MAX_ARRAY_ITEMS) {
      throw Object.assign(new Error('Submitted JSON contains an oversized array.'), {
        code: 'validation_error',
      });
    }
    const out = [];
    ctx.depth += 1;
    try {
      for (const item of value) {
        const clean = sanitizeSubmissionValue(item, stats, ctx);
        if (clean !== undefined) out.push(clean);
      }
    } finally {
      ctx.depth -= 1;
    }
    return out;
  }
  if (isPlainObject(value)) {
    if (ctx.depth >= MAX_DEPTH) {
      throw Object.assign(new Error('Submitted JSON is nested too deeply.'), {
        code: 'validation_error',
      });
    }
    const entries = Object.entries(value);
    if (entries.length > MAX_OBJECT_KEYS) {
      throw Object.assign(new Error('Submitted JSON contains an oversized object.'), {
        code: 'validation_error',
      });
    }
    const out = {};
    ctx.depth += 1;
    try {
      for (const [rawKey, rawValue] of entries) {
        if (isSecretKey(rawKey) || isBinaryKey(rawKey)) {
          stats.stripped += 1;
          continue;
        }
        if (typeof rawValue === 'string'
          && (/^\s*data:[^;,]+;base64,/i.test(rawValue)
            || ((isPhotoKey(rawKey) || isBinaryKey(rawKey)) && looksLikeBase64(rawValue))
            || (isPhotoKey(rawKey) && rawValue.length > 4096))) {
          stats.stripped += 1;
          continue;
        }
        const key = sanitizeKey(rawKey);
        if (!key) {
          stats.stripped += 1;
          continue;
        }
        const clean = sanitizeSubmissionValue(rawValue, stats, ctx);
        if (clean !== undefined) out[key] = clean;
      }
    } finally {
      ctx.depth -= 1;
    }
    return out;
  }
  throw Object.assign(new Error('Submitted JSON contains an unsupported value.'), {
    code: 'validation_error',
  });
}

function findNestedValue(value, keys, depth = 0) {
  if (!value || typeof value !== 'object' || depth > 8) return undefined;
  if (Array.isArray(value)) {
    for (const item of value) {
      const found = findNestedValue(item, keys, depth + 1);
      if (found !== undefined) return found;
    }
    return undefined;
  }
  for (const key of keys) {
    if (value[key] !== undefined && value[key] !== null && value[key] !== '') {
      return value[key];
    }
  }
  for (const child of Object.values(value)) {
    const found = findNestedValue(child, keys, depth + 1);
    if (found !== undefined) return found;
  }
  return undefined;
}

function pickAlias(body, names) {
  const present = names.filter((name) => body[name] !== undefined);
  if (present.length > 1) {
    const first = JSON.stringify(body[present[0]]);
    if (present.some((name) => JSON.stringify(body[name]) !== first)) {
      throw Object.assign(new Error(`Conflicting ${names[0]} fields.`), {
        code: 'validation_error',
      });
    }
  }
  return present.length ? body[present[0]] : undefined;
}

function parseFamilyId(value) {
  if (typeof value !== 'string' && typeof value !== 'number') return '';
  const familyId = String(value).trim();
  if (!familyId || familyId.length > 128) return '';
  if (!/^[\p{L}\p{N}][\p{L}\p{N}._/-]*$/u.test(familyId)) return '';
  return familyId;
}

function parseScore(value) {
  if (typeof value === 'string' && value.trim() !== '') value = Number(value);
  if (typeof value !== 'number' || !Number.isFinite(value)) return null;
  if (value < 0 || value > 1000) return null;
  return value;
}

function parseSubmittedAt(value, nowMs) {
  if (value === undefined || value === null || value === '') {
    return new Date(nowMs).toISOString();
  }
  if (typeof value !== 'string' && typeof value !== 'number') return null;
  const ms = typeof value === 'number' ? value : Date.parse(value);
  if (!Number.isFinite(ms)) return null;
  if (ms < Date.parse('2020-01-01T00:00:00.000Z') || ms > nowMs + 24 * 60 * 60 * 1000) {
    return null;
  }
  return new Date(ms).toISOString();
}

function bhataUserKey(user) {
  if (!user) return 'device-only';
  return user.id || (user.username ? `user:${user.username}` : null)
    || (user.name ? `name:${user.name}` : 'device-only');
}

function sha256(value) {
  return crypto.createHash('sha256').update(String(value), 'utf8').digest('hex');
}

function submissionSecrets(env, options) {
  const secrets = [];
  const add = (value) => {
    const secret = cleanEnvValue(value || '');
    if (secret && !secrets.includes(secret)) secrets.push(secret);
  };
  if (options.secret) add(options.secret);
  // Server-only secrets only. APP_PASSWORD / GATEWAY_PASSWORD are held
  // by panel users, so they must never encrypt citizen payloads.
  for (const name of [
    'FAMILY_CARD_SUBMISSION_SECRET',
    'COOKIE_ENCRYPTION_SECRET',
    'SESSION_SECRET',
    'EPASSPORT_STATE_SECRET',
    'ADMIN_PASSWORD',
  ]) {
    add(env ? env[name] : '');
  }
  return secrets;
}

function metadataView(doc) {
  return {
    id: doc._id,
    family_id: doc.familyId,
    score: doc.score,
    source: doc.source || null,
    panel_version: doc.panelVersion || null,
    device: {
      id: doc.deviceId,
      name: doc.deviceName || null,
    },
    submitted_at: doc.submittedAt,
    created_at: doc.createdAt,
    updated_at: doc.updatedAt,
    payload_bytes: doc.payloadBytes,
    stripped_fields: doc.strippedFields || 0,
  };
}

export function createFamilyCardSubmissionService(options = {}) {
  const env = options.env || process.env;
  const now = typeof options.now === 'function' ? options.now : () => Date.now();

  async function collection() {
    if (options.collection) return options.collection;
    if (typeof options.getCollection === 'function') return options.getCollection();
    return getMongoCollection(FAMILY_CARD_SUBMISSION_COLLECTION, env);
  }

  async function withStore(fn) {
    let col;
    try {
      col = await collection();
    } catch {
      return errorResult(503, 'store_unavailable',
        'Family Card submission store is unavailable (MongoDB is not configured or unreachable).');
    }
    if (!col) {
      return errorResult(503, 'store_unavailable',
        'Family Card submission store is unavailable (MongoDB is not configured or unreachable).');
    }
    try {
      if (typeof col.createIndex === 'function' && !indexedCollections.has(col)) {
        indexedCollections.add(col);
        // Best-effort indexes; deterministic _id already enforces dedupe.
        Promise.allSettled([
          col.createIndex(
            { familyId: 1, deviceId: 1, userKeyHash: 1 },
            { unique: true },
          ),
          col.createIndex({ submittedAt: -1 }),
          col.createIndex({ deviceId: 1, submittedAt: -1 }),
        ]).catch(() => {});
      }
      return await fn(col);
    } catch (err) {
      if (err && err.code === 'validation_error') return validationError(err.message);
      if (err && err.code === 'encryption_not_configured') {
        return errorResult(503, 'encryption_not_configured', err.message);
      }
      if (err && err.code === 'decryption_failed') {
        return errorResult(500, 'decryption_failed', err.message);
      }
      return errorResult(503, 'store_unavailable',
        'Family Card submission store is unavailable (MongoDB is not configured or unreachable).');
    }
  }

  function requireSecrets() {
    const secrets = submissionSecrets(env, options);
    if (!secrets.length) {
      throw Object.assign(new Error(
        'Family Card submission storage needs an encryption secret '
        + '(set FAMILY_CARD_SUBMISSION_SECRET, COOKIE_ENCRYPTION_SECRET, '
        + 'SESSION_SECRET, EPASSPORT_STATE_SECRET, or ADMIN_PASSWORD).',
      ), { code: 'encryption_not_configured' });
    }
    return secrets;
  }

  function decryptPayload(doc) {
    const secrets = requireSecrets();
    for (const secret of secrets) {
      try {
        return decryptJsonBlob(doc.blob, secret);
      } catch { /* try the next configured secret */ }
    }
    throw Object.assign(new Error(
      'Stored Family Card submission cannot be decrypted; check the storage encryption secret.',
    ), { code: 'decryption_failed' });
  }

  async function save(body, device) {
    if (!device || typeof device.id !== 'string' || !device.id) {
      return errorResult(401, 'device_required',
        'An active bookmarklet device token is required.');
    }
    if (!isPlainObject(body)) return validationError('Request body must be a JSON object.');
    const unknown = Object.keys(body).filter((key) => !TOP_LEVEL_KEYS.has(key));
    if (unknown.length) {
      return validationError(`Unknown field: ${unknown[0]}.`);
    }

    let familyRaw;
    let submitResponseRaw;
    let bhataUserRaw;
    let familyIdRaw;
    let submittedAtRaw;
    let panelVersionRaw;
    try {
      familyRaw = pickAlias(body, ['family', 'family_data', 'familyData']);
      submitResponseRaw = pickAlias(body, ['submit_response', 'submitResponse']);
      bhataUserRaw = pickAlias(body, ['bhata_user', 'bhataUser']);
      familyIdRaw = pickAlias(body, ['family_id', 'familyId']);
      submittedAtRaw = pickAlias(body, ['submitted_at', 'submittedAt']);
      panelVersionRaw = pickAlias(body, ['panel_version', 'panelVersion']);
    } catch (err) {
      return validationError(err.message);
    }

    if (!isPlainObject(familyRaw) || !Object.keys(familyRaw).length) {
      return validationError('family must be a non-empty JSON object.');
    }
    if (submitResponseRaw !== undefined && !isPlainObject(submitResponseRaw)) {
      return validationError('submit_response must be a JSON object.');
    }
    if (submitResponseRaw
      && (submitResponseRaw.success === false
        || submitResponseRaw.ok === false
        || ['failed', 'failure', 'error'].includes(
          String(submitResponseRaw.status || '').toLowerCase(),
        ))) {
      return validationError('Only a successful final Submit may be stored.');
    }
    if (bhataUserRaw !== undefined && bhataUserRaw !== null
      && !isPlainObject(bhataUserRaw)) {
      return validationError('bhata_user must be a JSON object.');
    }
    if (panelVersionRaw !== undefined && panelVersionRaw !== null
      && (typeof panelVersionRaw !== 'string' || panelVersionRaw.length > 64)) {
      return validationError('panel_version must be a short string.');
    }
    const source = body.source === undefined || body.source === null || body.source === ''
      ? null : String(body.source).trim().toLowerCase();
    if (source !== null && !['normal', 'halnagad'].includes(source)) {
      return validationError("source must be 'normal' or 'halnagad'.");
    }

    const familyId = parseFamilyId(
      familyIdRaw ?? findNestedValue(submitResponseRaw, [
        'family_id', 'familyId', 'family_card_id', 'familyCardId', 'family_code',
      ]),
    );
    if (!familyId) return validationError('family_id is required and must be a valid ID.');
    const score = parseScore(
      body.score ?? findNestedValue(submitResponseRaw, [
        'score', 'pmt_score', 'pmtScore',
      ]),
    );
    if (score === null) {
      return validationError('score is required and must be a number from 0 to 1000.');
    }
    const submittedAt = parseSubmittedAt(submittedAtRaw, now());
    if (!submittedAt) return validationError('submitted_at must be a valid date.');

    const stats = { stripped: 0 };
    let family;
    let submitResponse;
    try {
      family = sanitizeSubmissionValue(familyRaw, stats);
      submitResponse = submitResponseRaw === undefined
        ? null : sanitizeSubmissionValue(submitResponseRaw, stats);
    } catch (err) {
      return validationError(err.message);
    }
    if (!isPlainObject(family) || !Object.keys(family).length) {
      return validationError('family must contain submitted data after sanitization.');
    }

    const bhataUser = sanitizeBhataUser(bhataUserRaw);
    const userKey = bhataUserKey(bhataUser);
    const userKeyHash = sha256(userKey);
    const id = `fcsub_${sha256(`${device.id}\0${userKey}\0${familyId}`)}`;
    const payload = {
      version: 1,
      family,
      submit_response: submitResponse,
      bhata_user: bhataUser,
    };
    const payloadJson = JSON.stringify(payload);
    const payloadBytes = Buffer.byteLength(payloadJson, 'utf8');
    if (payloadBytes > FAMILY_CARD_SUBMISSION_MAX_PAYLOAD_BYTES) {
      return errorResult(413, 'payload_too_large',
        'Submitted family JSON exceeds the storage size limit.');
    }

    return withStore(async (col) => {
      const secrets = requireSecrets();
      const existing = await col.findOne({ _id: id });
      const nowIso = new Date(now()).toISOString();
      const doc = {
        _id: id,
        version: 1,
        familyId,
        score,
        source,
        panelVersion: panelVersionRaw ? panelVersionRaw.trim() : null,
        deviceId: device.id,
        deviceName: typeof device.name === 'string' ? device.name.slice(0, 80) : null,
        userKeyHash,
        submittedAt,
        updatedAt: nowIso,
        payloadBytes,
        payloadHash: sha256(payloadJson),
        strippedFields: stats.stripped,
        blob: encryptJsonBlob(payload, secrets[0]),
      };
      const { _id, ...fields } = doc;
      const update = await col.updateOne(
        { _id: id },
        {
          $set: fields,
          $setOnInsert: { createdAt: existing?.createdAt || nowIso },
        },
        { upsert: true },
      );
      const created = !existing
        && Boolean(update && (update.upsertedCount === 1 || update.upsertedId));
      return result(created ? 201 : 200, {
        ok: true,
        created,
        submission: metadataView({
          ...doc,
          createdAt: existing?.createdAt || nowIso,
        }),
      });
    });
  }

  function parseListQuery(query = {}) {
    const limitRaw = query.limit === undefined ? 50 : Number(query.limit);
    const offsetRaw = query.offset === undefined ? 0 : Number(query.offset);
    if (!Number.isInteger(limitRaw) || limitRaw < 1 || limitRaw > 100) return null;
    if (!Number.isInteger(offsetRaw) || offsetRaw < 0 || offsetRaw > 100_000) return null;
    const filter = {};
    const familyId = query.family_id ?? query.familyId;
    const deviceId = query.device_id ?? query.deviceId;
    if (familyId !== undefined && familyId !== '') {
      const parsed = parseFamilyId(familyId);
      if (!parsed) return null;
      filter.familyId = parsed;
    }
    if (deviceId !== undefined && deviceId !== '') {
      if (typeof deviceId !== 'string' || deviceId.length > 128) return null;
      filter.deviceId = deviceId;
    }
    return { limit: limitRaw, offset: offsetRaw, filter };
  }

  async function findDocs(col, filter, limit, offset) {
    let cursor = col.find(filter);
    if (cursor && typeof cursor.sort === 'function') {
      cursor = cursor.sort({ submittedAt: -1, updatedAt: -1 });
    }
    if (cursor && typeof cursor.skip === 'function') cursor = cursor.skip(offset);
    if (cursor && typeof cursor.limit === 'function') cursor = cursor.limit(limit);
    const docs = await cursor.toArray();
    if (!cursor.sort) {
      docs.sort((a, b) => String(b.submittedAt).localeCompare(String(a.submittedAt)));
      return docs.slice(offset, offset + limit);
    }
    return docs;
  }

  async function adminList(query = {}) {
    const parsed = parseListQuery(query);
    if (!parsed) return validationError('Invalid list query.');
    return withStore(async (col) => {
      const docs = await findDocs(col, parsed.filter, parsed.limit, parsed.offset);
      let total = null;
      if (typeof col.countDocuments === 'function') {
        total = await col.countDocuments(parsed.filter);
      }
      return result(200, {
        ok: true,
        submissions: docs.map(metadataView),
        limit: parsed.limit,
        offset: parsed.offset,
        total,
      });
    });
  }

  function fullView(doc) {
    const payload = decryptPayload(doc);
    return {
      ...metadataView(doc),
      family: payload.family,
      submit_response: payload.submit_response || null,
      bhata_user: payload.bhata_user || null,
    };
  }

  async function adminRead(id) {
    if (typeof id !== 'string' || !/^fcsub_[a-f0-9]{64}$/.test(id)) {
      return errorResult(404, 'not_found', 'Family Card submission not found.');
    }
    return withStore(async (col) => {
      const doc = await col.findOne({ _id: id });
      if (!doc) {
        return errorResult(404, 'not_found', 'Family Card submission not found.');
      }
      return result(200, { ok: true, submission: fullView(doc) });
    });
  }

  async function adminExport(query = {}) {
    const parsed = parseListQuery({ ...query, limit: query.limit ?? 100 });
    if (!parsed) return validationError('Invalid export query.');
    return withStore(async (col) => {
      const docs = await findDocs(col, parsed.filter, parsed.limit, parsed.offset);
      return result(200, {
        ok: true,
        exported_at: new Date(now()).toISOString(),
        count: docs.length,
        submissions: docs.map(fullView),
      });
    });
  }

  return { save, adminList, adminRead, adminExport };
}

const defaultService = createFamilyCardSubmissionService();
export const familyCardSubmissionSave = (body, device) => defaultService.save(body, device);
export const familyCardSubmissionsAdminList = (query) => defaultService.adminList(query);
export const familyCardSubmissionAdminRead = (id) => defaultService.adminRead(id);
export const familyCardSubmissionsAdminExport = (query) => defaultService.adminExport(query);
