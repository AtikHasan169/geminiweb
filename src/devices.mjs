// Activation-key device control for the Family Card Pro bookmarklet panel.
//
// One admin-created device = one activation key. New keys are short
// (FCP-XXXXXX); legacy FCP-XXXX-XXXX-XXXX keys keep working.
// The panel activates with the key + a per-browser installationId and
// gets a signed device token; activating again (cache clear, new
// browser) rebinds the SAME device (counts/expiry preserved) and bumps
// sessionVersion, which invalidates the previous browser's token.
// Devices live in MongoDB collection "bookmarklet_devices" so they
// survive redeploys; when MongoDB is not configured or unreachable every
// endpoint answers 503 store_unavailable — never a silent allow.
// Only the SHA-256 hash of the key is stored (plus prefix/last4 for the
// admin list); the plaintext key is returned exactly once, at create /
// regenerate. Keys and tokens are never logged. The panel may also send
// the logged-in bhata user ({id,name,role,mobile?} — never passwords,
// cookies or Bearer tokens; only those fields are kept), bhata sidebar
// counts, and a hashed family/application fingerprint for work counting
// (only the hash is received/stored; raw citizen identifiers are ignored).
import crypto from 'node:crypto';
import {
  decryptJsonBlob, encryptJsonBlob, ensureMongoIndexesOnce,
  getMongoCollection,
  storageSecretFromEnv, storageSecretsFromEnv,
} from './mongo.mjs';

export const DEVICE_COLLECTION = 'bookmarklet_devices';

// Unambiguous alphabet: no 0/O, 1/I/L.
const KEY_ALPHABET = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789';
const KEY_RE = /^FCP-[ABCDEFGHJKMNPQRSTUVWXYZ23456789]{6}$/;
const LEGACY_KEY_RE = /^FCP-[ABCDEFGHJKMNPQRSTUVWXYZ23456789]{4}-[ABCDEFGHJKMNPQRSTUVWXYZ23456789]{4}-[ABCDEFGHJKMNPQRSTUVWXYZ23456789]{4}$/;
const EVENT_COUNT_FIELD = {
  autofill: 'work',
  extract: 'extract',
  identity_check: 'identityCheck',
};
// Idempotency memory per device; oldest ids fall off beyond this.
const MAX_STORED_EVENT_IDS = 2000;
// Token expiry is a sanity bound only — status/event always re-validate
// binding, off/expired state and sessionVersion against MongoDB, so a
// long token life cannot outlive an admin off/expire/regenerate/unbind.
const TOKEN_TTL_MS = 10 * 365 * 24 * 60 * 60 * 1000;
// lastSeenAt writes are throttled so status polling is not a Mongo write
// per poll.
const LAST_SEEN_WRITE_MS = 60_000;
// Distinct bhata accounts remembered per device, sidebar-count history
// entries (change-only, at most one per day) and work fingerprints.
const MAX_BHATA_ACCOUNTS = 25;
const MAX_SIDEBAR_HISTORY = 90;
const MAX_FINGERPRINTS = 2000;
const MAX_DAILY_STATS = 1000;
const SIDEBAR_FIELDS = [
  'draftNew', 'draftTransferred', 'submittedNew', 'submittedTransferred', 'unlisted',
];

const EPHEMERAL_SECRET = crypto.randomBytes(32).toString('hex');

// Live-socket hooks (device-socket.mjs hub, wired in server.mjs):
// onChange(evt) mirrors device writes to Admin/panel sockets;
// isOnline(id, lastSeenAt) returns socket presence (true/false) or
// null to fall back to the heartbeat window.
let liveHooks = { onChange: null, isOnline: null };
export function setDeviceLiveHooks(hooks) {
  liveHooks = {
    onChange: hooks && typeof hooks.onChange === 'function' ? hooks.onChange : null,
    isOnline: hooks && typeof hooks.isOnline === 'function' ? hooks.isOnline : null,
  };
}

export function generateDeviceKey() {
  const chars = [];
  while (chars.length < 6) {
    for (const byte of crypto.randomBytes(12)) {
      // Rejection sampling keeps every alphabet char equally likely.
      if (byte < 248) chars.push(KEY_ALPHABET[byte % KEY_ALPHABET.length]);
      if (chars.length === 6) break;
    }
  }
  return `FCP-${chars.join('')}`;
}

// Accept the key as typed/pasted: any case, spaces, missing dashes, and
// the FCP prefix optional. Both the new short key and legacy long keys
// normalize to the exact stored form that was hashed at create time.
export function normalizeDeviceKey(key) {
  if (typeof key !== 'string') return '';
  const compact = key.toUpperCase().replace(/[^A-Z0-9]/g, '');
  const raw = compact.startsWith('FCP') ? compact.slice(3) : compact;
  if (raw.length === 6) {
    const normalized = `FCP-${raw}`;
    return KEY_RE.test(normalized) ? normalized : '';
  }
  if (raw.length === 12) {
    const normalized = `FCP-${raw.slice(0, 4)}-${raw.slice(4, 8)}-${raw.slice(8, 12)}`;
    return LEGACY_KEY_RE.test(normalized) ? normalized : '';
  }
  return '';
}

function keyDisplayParts(key) {
  // For a short key, showing the first characters plus last4 would reveal
  // nearly the whole key in the Admin list; show only FCP- + last4.
  return {
    keyPrefix: KEY_RE.test(key) ? 'FCP-' : key.slice(0, 8),
    keyLast4: key.slice(-4),
  };
}

export function hashDeviceKey(normalizedKey) {
  return crypto.createHash('sha256').update(normalizedKey, 'utf8').digest('hex');
}

// Per-device e-Passport API key: attached to the existing device record
// (same device id, no separate identity system). Only the SHA-256 hash
// is stored; the plaintext is returned once at create/regenerate.
export const EPASSPORT_API_KEY_PREFIX = 'gw_ep_';
export function generateEpassportApiKey() {
  return EPASSPORT_API_KEY_PREFIX + crypto.randomBytes(32).toString('base64url');
}
export function hashEpassportApiKey(key) {
  return crypto.createHash('sha256').update(String(key).trim(), 'utf8').digest('hex');
}
export function isEpassportApiKeyCandidate(value) {
  return typeof value === 'string'
    && /^gw_ep_[A-Za-z0-9_-]{32,}$/.test(value.trim());
}

function result(status, payload) {
  return { status, payload };
}

function errorResult(status, code, error) {
  return result(status, { ok: false, error, code });
}

function storeUnavailable() {
  return errorResult(503, 'store_unavailable',
    'Device store is unavailable (MongoDB is not configured or unreachable).');
}

function isPlainObject(v) {
  return v !== null && typeof v === 'object' && !Array.isArray(v);
}

function parseExpiresAt(value) {
  // Returns {expiresAt: ISO|null} or {error}.
  if (value === null || value === undefined || value === '') return { expiresAt: null };
  if (typeof value !== 'string' && typeof value !== 'number') return { error: true };
  const ms = typeof value === 'number' ? value : Date.parse(value);
  if (!Number.isFinite(ms)) return { error: true };
  return { expiresAt: new Date(ms).toISOString() };
}


// Whitelist-only: a bhataUser carrying password/cookie/token fields has
// them dropped here, never stored.
export function sanitizeBhataUser(raw) {
  if (!isPlainObject(raw)) return null;
  const text = (value, max) => (typeof value === 'string' ? value.trim().slice(0, max) : '');
  const id = (typeof raw.id === 'string' || typeof raw.id === 'number')
    ? String(raw.id).trim().slice(0, 64) : '';
  const username = text(raw.username, 64);
  const name = text(raw.name, 80) || text(raw.fullName, 80);
  const role = text(raw.role, 40);
  const mobileRaw = (typeof raw.mobile === 'string' || typeof raw.mobile === 'number')
    ? String(raw.mobile).trim() : '';
  const mobile = /^\+?\d{6,15}$/.test(mobileRaw) ? mobileRaw : null;
  const emailRaw = text(raw.email, 120);
  const email = /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(emailRaw) ? emailRaw : null;
  if (!id && !name && !username) return null;
  // Whitelist only: password/OTP/cookie/Bearer/token/session or any
  // other field the panel might include is dropped, never stored.
  return {
    id: id || null,
    username: username || null,
    name: name || null,
    fullName: name || null,
    role: role || null,
    mobile,
    email,
    area: text(raw.area, 80) || null,
    union: text(raw.union, 80) || null,
    upazila: text(raw.upazila, 80) || null,
    district: text(raw.district, 80) || null,
  };
}

export function sanitizeSidebarCounts(raw) {
  if (!isPlainObject(raw)) return null;
  const counts = {};
  let any = false;
  for (const field of SIDEBAR_FIELDS) {
    const value = raw[field];
    if (typeof value === 'number' && Number.isFinite(value) && value >= 0) {
      counts[field] = Math.min(Math.floor(value), 1_000_000_000);
      any = true;
    } else {
      counts[field] = null;
    }
  }
  return any ? counts : null;
}

// Only a hash may be stored. Raw-looking values (a bare number such as a
// NID/BRN/phone, a date) are ignored, so the event falls back to plain
// eventId counting and nothing raw is persisted.
export function sanitizeFingerprint(raw) {
  if (typeof raw !== 'string') return null;
  const fingerprint = raw.trim();
  if (fingerprint.length < 16 || fingerprint.length > 128) return null;
  if (!/^[A-Za-z0-9+/=:_-]+$/.test(fingerprint)) return null;
  if (/^\+?[\d\s-]+$/.test(fingerprint)) return null;
  return fingerprint;
}

function bhataUserKey(user) {
  if (!user) return 'unknown';
  return user.id || (user.username ? `user:${user.username}` : null)
    || (user.name ? `name:${user.name}` : 'unknown');
}

function sidebarDelta(bucket) {
  if (!bucket || !bucket.first || !bucket.latest) return null;
  const delta = {};
  for (const field of SIDEBAR_FIELDS) {
    const first = bucket.first.counts[field];
    const latest = bucket.latest.counts[field];
    delta[field] = (first === null || latest === null) ? null : latest - first;
  }
  return delta;
}


export function dhakaDate(ms) {
  return new Intl.DateTimeFormat('en-CA', {
    timeZone: 'Asia/Dhaka', year: 'numeric', month: '2-digit', day: '2-digit',
  }).format(new Date(ms));
}

function shiftDate(dateStr, days) {
  const ms = Date.parse(`${dateStr}T00:00:00.000Z`) + days * 24 * 60 * 60 * 1000;
  return new Date(ms).toISOString().slice(0, 10);
}

function daysBetween(fromDate, toDate) {
  return Math.round(
    (Date.parse(`${toDate}T00:00:00.000Z`) - Date.parse(`${fromDate}T00:00:00.000Z`))
    / (24 * 60 * 60 * 1000),
  );
}

function round2(value) {
  return Math.round(value * 100) / 100;
}

function deltaCounts(latest, base) {
  if (!latest || !base) return null;
  const delta = {};
  for (const field of SIDEBAR_FIELDS) {
    delta[field] = (latest[field] === null || base[field] === null)
      ? null : latest[field] - base[field];
  }
  return delta;
}


const LOCATION_STATUSES = new Set(['granted', 'denied', 'unavailable', 'timeout']);
const LOCATION_WRITE_MS = 5 * 60_000;

// Whitelist-only device location. Coordinates are validated here and
// encrypted before storage; they are never logged or returned to the
// panel (Admin view only).
export function sanitizeDeviceLocation(raw, nowMs = Date.now()) {
  if (!isPlainObject(raw)) return null;
  const status = typeof raw.status === 'string' ? raw.status.trim().toLowerCase() : '';
  if (!LOCATION_STATUSES.has(status)) return null;
  let timestamp = null;
  const rawTs = raw.timestamp ?? raw.at ?? raw.capturedAt;
  const tsMs = typeof rawTs === 'number' ? rawTs
    : (typeof rawTs === 'string' ? Date.parse(rawTs) : NaN);
  if (Number.isFinite(tsMs) && tsMs > 0 && tsMs <= nowMs + 5 * 60_000
      && tsMs >= nowMs - 7 * 24 * 60 * 60_000) {
    timestamp = new Date(tsMs).toISOString();
  }
  if (status !== 'granted') return { status, timestamp };
  const latitude = Number(raw.latitude ?? raw.lat);
  const longitude = Number(raw.longitude ?? raw.lng ?? raw.lon);
  const accuracy = Number(raw.accuracy);
  if (!Number.isFinite(latitude) || latitude < -90 || latitude > 90
      || !Number.isFinite(longitude) || longitude < -180 || longitude > 180) {
    return null;
  }
  return {
    status,
    latitude,
    longitude,
    accuracy: Number.isFinite(accuracy) && accuracy >= 0
      ? Math.min(accuracy, 100_000) : null,
    timestamp,
  };
}

export function createDeviceService(options = {}) {
  const env = options.env || process.env;
  const now = typeof options.now === 'function' ? options.now : () => Date.now();
  const rateLimitMax = options.rateLimitMaxFailures ?? 10;
  const rateLimitWindowMs = options.rateLimitWindowMs ?? 10 * 60_000;
  const generateKey = typeof options.generateKey === 'function'
    ? options.generateKey : generateDeviceKey;
  const failuresByIp = new Map();
  // Serialize all operations in-process: activation/event/admin are
  // read-modify-write on one document, and the queue keeps concurrent
  // panel calls from losing a count or a sessionVersion bump.
  let queue = Promise.resolve();
  function enqueue(fn) {
    const run = queue.then(fn, fn);
    queue = run.then(() => undefined, () => undefined);
    return run;
  }

  function secret() {
    if (options.secret) return String(options.secret);
    // Existing derivation chain (SESSION_SECRET / EPASSPORT_STATE_SECRET /
    // APP_PASSWORD / …). With no secret configured at all, tokens are
    // signed with a per-process key: devices/keys still persist in
    // MongoDB, browsers just re-activate after a restart.
    return storageSecretFromEnv(env) || EPHEMERAL_SECRET;
  }


  function locationSecrets() {
    // Server-only secrets only: panel-held APP/GATEWAY passwords must
    // never be able to decrypt device coordinates.
    const secrets = [];
    if (options.locationSecret) secrets.push(String(options.locationSecret));
    for (const name of [
      'DEVICE_LOCATION_SECRET', 'COOKIE_ENCRYPTION_SECRET',
      'SESSION_SECRET', 'EPASSPORT_STATE_SECRET',
    ]) {
      const value = env && typeof env[name] === 'string' ? env[name].trim() : '';
      if (value && !secrets.includes(value)) secrets.push(value);
    }
    return secrets;
  }

  function decryptLastLocation(doc) {
    if (!doc || typeof doc.lastLocationBlob !== 'string' || !doc.lastLocationBlob) {
      return doc && doc.lastLocationStatus
        ? { status: doc.lastLocationStatus, timestamp: doc.lastLocationAt || null }
        : null;
    }
    for (const value of locationSecrets()) {
      try {
        const parsed = decryptJsonBlob(doc.lastLocationBlob, value);
        const clean = sanitizeDeviceLocation(parsed, now() + 8 * 24 * 60 * 60_000);
        if (clean) return { ...clean, timestamp: clean.timestamp || doc.lastLocationAt || null };
      } catch { /* try next configured secret */ }
    }
    return doc.lastLocationStatus
      ? { status: doc.lastLocationStatus, timestamp: doc.lastLocationAt || null }
      : null;
  }

  // Returns true when doc changed. Throttled: identical/near-identical
  // reports inside 5 minutes do not rewrite Mongo or notify Admin.
  function recordLocation(doc, rawLocation) {
    const location = sanitizeDeviceLocation(rawLocation, now());
    if (!location) return false;
    const secrets = locationSecrets();
    if (!secrets.length) return false; // never store coordinates plaintext
    const previous = decryptLastLocation(doc);
    const receivedAt = new Date(now()).toISOString();
    const capturedAt = location.timestamp || receivedAt;
    if (previous && previous.status === location.status
        && doc.lastLocationAt
        && now() - Date.parse(doc.lastLocationAt) < LOCATION_WRITE_MS) {
      if (location.status !== 'granted') return false;
      if (Math.abs((previous.latitude ?? 999) - location.latitude) < 0.0001
          && Math.abs((previous.longitude ?? 999) - location.longitude) < 0.0001) {
        return false;
      }
    }
    doc.lastLocationBlob = encryptJsonBlob(
      { ...location, timestamp: capturedAt }, secrets[0]);
    doc.lastLocationStatus = location.status;
    doc.lastLocationAt = capturedAt;
    doc.updatedAt = receivedAt;
    return true;
  }

  function tokenKey() {
    return crypto.createHmac('sha256', secret())
      .update('geminiweb-device-token').digest();
  }

  function issueToken(doc) {
    const body = Buffer.from(JSON.stringify({
      d: doc._id,
      v: doc.sessionVersion,
      iat: Math.floor(now() / 1000),
      exp: Math.floor((now() + TOKEN_TTL_MS) / 1000),
    }), 'utf8').toString('base64url');
    const sig = crypto.createHmac('sha256', tokenKey()).update(body).digest('base64url');
    return `${body}.${sig}`;
  }

  function parseToken(token) {
    if (!token || typeof token !== 'string') return null;
    const parts = token.trim().split('.');
    if (parts.length !== 2) return null;
    const [body, sig] = parts;
    const expected = crypto.createHmac('sha256', tokenKey()).update(body).digest();
    const given = Buffer.from(sig, 'base64url');
    if (given.length !== expected.length || !crypto.timingSafeEqual(given, expected)) {
      return null;
    }
    let payload;
    try {
      payload = JSON.parse(Buffer.from(body, 'base64url').toString('utf8'));
    } catch {
      return null;
    }
    if (!payload || typeof payload.d !== 'string'
      || !Number.isInteger(payload.v)
      || !Number.isFinite(payload.exp)
      || payload.exp * 1000 <= now()) {
      return null;
    }
    return payload;
  }

  async function collection() {
    if (options.collection) return options.collection;
    if (typeof options.getCollection === 'function') return options.getCollection();
    return getMongoCollection(DEVICE_COLLECTION, env);
  }

  // Runs fn(collection); any store problem becomes 503 store_unavailable.
  async function withStore(fn) {
    let col;
    try {
      col = await collection();
    } catch {
      return storeUnavailable();
    }
    if (!col) return storeUnavailable();
    try {
      // Lookup by key hash; ensure the index once per process/
      // collection, without blocking use on a failed index build.
      void ensureMongoIndexesOnce(DEVICE_COLLECTION, col, [
        [{ keyHash: 1 }, { unique: true }],
        // Sparse: most devices have no e-Passport API key yet.
        [{ epassportApiKeyHash: 1 }, { unique: true, sparse: true }],
      ]);
      return await fn(col);
    } catch {
      return storeUnavailable();
    }
  }

  function computedStatus(doc) {
    if (doc.status === 'off') return 'off';
    if (doc.expiresAt && Date.parse(doc.expiresAt) <= now()) return 'expired';
    return 'active';
  }

  function countsOf(doc) {
    const c = isPlainObject(doc.counts) ? doc.counts : {};
    return {
      work: Number(c.work) || 0,
      extract: Number(c.extract) || 0,
      identityCheck: Number(c.identityCheck) || 0,
    };
  }

  function publicDevice(doc) {
    return {
      id: doc._id,
      name: doc.name,
      status: computedStatus(doc),
      expiresAt: doc.expiresAt || null,
      counts: countsOf(doc),
    };
  }

  // Daily rows for one bhata user with change-that-day (vs previous
  // day's latest, or the baseline on the first day) and change since
  // activation (vs the baseline counts).
  function computeDailyStats(doc, key, bucket) {
    const baselineCounts = bucket && bucket.first ? bucket.first.counts : null;
    const entries = (Array.isArray(doc.dailyStats) ? doc.dailyStats : [])
      .filter((e) => (e.bhataUserId || 'unknown') === key
        || (key !== 'unknown' && e.bhataUserId === key))
      .sort((a, b) => a.date.localeCompare(b.date));
    let previousLatest = baselineCounts;
    return entries.map((entry) => {
      const latest = entry.latestSidebarCounts || null;
      const row = {
        date: entry.date,
        bhataUserId: entry.bhataUserId || null,
        sidebarCounts: latest,
        firstSidebarCounts: entry.firstSidebarCounts || null,
        changeThatDay: deltaCounts(latest, previousLatest),
        changeSinceActivation: deltaCounts(latest, baselineCounts),
        counts: {
          work: Number(entry.counts?.work) || 0,
          extract: Number(entry.counts?.extract) || 0,
          identityCheck: Number(entry.counts?.identityCheck) || 0,
        },
        lastSeenAt: entry.lastSeenAt || null,
      };
      if (latest) previousLatest = latest;
      return row;
    });
  }

  function computeBeforeAfter(doc, key, bucket) {
    const prev = isPlainObject(doc.previousWorkByUser)
      ? doc.previousWorkByUser[key] : null;
    const baselineCounts = bucket && bucket.first ? bucket.first.counts : null;
    const activatedAt = bucket ? (bucket.activatedAt || (bucket.first && bucket.first.at)) : null;
    let previousDays = null;
    if (prev && Number(prev.workingDays) > 0) {
      previousDays = Number(prev.workingDays);
    } else if (prev && prev.startDate && activatedAt) {
      const days = daysBetween(prev.startDate, dhakaDate(Date.parse(activatedAt)));
      if (days > 0) previousDays = days;
    }
    const submittedTotal = (c) => (c && c.submittedNew !== null && c.submittedTransferred !== null)
      ? c.submittedNew + c.submittedTransferred : null;
    const baseTotal = submittedTotal(baselineCounts);
    const latestCounts = bucket && bucket.latest ? bucket.latest.counts : null;
    const latestTotal = submittedTotal(latestCounts);
    const deltaTotal = (baseTotal !== null && latestTotal !== null)
      ? latestTotal - baseTotal : null;
    const daysSinceActivation = activatedAt
      ? Math.max(1, daysBetween(dhakaDate(Date.parse(activatedAt)), dhakaDate(now())) + 1)
      : null;
    const perDay = (value, days) => (value === null || !days) ? null : round2(value / days);
    const fieldDelta = (field) => (baselineCounts && latestCounts
      && baselineCounts[field] !== null && latestCounts[field] !== null)
      ? latestCounts[field] - baselineCounts[field] : null;
    const beforePerDay = perDay(baseTotal, previousDays);
    const afterPerDay = perDay(deltaTotal, daysSinceActivation);
    const improvementPercent = (beforePerDay !== null && afterPerDay !== null && beforePerDay > 0)
      ? round2(((afterPerDay - beforePerDay) / beforePerDay) * 100) : null;
    return {
      previousDays,
      needsPreviousDays: !previousDays,
      beforePerDay,
      beforeSubmittedNewPerDay: perDay(
        baselineCounts ? baselineCounts.submittedNew : null, previousDays),
      beforeSubmittedTransferredPerDay: perDay(
        baselineCounts ? baselineCounts.submittedTransferred : null, previousDays),
      afterPerDay,
      afterSubmittedNewPerDay: perDay(fieldDelta('submittedNew'), daysSinceActivation),
      afterSubmittedTransferredPerDay: perDay(
        fieldDelta('submittedTransferred'), daysSinceActivation),
      daysSinceActivation,
      improvementPercent,
      perDayChange: (beforePerDay !== null && afterPerDay !== null)
        ? round2(afterPerDay - beforePerDay) : null,
      headline: (beforePerDay !== null && afterPerDay !== null)
        ? `Before ${beforePerDay}/day -> With bookmarklet ${afterPerDay}/day (${
          improvementPercent === null ? '—'
            : `${improvementPercent >= 0 ? '+' : ''}${improvementPercent}%`})`
        : null,
    };
  }


  // Previous / now / change with before-and-after rates per day, for
  // each of the five bhata sidebar counts and the panel totals (panel
  // "before" is 0: there was no bookmarklet).
  function computeRateTable(doc, bucket, beforeAfter) {
    const baselineCounts = bucket && bucket.first ? bucket.first.counts : null;
    const latestCounts = bucket && bucket.latest ? bucket.latest.counts : null;
    const previousDays = beforeAfter.previousDays;
    let daysSinceActivation = beforeAfter.daysSinceActivation;
    if (!daysSinceActivation) {
      const since = doc.boundAt || doc.createdAt;
      daysSinceActivation = since
        ? Math.max(1, daysBetween(dhakaDate(Date.parse(since)), dhakaDate(now())) + 1)
        : 1;
    }
    const rate = (value, days) => (value === null || !days) ? null : round2(value / days);
    const rows = SIDEBAR_FIELDS.map((field) => {
      const previous = baselineCounts ? baselineCounts[field] : null;
      const nowValue = latestCounts ? latestCounts[field] : null;
      const change = (previous === null || nowValue === null) ? null : nowValue - previous;
      const beforeRatePerDay = rate(previous, previousDays);
      const afterRatePerDay = rate(change, daysSinceActivation);
      return {
        key: field,
        previous,
        now: nowValue,
        change,
        beforeRatePerDay,
        afterRatePerDay,
        rateChange: (beforeRatePerDay === null || afterRatePerDay === null)
          ? null : round2(afterRatePerDay - beforeRatePerDay),
      };
    });
    const totals = countsOf(doc);
    for (const field of ['work', 'extract', 'identityCheck']) {
      const afterRatePerDay = rate(totals[field], daysSinceActivation);
      rows.push({
        key: field,
        previous: 0,
        now: totals[field],
        change: totals[field],
        beforeRatePerDay: 0,
        afterRatePerDay,
        rateChange: afterRatePerDay,
      });
    }
    return rows;
  }

  function computeProgress(doc, key, bucket, daily) {
    const today = dhakaDate(now());
    const byDate = new Map(daily.map((d) => [d.date, d]));
    const workOn = (date) => byDate.get(date)?.counts.work || 0;
    const last7Days = Array.from({ length: 7 }, (_, i) => {
      const date = shiftDate(today, i - 6);
      const row = byDate.get(date);
      return {
        date,
        work: row ? row.counts.work : 0,
        submittedNewDelta: row && row.changeThatDay
          ? row.changeThatDay.submittedNew : null,
      };
    });
    const firstDate = daily.length ? daily[0].date : null;
    const windowDays = firstDate
      ? Math.max(1, Math.min(7, daysBetween(firstDate, today) + 1)) : 7;
    const sevenDayTotal = last7Days.reduce((sum, d) => sum + d.work, 0);
    const sevenDayAverageWork = round2(sevenDayTotal / windowDays);
    let bestDay = null;
    for (const row of daily) {
      if (!bestDay || row.counts.work > bestDay.work) {
        bestDay = { date: row.date, work: row.counts.work };
      }
    }
    let streakDays = 0;
    let cursor = workOn(today) > 0 ? today : shiftDate(today, -1);
    while (workOn(cursor) > 0) {
      streakDays += 1;
      cursor = shiftDate(cursor, -1);
    }
    // Trend over completed days only, so a partial today cannot look
    // like a fall every morning.
    const completedSum = (fromOffset) => [0, 1, 2]
      .reduce((sum, i) => sum + workOn(shiftDate(today, fromOffset - i)), 0);
    const recentCompleted = completedSum(-1);
    const priorCompleted = completedSum(-4);
    const enoughHistory = firstDate && daysBetween(firstDate, shiftDate(today, -6)) >= 0;
    let trend = 'unknown';
    if (enoughHistory && priorCompleted > 0) {
      const ratio = recentCompleted / priorCompleted;
      trend = ratio < 0.8 ? 'falling' : ratio > 1.2 ? 'rising' : 'steady';
    } else if (enoughHistory && priorCompleted === 0 && recentCompleted > 0) {
      trend = 'rising';
    }
    const totals = countsOf(doc);
    const todayRow = byDate.get(today);
    const delta = sidebarDelta(bucket);
    return {
      todayWork: workOn(today),
      yesterdayWork: workOn(shiftDate(today, -1)),
      last7Days,
      sevenDayAverageWork,
      bestDay,
      activeDays: daily.filter((d) => d.counts.work > 0).length,
      activeDaysLast7: last7Days.filter((d) => d.work > 0).length,
      streakDays,
      extractToAutofillRatio: totals.work > 0 ? round2(totals.extract / totals.work) : null,
      identityChecks: totals.identityCheck,
      identityChecksToday: todayRow ? todayRow.counts.identityCheck : 0,
      trend,
      flags: {
        noWorkToday: workOn(today) === 0,
        slowToday: workOn(today) > 0 && sevenDayAverageWork > 0
          && workOn(today) < sevenDayAverageWork * 0.5,
        fallingTrend: trend === 'falling',
      },
      draftVsSubmitted: {
        draftNewDeltaSinceActivation: delta ? delta.draftNew : null,
        draftTransferredDeltaSinceActivation: delta ? delta.draftTransferred : null,
        submittedNewDeltaSinceActivation: delta ? delta.submittedNew : null,
        submittedTransferredDeltaSinceActivation: delta ? delta.submittedTransferred : null,
        draftNewChangeToday: todayRow?.changeThatDay?.draftNew ?? null,
        submittedNewChangeToday: todayRow?.changeThatDay?.submittedNew ?? null,
      },
      beforeAfter: computeBeforeAfter(doc, key, bucket),
    };
  }

  function adminDevice(doc) {
    const buckets = isPlainObject(doc.sidebarCountsByUser) ? doc.sidebarCountsByUser : {};
    const lastKey = bhataUserKey(doc.lastBhataUser);
    const lastBucket = buckets[lastKey] || null;
    const daily = computeDailyStats(doc, lastKey, lastBucket);
    const today = dhakaDate(now());
    const todayRow = daily.find((d) => d.date === today);
    const history = (Array.isArray(doc.bhataAccountHistory) ? doc.bhataAccountHistory : [])
      .map((entry) => {
        const bucket = buckets[bhataUserKey(entry)] || null;
        return {
          ...entry,
          sidebarCounts: bucket && bucket.latest ? bucket.latest.counts : null,
          sidebarCountsDelta: sidebarDelta(bucket),
          sidebarCountsUpdatedAt: bucket && bucket.latest ? bucket.latest.at : null,
          baseline: bucket && bucket.first
            ? { counts: bucket.first.counts, at: bucket.first.at } : null,
          dailyStats: computeDailyStats(doc, bhataUserKey(entry), bucket),
        };
      });
    return {
      id: doc._id,
      name: doc.name,
      keyPrefix: doc.keyPrefix,
      keyLast4: doc.keyLast4,
      status: computedStatus(doc),
      expiresAt: doc.expiresAt || null,
      createdAt: doc.createdAt,
      lastSeenAt: doc.lastSeenAt || null,
      online: (() => {
        const socketOnline = typeof options.isDeviceSocketOnline === 'function'
          ? options.isDeviceSocketOnline(doc._id, doc.lastSeenAt || null)
          : (liveHooks.isOnline ? liveHooks.isOnline(doc._id, doc.lastSeenAt || null) : null);
        if (socketOnline !== null && socketOnline !== undefined) return Boolean(socketOnline);
        return Boolean(doc.lastSeenAt
          && now() - Date.parse(doc.lastSeenAt) <= 3 * 60_000);
      })(),
      lastSeenAgoSeconds: doc.lastSeenAt
        ? Math.max(0, Math.floor((now() - Date.parse(doc.lastSeenAt)) / 1000)) : null,
      installationId: doc.installationId ? String(doc.installationId).slice(0, 8) : null,
      boundAt: doc.boundAt || null,
      counts: countsOf(doc),
      epassportApiKey: {
        configured: Boolean(doc.epassportApiKeyHash),
        prefix: doc.epassportApiKeyPrefix || null,
        last4: doc.epassportApiKeyLast4 || null,
        createdAt: doc.epassportApiKeyCreatedAt || null,
        lastUsedAt: doc.epassportApiKeyLastUsedAt || null,
        usageCount: Number(doc.epassportApiKeyUsageCount) || 0,
      },
      lastWorkAt: doc.lastWorkAt || null,
      lastLocation: decryptLastLocation(doc),
      lastBhataUser: doc.lastBhataUser || null,
      bhataAccountHistory: history,
      fingerprintCount: Array.isArray(doc.fingerprints) ? doc.fingerprints.length : 0,
      sidebarCounts: lastBucket && lastBucket.latest ? lastBucket.latest.counts : null,
      sidebarCountsFirst: lastBucket && lastBucket.first ? lastBucket.first.counts : null,
      sidebarCountsDelta: sidebarDelta(lastBucket),
      sidebarCountsUpdatedAt: lastBucket && lastBucket.latest ? lastBucket.latest.at : null,
      // First-activation snapshot, labelled in the UI as the previous
      // (before activation) baseline; admin-editable via PATCH baseline.
      baseline: lastBucket && lastBucket.first
        ? { counts: lastBucket.first.counts, at: lastBucket.first.at } : null,
      previousWork: isPlainObject(doc.previousWorkByUser)
        ? (doc.previousWorkByUser[lastKey] || null) : null,
      dailyStats: daily,
      todayWork: todayRow ? todayRow.counts.work : 0,
      submittedNewChangeToday: todayRow?.changeThatDay?.submittedNew ?? null,
      submittedNewChangeSinceActivation:
        todayRow?.changeSinceActivation?.submittedNew
        ?? (sidebarDelta(lastBucket) ? sidebarDelta(lastBucket).submittedNew : null),
      progress: (() => {
        const progress = computeProgress(doc, lastKey, lastBucket, daily);
        progress.rateTable = computeRateTable(doc, lastBucket, progress.beforeAfter);
        return progress;
      })(),
      rateTable: computeRateTable(
        doc, lastBucket, computeBeforeAfter(doc, lastKey, lastBucket)),
    };
  }

  async function save(col, doc) {
    const { _id, ...fields } = doc;
    await col.updateOne({ _id }, { $set: fields });
  }

  async function touchLastSeen(col, doc) {
    const nowMs = now();
    const last = doc.lastSeenAt ? Date.parse(doc.lastSeenAt) : 0;
    if (nowMs - last < LAST_SEEN_WRITE_MS) return false;
    doc.lastSeenAt = new Date(nowMs).toISOString();
    doc.updatedAt = doc.lastSeenAt;
    await save(col, doc);
    return true;
  }

  // Mirror a successful write to the live socket hub (Admin feed +
  // instant panel control). Snapshots are computed here so the hub
  // never re-enters the service queue. Never throws into the caller.
  function notifyChange(doc, kind) {
    const hook = typeof options.onDeviceChange === 'function'
      ? options.onDeviceChange : liveHooks.onChange;
    if (!hook) return;
    try {
      const status = computedStatus(doc);
      hook({
        kind,
        device: adminDevice(doc),
        publicDevice: publicDevice(doc),
        code: status === 'off' ? 'device_off'
          : status === 'expired' ? 'device_expired' : '',
      });
    } catch { /* live mirror must never break the write */ }
  }

  function notifyDeleted(id) {
    const hook = typeof options.onDeviceChange === 'function'
      ? options.onDeviceChange : liveHooks.onChange;
    if (!hook) return;
    try { hook({ kind: 'delete', deletedId: id }); } catch { /* ignore */ }
  }


  // Records the bhata account + sidebar counts carried by a panel call.
  // Returns true when the document changed enough to need a save (account
  // switch, new account, changed counts, or the last-seen throttle).
  function recordPresence(doc, rawBhataUser, rawSidebarCounts, rawLocation) {
    const nowMs = now();
    const nowIso = new Date(nowMs).toISOString();
    let changed = recordLocation(doc, rawLocation);
    const user = sanitizeBhataUser(rawBhataUser);
    if (user) {
      const key = bhataUserKey(user);
      const history = Array.isArray(doc.bhataAccountHistory) ? doc.bhataAccountHistory : [];
      let entry = history.find((h) => bhataUserKey(h) === key);
      if (!entry) {
        entry = {
          id: user.id, username: user.username, name: user.name,
          fullName: user.fullName, role: user.role, mobile: user.mobile,
          email: user.email, area: user.area, union: user.union,
          upazila: user.upazila, district: user.district,
          firstSeenAt: nowIso, lastSeenAt: nowIso,
        };
        history.push(entry);
        changed = true;
      } else {
        for (const field of ['username', 'name', 'fullName', 'role', 'mobile',
          'email', 'area', 'union', 'upazila', 'district']) {
          if (user[field] && entry[field] !== user[field]) {
            entry[field] = user[field];
            changed = true;
          }
        }
        if (nowMs - Date.parse(entry.lastSeenAt || 0) >= LAST_SEEN_WRITE_MS) {
          entry.lastSeenAt = nowIso;
          changed = true;
        }
      }
      // Cap distinct accounts, evicting the least recently seen (never
      // the current one).
      while (history.length > MAX_BHATA_ACCOUNTS) {
        const evictAt = history
          .map((h, i) => [Date.parse(h.lastSeenAt || 0), i])
          .filter(([, i]) => bhataUserKey(history[i]) !== key)
          .sort((a, b) => a[0] - b[0])[0][1];
        history.splice(evictAt, 1);
      }
      doc.bhataAccountHistory = history;
      if (bhataUserKey(doc.lastBhataUser) !== key || changed) {
        doc.lastBhataUser = {
          id: user.id || entry.id || null,
          username: user.username || entry.username || null,
          name: user.name || entry.name || null,
          fullName: user.fullName || entry.fullName || entry.name || null,
          role: user.role || entry.role || null,
          mobile: user.mobile || entry.mobile || null,
          email: user.email || entry.email || null,
          area: user.area || entry.area || null,
          union: user.union || entry.union || null,
          upazila: user.upazila || entry.upazila || null,
          district: user.district || entry.district || null,
          seenAt: nowIso,
        };
        changed = true;
      }
    }

    const counts = sanitizeSidebarCounts(rawSidebarCounts);
    if (counts) {
      const buckets = isPlainObject(doc.sidebarCountsByUser) ? doc.sidebarCountsByUser : {};
      const key = bhataUserKey(user || doc.lastBhataUser);
      // Counts first seen before the account was known belong to it once
      // the account identifies itself.
      if (key !== 'unknown' && !buckets[key] && buckets.unknown) {
        buckets[key] = buckets.unknown;
        buckets[key].bhataUserId = key;
        delete buckets.unknown;
        changed = true;
      }
      let bucket = buckets[key];
      if (!bucket) {
        bucket = {
          bhataUserId: key === 'unknown' ? null : key,
          activatedAt: nowIso,
          first: { counts, at: nowIso },
          latest: { counts, at: nowIso },
          history: [{ counts, at: nowIso }],
        };
        buckets[key] = bucket;
        changed = true;
      } else if (!bucket.latest
        || JSON.stringify(bucket.latest.counts) !== JSON.stringify(counts)) {
        bucket.latest = { counts, at: nowIso };
        // History is change-only and at most daily: a same-day change
        // replaces that day's entry instead of appending.
        const lastEntry = bucket.history[bucket.history.length - 1];
        if (lastEntry && lastEntry.at.slice(0, 10) === nowIso.slice(0, 10)) {
          bucket.history[bucket.history.length - 1] = { counts, at: nowIso };
        } else {
          bucket.history.push({ counts, at: nowIso });
        }
        bucket.history = bucket.history.slice(-MAX_SIDEBAR_HISTORY);
        changed = true;
      }
      doc.sidebarCountsByUser = buckets;
    }

    // Daily record (device + bhata user + Asia/Dhaka date, unique):
    // first-of-day and latest sidebar counts, panel counters (incremented
    // by events), last seen.
    const dailyKey = bhataUserKey(user || doc.lastBhataUser);
    const date = dhakaDate(nowMs);
    const dailyStats = Array.isArray(doc.dailyStats) ? doc.dailyStats : [];
    // An entry first recorded before the account was known moves to it.
    if (dailyKey !== 'unknown'
      && !dailyStats.some((e) => e.date === date && e.bhataUserId === dailyKey)) {
      const unknownEntry = dailyStats.find(
        (e) => e.date === date && !e.bhataUserId);
      if (unknownEntry) {
        unknownEntry.bhataUserId = dailyKey;
        changed = true;
      }
    }
    let entry = dailyStats.find(
      (e) => e.date === date && (e.bhataUserId || 'unknown') === dailyKey);
    const dailyCounts = sanitizeSidebarCounts(rawSidebarCounts);
    if (!entry) {
      entry = {
        date,
        bhataUserId: dailyKey === 'unknown' ? null : dailyKey,
        firstSidebarCounts: dailyCounts,
        firstSidebarAt: dailyCounts ? nowIso : null,
        latestSidebarCounts: dailyCounts,
        latestSidebarAt: dailyCounts ? nowIso : null,
        counts: { work: 0, extract: 0, identityCheck: 0 },
        lastSeenAt: nowIso,
      };
      dailyStats.push(entry);
      changed = true;
    } else {
      if (dailyCounts && !entry.firstSidebarCounts) {
        entry.firstSidebarCounts = dailyCounts;
        entry.firstSidebarAt = nowIso;
        changed = true;
      }
      if (dailyCounts && JSON.stringify(entry.latestSidebarCounts) !== JSON.stringify(dailyCounts)) {
        entry.latestSidebarCounts = dailyCounts;
        entry.latestSidebarAt = nowIso;
        changed = true;
      }
      if (nowMs - Date.parse(entry.lastSeenAt || 0) >= LAST_SEEN_WRITE_MS) {
        entry.lastSeenAt = nowIso;
        changed = true;
      }
    }
    if (changed) entry.lastSeenAt = nowIso;
    doc.dailyStats = dailyStats
      .sort((a, b) => a.date.localeCompare(b.date))
      .slice(-MAX_DAILY_STATS);
    return changed;
  }

  // Shared token validation for status/event and the generate/identity
  // guard. Returns {doc} or {error: {status,payload}}.
  async function validateTokenInStore(col, token) {
    const payload = parseToken(token);
    if (!payload) {
      return { error: errorResult(401, 'token_invalid', 'Device token is invalid.') };
    }
    const doc = await col.findOne({ _id: payload.d });
    if (!doc) {
      return { error: errorResult(401, 'token_invalid', 'Device token is invalid.') };
    }
    if (payload.v !== doc.sessionVersion || !doc.installationId) {
      return {
        error: errorResult(403, 'device_replaced',
          'This browser was replaced by another activation. Enter the activation key again.'),
      };
    }
    const status = computedStatus(doc);
    if (status === 'off') {
      return { error: errorResult(403, 'device_off', 'This device is turned off.') };
    }
    if (status === 'expired') {
      return { error: errorResult(403, 'device_expired', 'This device has expired.') };
    }
    return { doc };
  }

  function rateLimited(ip) {
    const cutoff = now() - rateLimitWindowMs;
    const recent = (failuresByIp.get(ip) || []).filter((t) => t > cutoff);
    failuresByIp.set(ip, recent);
    return recent.length >= rateLimitMax;
  }

  function recordFailure(ip) {
    const cutoff = now() - rateLimitWindowMs;
    const recent = (failuresByIp.get(ip) || []).filter((t) => t > cutoff);
    recent.push(now());
    failuresByIp.set(ip, recent);
    // Keep the map bounded under a spray of distinct IPs.
    if (failuresByIp.size > 5000) {
      for (const [key, times] of failuresByIp) {
        if (!times.some((t) => t > cutoff)) failuresByIp.delete(key);
      }
    }
  }

  async function activate(body, { ip = 'unknown' } = {}) {
    if (!isPlainObject(body)) {
      return errorResult(400, 'bad_request', 'Request body must be a JSON object.');
    }
    const key = normalizeDeviceKey(body.key);
    const installationId = typeof body.installationId === 'string'
      ? body.installationId.trim().slice(0, 128) : '';
    if (!installationId) {
      return errorResult(400, 'bad_request', 'installationId is required.');
    }
    if (rateLimited(ip)) {
      return errorResult(429, 'rate_limited',
        'Too many failed activation attempts. Try again later.');
    }
    return enqueue(() => withStore(async (col) => {
      const doc = key ? await col.findOne({ keyHash: hashDeviceKey(key) }) : null;
      if (!doc) {
        recordFailure(ip);
        return errorResult(401, 'invalid_key', 'Activation key is not valid.');
      }
      const status = computedStatus(doc);
      if (status === 'off') {
        return errorResult(403, 'device_off', 'This device is turned off.');
      }
      if (status === 'expired') {
        return errorResult(403, 'device_expired', 'This device has expired.');
      }
      const nowIso = new Date(now()).toISOString();
      if (doc.installationId && doc.installationId !== installationId) {
        doc.lastLocationBlob = null;
        doc.lastLocationStatus = null;
        doc.lastLocationAt = null;
      }
      doc.installationId = installationId;
      doc.panelVersion = typeof body.panelVersion === 'string'
        ? body.panelVersion.trim().slice(0, 64) : null;
      doc.boundAt = nowIso;
      doc.lastSeenAt = nowIso;
      doc.updatedAt = nowIso;
      doc.sessionVersion = (Number(doc.sessionVersion) || 0) + 1;
      recordPresence(doc, body.bhataUser, body.sidebarCounts, body.location);
      await save(col, doc);
      notifyChange(doc, 'activate');
      return result(200, { ok: true, token: issueToken(doc), device: publicDevice(doc) });
    }));
  }

  async function status(token, opts = {}) {
    if (!parseToken(token)) {
      return errorResult(401, 'token_invalid', 'Device token is invalid.');
    }
    return enqueue(() => withStore(async (col) => {
      const { doc, error } = await validateTokenInStore(col, token);
      if (error) return error;
      if (recordPresence(doc, opts.bhataUser, opts.sidebarCounts, opts.location)) {
        doc.lastSeenAt = new Date(now()).toISOString();
        doc.updatedAt = doc.lastSeenAt;
        await save(col, doc);
        notifyChange(doc, 'presence');
      } else if (await touchLastSeen(col, doc)) {
        notifyChange(doc, 'presence');
      }
      return result(200, { ok: true, device: publicDevice(doc) });
    }));
  }

  // Panel heartbeat: validates the token exactly like status, records
  // optional bhata user / sidebar counts, and refreshes lastSeen with
  // writes throttled to about once a minute per device.
  async function heartbeat(token, body = {}) {
    if (!parseToken(token)) {
      return errorResult(401, 'token_invalid', 'Device token is invalid.');
    }
    const safeBody = isPlainObject(body) ? body : {};
    return enqueue(() => withStore(async (col) => {
      const { doc, error } = await validateTokenInStore(col, token);
      if (error) return error;
      if (recordPresence(doc, safeBody.bhataUser, safeBody.sidebarCounts, safeBody.location)) {
        doc.lastSeenAt = new Date(now()).toISOString();
        doc.updatedAt = doc.lastSeenAt;
        await save(col, doc);
        notifyChange(doc, 'presence');
      } else if (await touchLastSeen(col, doc)) {
        notifyChange(doc, 'presence');
      }
      return result(200, {
        ok: true,
        online: true,
        lastSeenAt: doc.lastSeenAt,
        device: publicDevice(doc),
      });
    }));
  }

  async function event(token, body) {
    if (!parseToken(token)) {
      return errorResult(401, 'token_invalid', 'Device token is invalid.');
    }
    if (!isPlainObject(body) || !EVENT_COUNT_FIELD[body.type]
      || typeof body.eventId !== 'string' || !body.eventId.trim()
      || body.eventId.length > 128) {
      return errorResult(400, 'bad_request',
        "type must be 'autofill'|'extract'|'identity_check' and eventId is required.");
    }
    const eventId = body.eventId.trim();
    // Only autofill work is fingerprint-deduped; extract/identity remain
    // plain event counts. A raw-looking fingerprint is ignored (fallback
    // to eventId counting) and never stored.
    const fingerprint = body.type === 'autofill'
      ? sanitizeFingerprint(body.fingerprint) : null;
    return enqueue(() => withStore(async (col) => {
      const { doc, error } = await validateTokenInStore(col, token);
      if (error) return error;
      const eventIds = Array.isArray(doc.eventIds) ? doc.eventIds : [];
      if (eventIds.includes(eventId)) {
        if (recordPresence(doc, body.bhataUser, body.sidebarCounts, body.location)) {
          doc.lastSeenAt = new Date(now()).toISOString();
          doc.updatedAt = doc.lastSeenAt;
          await save(col, doc);
          notifyChange(doc, 'presence');
        } else if (await touchLastSeen(col, doc)) {
          notifyChange(doc, 'presence');
        }
        return result(200, { ok: true, counts: countsOf(doc) });
      }
      const nowIso = new Date(now()).toISOString();
      recordPresence(doc, body.bhataUser, body.sidebarCounts, body.location);
      const counts = countsOf(doc);
      let counted = true;
      if (fingerprint) {
        const fingerprints = Array.isArray(doc.fingerprints) ? doc.fingerprints : [];
        const at = fingerprints.findIndex((f) => f.hash === fingerprint);
        const bhataUserId = doc.lastBhataUser ? doc.lastBhataUser.id : null;
        if (at >= 0) {
          // Refill of an already-counted family: no recount, just the
          // attempt/last-seen bookkeeping (moved to the LRU end).
          const [entry] = fingerprints.splice(at, 1);
          entry.attempts = (Number(entry.attempts) || 1) + 1;
          entry.lastSeenAt = nowIso;
          if (bhataUserId) entry.bhataUserId = bhataUserId;
          fingerprints.push(entry);
          counted = false;
        } else {
          fingerprints.push({
            hash: fingerprint,
            firstSeenAt: nowIso,
            lastSeenAt: nowIso,
            bhataUserId,
            attempts: 1,
          });
        }
        doc.fingerprints = fingerprints.slice(-MAX_FINGERPRINTS);
      }
      if (counted) {
        counts[EVENT_COUNT_FIELD[body.type]] += 1;
        const dailyKey = bhataUserKey(doc.lastBhataUser);
        const entry = (doc.dailyStats || []).find(
          (e) => e.date === dhakaDate(now())
            && (e.bhataUserId || 'unknown') === dailyKey);
        if (entry) {
          entry.counts = entry.counts || { work: 0, extract: 0, identityCheck: 0 };
          entry.counts[EVENT_COUNT_FIELD[body.type]] += 1;
          entry.lastSeenAt = nowIso;
        }
      }
      doc.counts = counts;
      doc.eventIds = [...eventIds, eventId].slice(-MAX_STORED_EVENT_IDS);
      doc.lastSeenAt = nowIso;
      if (body.type === 'autofill') doc.lastWorkAt = nowIso;
      doc.updatedAt = nowIso;
      await save(col, doc);
      notifyChange(doc, 'event');
      return result(200, { ok: true, counts });
    }));
  }

  // For routes that optionally carry x-device-token: {ok:true} or
  // {ok:false, status, payload} to answer with.
  async function validateToken(token) {
    if (!parseToken(token)) {
      const { status: s, payload } = errorResult(401, 'token_invalid', 'Device token is invalid.');
      return { ok: false, status: s, payload };
    }
    return enqueue(() => withStore(async (col) => {
      const { doc, error } = await validateTokenInStore(col, token);
      if (error) return { ok: false, status: error.status, payload: error.payload };
      await touchLastSeen(col, doc);
      return { ok: true, device: publicDevice(doc) };
    })).then((r) => {
      // withStore maps store failures to a {status,payload} result.
      if (r && r.payload && r.payload.code === 'store_unavailable') {
        return { ok: false, status: r.status, payload: r.payload };
      }
      return r;
    });
  }

  // WebSocket auth: same binding checks as HTTP, but off/expired
  // devices are accepted in a blocked state ({ok:true, code}) so the
  // socket stays open for the instant unblock push. Replaced/invalid
  // tokens and store failures reject.
  async function validateTokenForSocket(token) {
    if (!parseToken(token)) return { ok: false, code: 'token_invalid' };
    // Read-only auth: do not queue behind device writes.
    const r = await withStore(async (col) => {
      const payload = parseToken(token);
      const doc = await col.findOne({ _id: payload.d });
      if (!doc) return { ok: false, code: 'token_invalid' };
      if (payload.v !== doc.sessionVersion || !doc.installationId) {
        return { ok: false, code: 'device_replaced' };
      }
      const status = computedStatus(doc);
      return {
        ok: true,
        device: publicDevice(doc),
        code: status === 'off' ? 'device_off'
          : status === 'expired' ? 'device_expired' : '',
      };
    });
    if (r && r.payload && r.payload.code === 'store_unavailable') {
      return { ok: false, code: 'store_unavailable' };
    }
    return r;
  }


  // Authenticated device-socket location report. The hub only calls
  // this for a socket already bound to this device id.
  async function updateLocation(deviceId, rawLocation) {
    const r = await enqueue(() => withStore(async (col) => {
      const doc = await col.findOne({ _id: deviceId });
      if (!doc || !doc.installationId || computedStatus(doc) !== 'active') return false;
      if (!recordLocation(doc, rawLocation)) return false;
      doc.lastSeenAt = new Date(now()).toISOString();
      await save(col, doc);
      notifyChange(doc, 'location');
      return true;
    }));
    if (r && r.payload && r.payload.code === 'store_unavailable') return false;
    return Boolean(r);
  }

  // Socket presence connect/disconnect: persist last_seen and return
  // the Admin view (online derived via the socket hook).
  async function touchDeviceSeen(id) {
    const r = await enqueue(() => withStore(async (col) => {
      const doc = await col.findOne({ _id: id });
      if (!doc) return null;
      doc.lastSeenAt = new Date(now()).toISOString();
      doc.updatedAt = doc.lastSeenAt;
      await save(col, doc);
      return adminDevice(doc);
    }));
    if (r && r.payload && r.payload.code === 'store_unavailable') return null;
    return r;
  }

  async function adminList() {
    return withStore(async (col) => {
      const docs = await col.find({}).toArray();
      const devices = docs
        .sort((a, b) => String(a.createdAt).localeCompare(String(b.createdAt)))
        .map(adminDevice);
      return result(200, { ok: true, devices });
    });
  }

  async function adminCreate(body) {
    if (!isPlainObject(body)) {
      return errorResult(400, 'bad_request', 'Request body must be a JSON object.');
    }
    const name = typeof body.name === 'string' ? body.name.trim().slice(0, 80) : '';
    if (!name) return errorResult(400, 'bad_request', 'name is required.');
    let expiresAt;
    if (body.days !== undefined && body.days !== null && body.days !== '') {
      const days = Number(body.days);
      if (!Number.isFinite(days) || days <= 0 || days > 3650) {
        return errorResult(400, 'bad_request', 'days must be a positive number.');
      }
      expiresAt = new Date(now() + days * 24 * 60 * 60 * 1000).toISOString();
    } else {
      const parsed = parseExpiresAt(body.expiresAt);
      if (parsed.error) return errorResult(400, 'bad_request', 'expiresAt must be a valid date or null.');
      expiresAt = parsed.expiresAt;
    }
    return enqueue(() => withStore(async (col) => {
      // Short keys make collision checks matter: retry on any existing
      // key hash so the unique index never rejects a create.
      for (let attempt = 0; attempt < 20; attempt += 1) {
        const key = generateKey();
        const keyHash = hashDeviceKey(key);
        if (await col.findOne({ keyHash })) continue;
        const nowIso = new Date(now()).toISOString();
        const doc = {
          _id: crypto.randomUUID(),
          name,
          keyHash,
          ...keyDisplayParts(key),
          status: 'active',
          expiresAt,
          createdAt: nowIso,
          updatedAt: nowIso,
          lastSeenAt: null,
          installationId: null,
          boundAt: null,
          panelVersion: null,
          sessionVersion: 0,
          counts: { work: 0, extract: 0, identityCheck: 0 },
          epassportApiKeyHash: null,
          epassportApiKeyPrefix: null,
          epassportApiKeyLast4: null,
          epassportApiKeyCreatedAt: null,
          epassportApiKeyLastUsedAt: null,
          epassportApiKeyUsageCount: 0,
          lastWorkAt: null,
          eventIds: [],
          lastBhataUser: null,
          bhataAccountHistory: [],
          fingerprints: [],
          sidebarCountsByUser: {},
          dailyStats: [],
          previousWorkByUser: {},
        };
        await col.insertOne(doc);
        notifyChange(doc, 'create');
        return result(200, { ok: true, device: adminDevice(doc), key });
      }
      return storeUnavailable();
    }));
  }

  async function adminPatch(id, body) {
    if (!isPlainObject(body)) {
      return errorResult(400, 'bad_request', 'Request body must be a JSON object.');
    }
    const updates = {};
    if (body.name !== undefined) {
      const name = typeof body.name === 'string' ? body.name.trim().slice(0, 80) : '';
      if (!name) return errorResult(400, 'bad_request', 'name must not be empty.');
      updates.name = name;
    }
    if (body.status !== undefined) {
      if (body.status !== 'active' && body.status !== 'off') {
        return errorResult(400, 'bad_request', "status must be 'active' or 'off'.");
      }
      updates.status = body.status;
    }
    if (body.expiresAt !== undefined) {
      const parsed = parseExpiresAt(body.expiresAt);
      if (parsed.error) return errorResult(400, 'bad_request', 'expiresAt must be a valid date or null.');
      updates.expiresAt = parsed.expiresAt;
    }
    // Editable previous (before activation) baseline:
    // {baseline: {counts: {five sidebar counts}, at? | date?}}.
    let baselineEdit = null;
    if (body.baseline !== undefined) {
      if (!isPlainObject(body.baseline)) {
        return errorResult(400, 'bad_request', 'baseline must be an object with counts.');
      }
      const counts = sanitizeSidebarCounts(body.baseline.counts);
      const rawCounts = isPlainObject(body.baseline.counts) ? body.baseline.counts : {};
      const hasInvalid = SIDEBAR_FIELDS.some((field) => rawCounts[field] !== undefined
        && rawCounts[field] !== null
        && (typeof rawCounts[field] !== 'number' || !Number.isFinite(rawCounts[field])
          || rawCounts[field] < 0));
      if (!counts || hasInvalid) {
        return errorResult(400, 'bad_request',
          'baseline counts must be numbers or null.');
      }
      let at = null;
      if (body.baseline.date !== undefined && body.baseline.date !== null) {
        if (typeof body.baseline.date !== 'string'
          || !/^\d{4}-\d{2}-\d{2}$/.test(body.baseline.date)
          || Number.isNaN(Date.parse(`${body.baseline.date}T00:00:00+06:00`))) {
          return errorResult(400, 'bad_request', 'baseline date must be YYYY-MM-DD.');
        }
        at = new Date(`${body.baseline.date}T00:00:00+06:00`).toISOString();
      } else if (body.baseline.at !== undefined && body.baseline.at !== null) {
        const parsed = parseExpiresAt(body.baseline.at);
        if (parsed.error || !parsed.expiresAt) {
          return errorResult(400, 'bad_request', 'baseline at must be a valid date.');
        }
        at = parsed.expiresAt;
      }
      baselineEdit = { counts, at };
    }
    // Previous manual work: {previousWorkingDays: n} or
    // {previousWork: {startDate: 'YYYY-MM-DD'} | {workingDays: n} | null}.
    let previousWorkEdit;
    const rawPrevious = body.previousWork !== undefined
      ? body.previousWork
      : (body.previousWorkingDays !== undefined
        ? { workingDays: body.previousWorkingDays } : undefined);
    if (rawPrevious !== undefined) {
      if (rawPrevious === null) {
        previousWorkEdit = null;
      } else if (isPlainObject(rawPrevious)) {
        const edit = {};
        if (rawPrevious.workingDays !== undefined && rawPrevious.workingDays !== null) {
          const days = Number(rawPrevious.workingDays);
          if (!Number.isInteger(days) || days <= 0 || days > 10000) {
            return errorResult(400, 'bad_request',
              'previous working days must be a positive whole number.');
          }
          edit.workingDays = days;
        }
        if (rawPrevious.startDate !== undefined && rawPrevious.startDate !== null) {
          if (typeof rawPrevious.startDate !== 'string'
            || !/^\d{4}-\d{2}-\d{2}$/.test(rawPrevious.startDate)
            || Number.isNaN(Date.parse(`${rawPrevious.startDate}T00:00:00Z`))) {
            return errorResult(400, 'bad_request',
              'previous work startDate must be YYYY-MM-DD.');
          }
          edit.startDate = rawPrevious.startDate;
        }
        if (!edit.workingDays && !edit.startDate) {
          return errorResult(400, 'bad_request',
            'previousWork needs workingDays or startDate.');
        }
        previousWorkEdit = edit;
      } else {
        return errorResult(400, 'bad_request', 'previousWork must be an object or null.');
      }
    }
    return enqueue(() => withStore(async (col) => {
      const doc = await col.findOne({ _id: id });
      if (!doc) return errorResult(404, 'not_found', 'Device not found.');
      Object.assign(doc, updates);
      const key = bhataUserKey(doc.lastBhataUser);
      if (baselineEdit) {
        const buckets = isPlainObject(doc.sidebarCountsByUser)
          ? doc.sidebarCountsByUser : {};
        const bucket = buckets[key] || {
          bhataUserId: key === 'unknown' ? null : key,
          activatedAt: doc.createdAt || new Date(now()).toISOString(),
          first: null,
          latest: null,
          history: [],
        };
        if (!bucket.activatedAt) {
          bucket.activatedAt = bucket.first ? bucket.first.at : doc.createdAt;
        }
        bucket.first = {
          counts: baselineEdit.counts,
          at: baselineEdit.at || (bucket.first && bucket.first.at)
            || new Date(now()).toISOString(),
        };
        buckets[key] = bucket;
        doc.sidebarCountsByUser = buckets;
      }
      if (previousWorkEdit !== undefined) {
        const byUser = isPlainObject(doc.previousWorkByUser)
          ? doc.previousWorkByUser : {};
        if (previousWorkEdit === null) delete byUser[key];
        else byUser[key] = { ...previousWorkEdit, updatedAt: new Date(now()).toISOString() };
        doc.previousWorkByUser = byUser;
      }
      doc.updatedAt = new Date(now()).toISOString();
      await save(col, doc);
      notifyChange(doc, 'patch');
      return result(200, { ok: true, device: adminDevice(doc) });
    }));
  }

  async function adminRegenerate(id) {
    return enqueue(() => withStore(async (col) => {
      const doc = await col.findOne({ _id: id });
      if (!doc) return errorResult(404, 'not_found', 'Device not found.');
      for (let attempt = 0; attempt < 20; attempt += 1) {
        const key = generateKey();
        const keyHash = hashDeviceKey(key);
        const clash = await col.findOne({ keyHash });
        if (clash && clash._id !== id) continue;
        doc.keyHash = keyHash;
        Object.assign(doc, keyDisplayParts(key));
        // Old key and old browser token die immediately.
        doc.sessionVersion = (Number(doc.sessionVersion) || 0) + 1;
        doc.installationId = null;
        doc.lastLocationBlob = null;
        doc.lastLocationStatus = null;
        doc.lastLocationAt = null;
        doc.boundAt = null;
        doc.panelVersion = null;
        doc.updatedAt = new Date(now()).toISOString();
        await save(col, doc);
        notifyChange(doc, 'regenerate');
        return result(200, { ok: true, device: adminDevice(doc), key });
      }
      return storeUnavailable();
    }));
  }

  async function adminUnbind(id) {
    return enqueue(() => withStore(async (col) => {
      const doc = await col.findOne({ _id: id });
      if (!doc) return errorResult(404, 'not_found', 'Device not found.');
      doc.sessionVersion = (Number(doc.sessionVersion) || 0) + 1;
      doc.installationId = null;
      doc.lastLocationBlob = null;
      doc.lastLocationStatus = null;
      doc.lastLocationAt = null;
      doc.boundAt = null;
      doc.panelVersion = null;
      doc.updatedAt = new Date(now()).toISOString();
      await save(col, doc);
      notifyChange(doc, 'unbind');
      return result(200, { ok: true, device: adminDevice(doc) });
    }));
  }

  // Create/regenerate the e-Passport API key on an existing device.
  // Regenerating replaces the hash, so the old key dies immediately;
  // usage counters reset for the new key.
  async function adminCreateEpassportApiKey(id) {
    return enqueue(() => withStore(async (col) => {
      const doc = await col.findOne({ _id: id });
      if (!doc) return errorResult(404, 'not_found', 'Device not found.');
      for (let attempt = 0; attempt < 20; attempt += 1) {
        const apiKey = generateEpassportApiKey();
        const hash = hashEpassportApiKey(apiKey);
        const clash = await col.findOne({ epassportApiKeyHash: hash });
        if (clash && clash._id !== id) continue;
        const nowIso = new Date(now()).toISOString();
        doc.epassportApiKeyHash = hash;
        doc.epassportApiKeyPrefix = apiKey.slice(0, 12);
        doc.epassportApiKeyLast4 = apiKey.slice(-4);
        doc.epassportApiKeyCreatedAt = nowIso;
        doc.epassportApiKeyLastUsedAt = null;
        doc.epassportApiKeyUsageCount = 0;
        doc.updatedAt = nowIso;
        await save(col, doc);
        notifyChange(doc, 'epassport_api_key_create');
        return result(200, { ok: true, device: adminDevice(doc), apiKey });
      }
      return storeUnavailable();
    }));
  }

  async function adminRevokeEpassportApiKey(id) {
    return enqueue(() => withStore(async (col) => {
      const doc = await col.findOne({ _id: id });
      if (!doc) return errorResult(404, 'not_found', 'Device not found.');
      doc.epassportApiKeyHash = null;
      doc.epassportApiKeyPrefix = null;
      doc.epassportApiKeyLast4 = null;
      doc.epassportApiKeyCreatedAt = null;
      doc.epassportApiKeyLastUsedAt = null;
      doc.epassportApiKeyUsageCount = 0;
      doc.updatedAt = new Date(now()).toISOString();
      await save(col, doc);
      notifyChange(doc, 'epassport_api_key_revoke');
      return result(200, { ok: true, device: adminDevice(doc) });
    }));
  }

  // List every existing device with its e-Passport API key status
  // (never the hash or plaintext).
  async function adminListEpassportApiKeys() {
    return withStore(async (col) => {
      const docs = await col.find({}).toArray();
      const apiKeys = docs
        .sort((a, b) => String(a.createdAt).localeCompare(String(b.createdAt)))
        .map((doc) => {
          const view = adminDevice(doc);
          return {
            deviceId: view.id,
            deviceName: view.name,
            deviceStatus: view.status,
            ...view.epassportApiKey,
          };
        });
      return result(200, { ok: true, apiKeys });
    });
  }

  // Authenticate a per-device e-Passport API key (x-api-key / Bearer).
  // A device that is off/expired cannot use its key. Successful auth
  // records last-used + usage count on the same device record.
  async function validateEpassportApiKey(candidate) {
    if (!isEpassportApiKeyCandidate(candidate)) {
      return { ok: false, code: 'api_key_invalid' };
    }
    const r = await enqueue(() => withStore(async (col) => {
      const doc = await col.findOne({
        epassportApiKeyHash: hashEpassportApiKey(candidate),
      });
      if (!doc) return { ok: false, code: 'api_key_invalid' };
      const status = computedStatus(doc);
      if (status !== 'active') {
        return { ok: false, code: status === 'off' ? 'device_off' : 'device_expired' };
      }
      doc.epassportApiKeyLastUsedAt = new Date(now()).toISOString();
      doc.epassportApiKeyUsageCount =
        (Number(doc.epassportApiKeyUsageCount) || 0) + 1;
      doc.updatedAt = doc.epassportApiKeyLastUsedAt;
      await save(col, doc);
      return {
        ok: true,
        device: { id: doc._id, name: doc.name },
        usageCount: doc.epassportApiKeyUsageCount,
        lastUsedAt: doc.epassportApiKeyLastUsedAt,
      };
    }));
    if (r && r.payload && r.payload.code === 'store_unavailable') {
      return { ok: false, code: 'store_unavailable', status: r.status, payload: r.payload };
    }
    return r;
  }

  async function adminDelete(id) {
    return enqueue(() => withStore(async (col) => {
      const deleted = await col.deleteOne({ _id: id });
      if (!deleted || !deleted.deletedCount) {
        return errorResult(404, 'not_found', 'Device not found.');
      }
      notifyDeleted(id);
      return result(200, { ok: true });
    }));
  }

  return {
    activate,
    status,
    heartbeat,
    updateLocation,
    event,
    validateToken,
    validateTokenForSocket,
    touchDeviceSeen,
    adminList,
    adminCreate,
    adminPatch,
    adminRegenerate,
    adminUnbind,
    adminDelete,
    adminCreateEpassportApiKey,
    adminRevokeEpassportApiKey,
    adminListEpassportApiKeys,
    validateEpassportApiKey,
  };
}

// Default service for server.mjs (real MongoDB via the shared helper).
const defaultService = createDeviceService();
export const deviceActivate = (body, opts) => defaultService.activate(body, opts);
export const deviceStatus = (token, opts) => defaultService.status(token, opts);
export const deviceHeartbeat = (token, body) => defaultService.heartbeat(token, body);
export const deviceUpdateLocation = (id, location) => defaultService.updateLocation(id, location);
export const deviceEvent = (token, body) => defaultService.event(token, body);
export const deviceValidateToken = (token) => defaultService.validateToken(token);
export const deviceValidateTokenForSocket = (token) => defaultService.validateTokenForSocket(token);
export const deviceTouchSeen = (id) => defaultService.touchDeviceSeen(id);
export const devicesAdminList = () => defaultService.adminList();
export const devicesAdminCreate = (body) => defaultService.adminCreate(body);
export const devicesAdminPatch = (id, body) => defaultService.adminPatch(id, body);
export const devicesAdminRegenerate = (id) => defaultService.adminRegenerate(id);
export const devicesAdminUnbind = (id) => defaultService.adminUnbind(id);
export const devicesAdminDelete = (id) => defaultService.adminDelete(id);
export const devicesAdminCreateEpassportApiKey =
  (id) => defaultService.adminCreateEpassportApiKey(id);
export const devicesAdminRevokeEpassportApiKey =
  (id) => defaultService.adminRevokeEpassportApiKey(id);
export const devicesAdminListEpassportApiKeys =
  () => defaultService.adminListEpassportApiKeys();
export const deviceValidateEpassportApiKey =
  (candidate) => defaultService.validateEpassportApiKey(candidate);
