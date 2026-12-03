// MongoDB persistence for the Go backend's own database (gemini.db).
//
// The backend pool holds the Google cookie and Google rotates it inside
// gemini.db only; the MongoDB cookie record keeps the pasted header, so
// without a /data volume every redeploy fell back to that stale header.
// This module makes MongoDB the durable home of the backend DB state:
//
//   cold start  restore the encrypted snapshot into the ephemeral data
//               dir BEFORE the backend spawns (binary.mjs), so the pool
//               starts with the latest rotated cookie;
//   background  a 60 s worker plus paste/check/generate/shutdown hooks
//               upload a fresh snapshot when the DB changed.
//
// No normal request touches MongoDB for this: generate only schedules a
// debounced background backup. Snapshot absent/corrupt -> the existing
// cookie-record seed sync remains the fallback. DB contents (the cookie)
// are never logged and never stored unencrypted.
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import { execFile } from 'node:child_process';
import { pathToFileURL } from 'node:url';
import { DATA_DIR } from './config.mjs';
import {
  decryptBytesBlob,
  encryptBytesBlob,
  getDocStore,
  mongoConfigured,
  mongoErrorMessage,
  storageSecretFromEnv,
  storageSecretsFromEnv,
} from './mongo.mjs';

export const BACKEND_STATE_COLLECTION = 'backend_state';
export const BACKEND_STATE_DOC_ID = 'gemini_db_snapshot';
const SNAPSHOT_VERSION = 1;
const DB_NAME = 'gemini.db';
const ALLOWED_FILES = new Set([DB_NAME, `${DB_NAME}-wal`]);
const SQLITE_HEADER = Buffer.from('SQLite format 3\0', 'utf8');
const MIN_DB_BYTES = 512;
// MongoDB documents cap at 16 MB; the blob is base64(gzip(base64 files)),
// so keep the raw DB set well under that. Override with
// GEMINIWEB_BACKEND_STATE_MAX_BYTES.
const DEFAULT_MAX_BYTES = 6 * 1024 * 1024;
const WORKER_INTERVAL_MS = 60_000;
const SCHEDULE_DELAY_MS = 2_000;

let restoreAttempted = false;
let restoreOutcome = null; // restored|absent|corrupt|local-newer|already-running|no-mongo|error
let restoredFromMongo = false;
let snapshotPresent = false;
let snapshotUpdatedAt = null;
let snapshotSizeBytes = null;
let lastBackupAt = null;
let lastRestoreAt = null;
let lastBackupHash = null;
let lastError = null;
let mongoSeenConfigured = false;
let poolCheckFn = null;
let workerTimer = null;
let scheduleTimer = null;
let schedulePromise = null;
let backupChain = Promise.resolve();

export function resetBackendStateForTests() {
  restoreAttempted = false;
  restoreOutcome = null;
  restoredFromMongo = false;
  snapshotPresent = false;
  snapshotUpdatedAt = null;
  snapshotSizeBytes = null;
  lastBackupAt = null;
  lastRestoreAt = null;
  lastBackupHash = null;
  lastError = null;
  mongoSeenConfigured = false;
  poolCheckFn = null;
  if (workerTimer) clearInterval(workerTimer);
  workerTimer = null;
  if (scheduleTimer) clearTimeout(scheduleTimer);
  scheduleTimer = null;
  schedulePromise = null;
  backupChain = Promise.resolve();
}

// Server registers the pool reality check (cookies.cookiePoolStatus) so
// the worker/hooks can tell a live pool from a fresh empty DB without a
// circular import. It only talks to the local backend, never MongoDB.
export function setBackendStatePoolCheck(fn) {
  poolCheckFn = typeof fn === 'function' ? fn : null;
}

export function backendStateStatus() {
  return {
    mongoConfigured: mongoSeenConfigured || mongoConfigured(),
    snapshotPresent,
    restoreOutcome,
    lastBackupAt,
    lastRestoreAt,
    snapshotUpdatedAt,
    sizeBytes: snapshotSizeBytes,
    lastError,
  };
}

function resolveDataDir(options) {
  return options.dataDir || DATA_DIR;
}

function maxBytesFor(options, env) {
  const fromOptions = Number(options.maxBytes);
  if (Number.isFinite(fromOptions) && fromOptions > 0) return fromOptions;
  const fromEnv = Number(env?.GEMINIWEB_BACKEND_STATE_MAX_BYTES);
  if (Number.isFinite(fromEnv) && fromEnv > 0) return fromEnv;
  return DEFAULT_MAX_BYTES;
}

function contentHash(files) {
  const hash = crypto.createHash('sha256');
  for (const file of [...files].sort((a, b) => a.name.localeCompare(b.name))) {
    hash.update(file.name);
    hash.update('\0');
    hash.update(file.data);
    hash.update('\0');
  }
  return hash.digest('hex');
}

function validateFiles(files) {
  if (!Array.isArray(files) || !files.length) throw new Error('snapshot has no files');
  let total = 0;
  let sawDb = false;
  for (const file of files) {
    if (!file || !ALLOWED_FILES.has(file.name) || !Buffer.isBuffer(file.data)) {
      throw new Error('snapshot file list is invalid');
    }
    if (file.name === DB_NAME) {
      sawDb = true;
      if (file.data.length < MIN_DB_BYTES
        || !file.data.subarray(0, SQLITE_HEADER.length).equals(SQLITE_HEADER)) {
        throw new Error('snapshot database is not a SQLite file');
      }
    }
    total += file.data.length;
  }
  if (!sawDb) throw new Error('snapshot has no database file');
  return total;
}

// Document shape: metadata in the clear (version/hash/size/timestamp),
// the DB file set gzip+AES-256-GCM encrypted in `blob` (same secret
// chain and blob format as the cookie record).
export function encodeBackendStateDoc(files, secret, { now = new Date() } = {}) {
  const normalized = files.map((f) => ({ name: f.name, data: Buffer.from(f.data) }));
  const sizeBytes = validateFiles(normalized);
  const payload = {
    version: SNAPSHOT_VERSION,
    files: normalized.map((f) => ({
      name: f.name,
      size: f.data.length,
      data: f.data.toString('base64'),
    })),
  };
  const blob = encryptBytesBlob(zlib.gzipSync(JSON.stringify(payload)), secret);
  return {
    _id: BACKEND_STATE_DOC_ID,
    version: SNAPSHOT_VERSION,
    content_hash: contentHash(normalized),
    size_bytes: sizeBytes,
    updated_at: now.toISOString(),
    blob,
  };
}

export function decodeBackendStateDoc(doc, secrets) {
  if (!doc || typeof doc !== 'object' || typeof doc.blob !== 'string' || !doc.blob) {
    throw new Error('snapshot document has no encrypted blob');
  }
  if (doc.version !== undefined && doc.version !== SNAPSHOT_VERSION) {
    throw new Error(`unsupported snapshot version ${doc.version}`);
  }
  const candidates = (Array.isArray(secrets) ? secrets : [secrets]).filter(Boolean);
  if (!candidates.length) throw new Error('storage secret is required to read the snapshot');
  let lastErr;
  for (const secret of candidates) {
    try {
      const payload = JSON.parse(zlib.gunzipSync(decryptBytesBlob(doc.blob, secret)).toString('utf8'));
      if (!payload || payload.version !== SNAPSHOT_VERSION || !Array.isArray(payload.files)) {
        throw new Error('snapshot payload is invalid');
      }
      const files = payload.files.map((f) => ({
        name: f?.name,
        data: Buffer.from(String(f?.data || ''), 'base64'),
      }));
      for (let i = 0; i < files.length; i += 1) {
        if (payload.files[i].size !== files[i].data.length) {
          throw new Error('snapshot file size mismatch');
        }
      }
      const sizeBytes = validateFiles(files);
      const hash = contentHash(files);
      if (doc.content_hash && doc.content_hash !== hash) {
        throw new Error('snapshot hash mismatch');
      }
      return {
        files,
        contentHash: hash,
        sizeBytes,
        updatedAt: doc.updated_at || null,
      };
    } catch (err) {
      lastErr = err;
    }
  }
  throw lastErr || new Error('snapshot cannot be decrypted');
}

async function resolveStore(options, env) {
  const injected = Boolean(options.store || options.collection);
  if (injected || mongoConfigured(env) || options.uri) mongoSeenConfigured = true;
  if (!injected && !mongoConfigured(env) && !options.uri) return null;
  return getDocStore(BACKEND_STATE_COLLECTION, env, options);
}

function writeRestoredFiles(dataDir, files) {
  fs.mkdirSync(dataDir, { recursive: true });
  const byName = new Map(files.map((f) => [f.name, f.data]));
  // Single-slot safety copy of whatever DB is being replaced.
  const dbPath = path.join(dataDir, DB_NAME);
  try {
    if (fs.existsSync(dbPath)) {
      fs.copyFileSync(dbPath, `${dbPath}.pre-restore`);
      fs.chmodSync(`${dbPath}.pre-restore`, 0o600);
    }
  } catch { /* best-effort */ }
  for (const name of ALLOWED_FILES) {
    const dest = path.join(dataDir, name);
    if (byName.has(name)) {
      const tmp = `${dest}.restore-${crypto.randomBytes(4).toString('hex')}.tmp`;
      fs.writeFileSync(tmp, byName.get(name), { mode: 0o600 });
      fs.renameSync(tmp, dest);
      fs.chmodSync(dest, 0o600);
    } else {
      try { fs.unlinkSync(dest); } catch { /* absent */ }
    }
  }
  // -shm is a rebuildable index; a stale one beside a restored WAL is
  // worse than none (SQLite rebuilds it during recovery).
  try { fs.unlinkSync(path.join(dataDir, `${DB_NAME}-shm`)); } catch { /* absent */ }
}

// Cold start: download the snapshot from MongoDB into the ephemeral
// data dir. Called before the backend spawns; never throws, so a
// missing/corrupt snapshot or unreachable MongoDB falls back to the
// cookie-record seed sync instead of crash-looping the backend.
export async function restoreBackendState(options = {}) {
  const env = options.env || process.env;
  const dataDir = resolveDataDir(options);
  restoreAttempted = true;
  try {
    const store = await resolveStore(options, env);
    if (!store) {
      restoreOutcome = 'no-mongo';
      return { restored: false, reason: 'no-mongo' };
    }
    const doc = await store.loadDoc(BACKEND_STATE_DOC_ID);
    if (!doc) {
      snapshotPresent = false;
      restoreOutcome = 'absent';
      return { restored: false, reason: 'absent' };
    }
    snapshotPresent = true;
    snapshotUpdatedAt = doc.updated_at || null;
    snapshotSizeBytes = Number.isInteger(doc.size_bytes) ? doc.size_bytes : null;
    let decoded;
    try {
      decoded = decodeBackendStateDoc(doc, storageSecretsFromEnv(env));
    } catch (err) {
      restoreOutcome = 'corrupt';
      lastError = `Stored backend snapshot cannot be used (${mongoErrorMessage(err)}); falling back to the stored cookie.`;
      console.error('[backend-state]', lastError);
      return { restored: false, reason: 'corrupt' };
    }
    if (options.backendRunning) {
      // Backend already up on this DB (local dev / volume): loading the
      // metadata is enough; never swap files under a running backend.
      restoreOutcome = 'already-running';
      return { restored: false, reason: 'already-running' };
    }
    const dbPath = path.join(dataDir, DB_NAME);
    try {
      const local = fs.statSync(dbPath);
      const snapshotTime = decoded.updatedAt ? Date.parse(decoded.updatedAt) : NaN;
      if (local.size >= MIN_DB_BYTES && Number.isFinite(snapshotTime)
        && local.mtimeMs > snapshotTime + 1000) {
        // Volume/local DB written after the last snapshot: it holds the
        // newest rotation; keep it and let the worker upload it.
        restoreOutcome = 'local-newer';
        return { restored: false, reason: 'local-newer' };
      }
    } catch { /* no local DB: fresh ephemeral dir */ }
    writeRestoredFiles(dataDir, decoded.files);
    restoredFromMongo = true;
    restoreOutcome = 'restored';
    lastRestoreAt = new Date().toISOString();
    lastBackupHash = decoded.contentHash;
    snapshotSizeBytes = decoded.sizeBytes;
    lastError = null;
    console.log('[backend-state] restored backend DB snapshot from MongoDB');
    return { restored: true, reason: 'restored' };
  } catch (err) {
    restoreOutcome = 'error';
    lastError = `Backend snapshot restore failed (${mongoErrorMessage(err)}); falling back to the stored cookie.`;
    console.error('[backend-state]', lastError);
    return { restored: false, reason: 'error' };
  }
}

// WAL checksum chain (SQLite file format): returns the byte length of
// the valid frame prefix, so a torn tail append is trimmed exactly the
// way SQLite recovery would ignore it.
function validWalLength(wal) {
  if (wal.length < 32) return 0;
  const magic = wal.readUInt32BE(0);
  if (magic !== 0x377f0682 && magic !== 0x377f0683) return -1;
  const bigEndian = magic === 0x377f0683;
  const pageSize = wal.readUInt32BE(8);
  if (!pageSize || (pageSize & (pageSize - 1)) !== 0) return -1;
  const checksum = (buf, s1, s2) => {
    for (let i = 0; i < buf.length; i += 8) {
      const x = bigEndian ? buf.readUInt32BE(i) : buf.readUInt32LE(i);
      const y = bigEndian ? buf.readUInt32BE(i + 4) : buf.readUInt32LE(i + 4);
      s1 = (s1 + x + s2) >>> 0;
      s2 = (s2 + y + s1) >>> 0;
    }
    return [s1, s2];
  };
  let [s1, s2] = checksum(wal.subarray(0, 24), 0, 0);
  if (s1 !== wal.readUInt32BE(24) || s2 !== wal.readUInt32BE(28)) return -1;
  const salt1 = wal.readUInt32BE(16);
  const salt2 = wal.readUInt32BE(20);
  let offset = 32;
  let valid = 32;
  while (offset + 24 + pageSize <= wal.length) {
    const frame = wal.subarray(offset, offset + 24);
    if (frame.readUInt32BE(8) !== salt1 || frame.readUInt32BE(12) !== salt2) break;
    [s1, s2] = checksum(frame.subarray(0, 8), s1, s2);
    [s1, s2] = checksum(wal.subarray(offset + 24, offset + 24 + pageSize), s1, s2);
    if (s1 !== frame.readUInt32BE(16) || s2 !== frame.readUInt32BE(20)) break;
    offset += 24 + pageSize;
    valid = offset;
  }
  return valid;
}

function captureCopySet(dbPath) {
  // Fallback when the sqlite3 CLI is unavailable: copy db+wal only
  // while both are stable across the read (retry on change), trim the
  // WAL to its checksum-valid prefix, never copy -shm.
  for (let attempt = 0; attempt < 3; attempt += 1) {
    const statOf = (p) => {
      try {
        const s = fs.statSync(p);
        return `${s.size}:${s.mtimeMs}`;
      } catch { return 'absent'; }
    };
    const before = [statOf(dbPath), statOf(`${dbPath}-wal`)];
    const db = fs.readFileSync(dbPath);
    let wal = null;
    try { wal = fs.readFileSync(`${dbPath}-wal`); } catch { /* no wal */ }
    const after = [statOf(dbPath), statOf(`${dbPath}-wal`)];
    if (before[0] !== after[0] || before[1] !== after[1]) continue;
    const files = [{ name: DB_NAME, data: db }];
    if (wal && wal.length) {
      const valid = validWalLength(wal);
      if (valid < 0) throw new Error('backend DB WAL is unreadable');
      if (valid > 32) files.push({ name: `${DB_NAME}-wal`, data: wal.subarray(0, valid) });
    }
    return files;
  }
  throw new Error('backend DB kept changing during snapshot');
}

function execFileAsync(cmd, args, timeoutMs) {
  return new Promise((resolve, reject) => {
    execFile(cmd, args, { timeout: timeoutMs }, (err, stdout, stderr) => {
      if (err) {
        err.stderr = stderr;
        reject(err);
      } else resolve(stdout);
    });
  });
}

// Consistent capture of the live DB. Preferred: SQLite online backup
// via the sqlite3 CLI (installed in the Docker image), read-only, which
// folds the WAL into one file while the backend keeps running.
export async function captureBackendDbFiles(dataDir, options = {}) {
  const dbPath = path.join(dataDir, DB_NAME);
  if (!fs.existsSync(dbPath)) throw new Error('backend DB does not exist yet');
  if (options.capture !== 'copy') {
    const tmp = path.join(
      dataDir, `.gemini-db-snapshot-${crypto.randomBytes(4).toString('hex')}.db`,
    );
    try {
      const uri = `${pathToFileURL(dbPath).href}?mode=ro`;
      await execFileAsync('sqlite3', [uri, `.backup ${tmp}`], 30_000);
      const data = fs.readFileSync(tmp);
      return [{ name: DB_NAME, data }];
    } catch (err) {
      if (err.code !== 'ENOENT') {
        throw new Error(`backend DB snapshot failed (${mongoErrorMessage(err)})`);
      }
      // No sqlite3 CLI (local dev): fall through to the copy set.
    } finally {
      try { fs.unlinkSync(tmp); } catch { /* absent */ }
      try { fs.unlinkSync(`${tmp}-wal`); } catch { /* absent */ }
      try { fs.unlinkSync(`${tmp}-shm`); } catch { /* absent */ }
    }
  }
  return captureCopySet(dbPath);
}

async function resolvePoolCount(options) {
  if (Number.isInteger(options.poolCount)) return options.poolCount;
  if (options.poolNonEmpty) return 1;
  const check = options.poolCheck || poolCheckFn;
  if (!check) return null;
  try {
    const pool = await check();
    return Number.isInteger(pool?.poolCount) ? pool.poolCount : null;
  } catch {
    return null;
  }
}

async function backupInner(options) {
  const env = options.env || process.env;
  const dataDir = resolveDataDir(options);
  const reason = options.reason || 'periodic';
  if (!restoreAttempted) return { backedUp: false, reason: 'restore-not-attempted' };
  const secret = storageSecretFromEnv(env);
  if (!secret) {
    lastError = 'Backend snapshot needs a storage secret (APP_PASSWORD or EPASSPORT_STATE_SECRET); refusing to store the cookie DB unencrypted.';
    return { backedUp: false, reason: 'no-storage-secret' };
  }
  let files;
  try {
    files = await captureBackendDbFiles(dataDir, options);
    validateFiles(files);
  } catch (err) {
    lastError = mongoErrorMessage(err);
    return { backedUp: false, reason: 'capture-failed' };
  }
  const sizeBytes = files.reduce((sum, f) => sum + f.data.length, 0);
  const maxBytes = maxBytesFor(options, env);
  if (sizeBytes > maxBytes) {
    lastError = `Backend DB snapshot too large (${sizeBytes} bytes exceeds ${maxBytes}); keeping the previous snapshot.`;
    console.error('[backend-state]', lastError);
    return { backedUp: false, reason: 'too-large' };
  }
  const hash = contentHash(files);
  if (hash === lastBackupHash) return { backedUp: false, reason: 'unchanged' };
  // Guard: never overwrite a good snapshot with a fresh/empty DB. A
  // backup needs proof the pool holds a cookie, an explicit admin
  // action (paste/clear), a DB restored from MongoDB this boot, or a
  // known-absent snapshot on an already-running backend.
  const poolCount = await resolvePoolCount(options);
  const eligible = (poolCount !== null && poolCount > 0)
    || options.allowEmptyPool === true
    || restoredFromMongo
    || (restoreOutcome === 'already-running' && !snapshotPresent);
  if (!eligible) return { backedUp: false, reason: 'pool-empty-or-unknown' };
  try {
    const store = await resolveStore(options, env);
    if (!store) return { backedUp: false, reason: 'no-mongo' };
    const doc = encodeBackendStateDoc(files, secret);
    await store.saveDoc(BACKEND_STATE_DOC_ID, doc);
    snapshotPresent = true;
    snapshotUpdatedAt = doc.updated_at;
    snapshotSizeBytes = doc.size_bytes;
    lastBackupAt = doc.updated_at;
    lastBackupHash = hash;
    lastError = null;
    console.log(`[backend-state] backend DB snapshot saved to MongoDB (${reason})`);
    return { backedUp: true, reason };
  } catch (err) {
    lastError = `Backend snapshot save failed (${mongoErrorMessage(err)}).`;
    console.error('[backend-state]', lastError);
    return { backedUp: false, reason: 'save-failed' };
  }
}

// Serialized so worker/hook/shutdown backups never race each other.
export function backupBackendState(options = {}) {
  const run = backupChain.then(() => backupInner(options), () => backupInner(options));
  backupChain = run.catch(() => {});
  return run;
}

// Debounced background backup for hot paths (successful generate): the
// request returns immediately and MongoDB is touched seconds later.
export function scheduleBackendStateBackup(reason = 'generate', options = {}) {
  if (scheduleTimer) return schedulePromise;
  schedulePromise = new Promise((resolve) => {
    scheduleTimer = setTimeout(() => {
      scheduleTimer = null;
      schedulePromise = null;
      backupBackendState({ ...options, reason }).then(resolve, resolve);
    }, options.delayMs ?? SCHEDULE_DELAY_MS);
    if (typeof scheduleTimer.unref === 'function') scheduleTimer.unref();
  });
  return schedulePromise;
}

export function startBackendStateWorker(options = {}) {
  if (workerTimer) return workerTimer;
  const intervalMs = options.intervalMs > 0 ? options.intervalMs : WORKER_INTERVAL_MS;
  workerTimer = setInterval(() => {
    backupBackendState({ ...options, reason: 'periodic' }).catch(() => {});
  }, intervalMs);
  if (typeof workerTimer.unref === 'function') workerTimer.unref();
  return workerTimer;
}

export function stopBackendStateWorker() {
  if (workerTimer) clearInterval(workerTimer);
  workerTimer = null;
  if (scheduleTimer) clearTimeout(scheduleTimer);
  scheduleTimer = null;
  schedulePromise = null;
}
