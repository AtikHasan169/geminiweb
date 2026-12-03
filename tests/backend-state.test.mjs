// Backend DB (gemini.db) MongoDB snapshot tests (offline, mocked doc
// store, fake/real SQLite files). The Go backend keeps the Google-rotated
// cookie only in gemini.db; the snapshot is what survives a redeploy
// without a Railway Volume: cold start restores it into the ephemeral
// data dir before the backend spawns, rotations upload back in the
// background (60 s worker + hooks), never on a normal request.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const rootDir = fs.mkdtempSync(path.join(os.tmpdir(), 'geminiweb-backend-state-'));
process.env.GEMINIWEB_DATA_DIR = rootDir;
process.env.GEMINIWEB_BACKEND_PORT = '18084';
process.env.GEMINIWEB_BINARY_PATH = path.join(rootDir, 'stub-binary.mjs');
delete process.env.MONGODB_URI;
delete process.env.MONGO_URI;
delete process.env.MONGODB_URL;
delete process.env.MONGO_URL;
delete process.env.MONGO_PUBLIC_URL;

const state = await import('../src/backend-state.mjs');

const ENV = { MONGODB_URI: 'mongodb://x', APP_PASSWORD: 'test-secret' };
const MARKER = 'ROTATED-COOKIE-MARKER-9f27';

function mockStore(initial = null) {
  const s = { doc: initial, saves: [], loads: 0 };
  return {
    state: s,
    async loadDoc() { s.loads += 1; return s.doc; },
    async saveDoc(id, doc) { s.saves.push({ id, doc }); s.doc = doc; },
    async deleteDoc() { s.doc = null; },
  };
}

function fakeDb(marker = MARKER, size = 4096) {
  const buf = Buffer.alloc(size, 0x2e);
  Buffer.from('SQLite format 3\0', 'utf8').copy(buf, 0);
  Buffer.from(marker, 'utf8').copy(buf, 100);
  return buf;
}

function freshDir(name) {
  const dir = path.join(rootDir, name);
  fs.mkdirSync(dir, { recursive: true });
  return dir;
}

// WAL checksum (SQLite file format): s1/s2 over 8-byte chunks.
function walChecksum(buf, bigEndian, s1 = 0, s2 = 0) {
  for (let i = 0; i < buf.length; i += 8) {
    const x = bigEndian ? buf.readUInt32BE(i) : buf.readUInt32LE(i);
    const y = bigEndian ? buf.readUInt32BE(i + 4) : buf.readUInt32LE(i + 4);
    s1 = (s1 + x + s2) >>> 0;
    s2 = (s2 + y + s1) >>> 0;
  }
  return [s1, s2];
}

function fakeWal(pageMarker = 'WAL-PAGE-MARKER') {
  const pageSize = 512;
  const header = Buffer.alloc(32);
  header.writeUInt32BE(0x377f0682, 0); // magic, little-endian checksums
  header.writeUInt32BE(3007000, 4);
  header.writeUInt32BE(pageSize, 8);
  header.writeUInt32BE(0, 12); // checkpoint sequence
  header.writeUInt32BE(0x11223344, 16); // salt-1
  header.writeUInt32BE(0x55667788, 20); // salt-2
  const [hc1, hc2] = walChecksum(header.subarray(0, 24), false);
  header.writeUInt32BE(hc1, 24);
  header.writeUInt32BE(hc2, 28);
  const page = Buffer.alloc(pageSize, 0x41);
  Buffer.from(pageMarker).copy(page, 0);
  const frameHeader = Buffer.alloc(24);
  frameHeader.writeUInt32BE(2, 0); // page number
  frameHeader.writeUInt32BE(2, 4); // commit: db size in pages
  frameHeader.writeUInt32BE(0x11223344, 8);
  frameHeader.writeUInt32BE(0x55667788, 12);
  let [c1, c2] = walChecksum(frameHeader.subarray(0, 8), false, hc1, hc2);
  [c1, c2] = walChecksum(page, false, c1, c2);
  frameHeader.writeUInt32BE(c1, 16);
  frameHeader.writeUInt32BE(c2, 20);
  return Buffer.concat([header, frameHeader, page]);
}

test('backup on change writes an encrypted snapshot; no-change skips', async () => {
  state.resetBackendStateForTests();
  const dir = freshDir('change');
  fs.writeFileSync(path.join(dir, 'gemini.db'), fakeDb());
  const store = mockStore(null);
  // Restore attempt first (absent snapshot -> seed path), then backup.
  const restored = await state.restoreBackendState({ store, env: ENV, dataDir: dir });
  assert.equal(restored.restored, false);
  assert.equal(restored.reason, 'absent');

  const first = await state.backupBackendState({
    store, env: ENV, dataDir: dir, reason: 'paste', poolNonEmpty: true, capture: 'copy',
  });
  assert.equal(first.backedUp, true);
  assert.equal(store.state.saves.length, 1);
  const doc = store.state.saves[0].doc;
  assert.equal(store.state.saves[0].id, state.BACKEND_STATE_DOC_ID);
  assert.equal(doc.version, 1);
  assert.ok(doc.content_hash);
  assert.ok(doc.updated_at);
  assert.equal(doc.size_bytes, 4096);
  // Encrypted at rest: no plaintext marker anywhere in the document.
  assert.equal(JSON.stringify(doc).includes(MARKER), false);
  assert.ok(doc.blob);

  const again = await state.backupBackendState({
    store, env: ENV, dataDir: dir, reason: 'periodic', poolNonEmpty: true, capture: 'copy',
  });
  assert.equal(again.backedUp, false);
  assert.equal(again.reason, 'unchanged');
  assert.equal(store.state.saves.length, 1);

  fs.writeFileSync(path.join(dir, 'gemini.db'), fakeDb('ROTATED-AGAIN-MARKER'));
  const changed = await state.backupBackendState({
    store, env: ENV, dataDir: dir, reason: 'periodic', poolNonEmpty: true, capture: 'copy',
  });
  assert.equal(changed.backedUp, true);
  assert.equal(store.state.saves.length, 2);
  assert.notEqual(store.state.saves[1].doc.content_hash, doc.content_hash);

  const status = state.backendStateStatus();
  assert.equal(status.snapshotPresent, true);
  assert.ok(status.lastBackupAt);
  assert.equal(JSON.stringify(status).includes(MARKER), false);
});

test('restore writes the snapshot into a fresh data dir (redeploy)', async () => {
  state.resetBackendStateForTests();
  const dirA = freshDir('restore-a');
  fs.writeFileSync(path.join(dirA, 'gemini.db'), fakeDb());
  const store = mockStore(null);
  await state.restoreBackendState({ store, env: ENV, dataDir: dirA });
  await state.backupBackendState({
    store, env: ENV, dataDir: dirA, reason: 'paste', poolNonEmpty: true, capture: 'copy',
  });

  // Redeploy: brand-new ephemeral dir, stale wal/shm lying around.
  state.resetBackendStateForTests();
  const dirB = freshDir('restore-b');
  fs.writeFileSync(path.join(dirB, 'gemini.db-wal'), 'stale-wal');
  fs.writeFileSync(path.join(dirB, 'gemini.db-shm'), 'stale-shm');
  const restored = await state.restoreBackendState({ store, env: ENV, dataDir: dirB });
  assert.equal(restored.restored, true);
  assert.ok(fs.readFileSync(path.join(dirB, 'gemini.db')).includes(MARKER));
  assert.equal(fs.existsSync(path.join(dirB, 'gemini.db-wal')), false);
  assert.equal(fs.existsSync(path.join(dirB, 'gemini.db-shm')), false);
  assert.equal(fs.statSync(path.join(dirB, 'gemini.db')).mode & 0o777, 0o600);
  const status = state.backendStateStatus();
  assert.equal(status.restoreOutcome, 'restored');
  assert.ok(status.lastRestoreAt);
});

test('restore happens before the backend spawns', async () => {
  state.resetBackendStateForTests();
  // The binary spawns against DATA_DIR (rootDir), so restore targets it.
  const dir = rootDir;
  const seenFile = path.join(dir, 'seen-at-spawn.txt');
  const stubPath = path.join(dir, 'stub-binary.mjs');
  fs.writeFileSync(stubPath, `
import http from 'node:http';
import fs from 'node:fs';
const dbIdx = process.argv.indexOf('--db');
let seen = 'NO-DB';
try { seen = fs.readFileSync(process.argv[dbIdx + 1], 'utf8').includes('${MARKER}') ? 'MARKER' : 'OTHER'; } catch {}
fs.writeFileSync(${JSON.stringify(seenFile)}, seen);
http.createServer((req, res) => {
  res.writeHead(200, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify(req.url === '/v1/models'
    ? { data: [{ id: 'gemini-3.6-flash' }] }
    : { version: 'stub', capabilities: { account_proxy_binding: true } }));
}).listen(18084, '127.0.0.1');
`);
  // Snapshot doc built from a fake DB, as a previous deploy left it.
  const doc = state.encodeBackendStateDoc(
    [{ name: 'gemini.db', data: fakeDb() }], 'test-secret',
  );
  const store = mockStore(doc);
  const binary = await import('../src/binary.mjs');
  const setup = await binary.ensureBackend({
    backendState: { store, env: ENV, dataDir: dir },
  });
  assert.equal(setup.origin, 'http://127.0.0.1:18084');
  assert.equal(fs.readFileSync(seenFile, 'utf8'), 'MARKER');
  binary.stopBackend();
  await new Promise((r) => setTimeout(r, 500));
});

test('corrupt snapshot falls back to the seed path, never crashes', async () => {
  state.resetBackendStateForTests();
  const dir = freshDir('corrupt');
  fs.writeFileSync(path.join(dir, 'gemini.db'), fakeDb('LOCAL-DB-MARKER'));
  const good = state.encodeBackendStateDoc(
    [{ name: 'gemini.db', data: fakeDb() }], 'test-secret',
  );
  const tampered = { ...good, blob: Buffer.from('garbage-blob').toString('base64') };
  const store = mockStore(tampered);
  const restored = await state.restoreBackendState({ store, env: ENV, dataDir: dir });
  assert.equal(restored.restored, false);
  assert.equal(restored.reason, 'corrupt');
  // Local DB untouched; seed sync (existing cookie path) proceeds.
  assert.ok(fs.readFileSync(path.join(dir, 'gemini.db')).includes('LOCAL-DB-MARKER'));
  // An empty-pool backup must not overwrite the (possibly recoverable)
  // snapshot; after the seed lands a pool entry, backup replaces it.
  const blocked = await state.backupBackendState({
    store, env: ENV, dataDir: dir, reason: 'periodic', poolCount: 0, capture: 'copy',
  });
  assert.equal(blocked.backedUp, false);
  assert.equal(store.state.saves.length, 0);
  const seeded = await state.backupBackendState({
    store, env: ENV, dataDir: dir, reason: 'seed-sync', poolCount: 1, capture: 'copy',
  });
  assert.equal(seeded.backedUp, true);
  assert.equal(store.state.saves.length, 1);
});

test('no backup before a restore attempt; fresh empty DB never overwrites', async () => {
  state.resetBackendStateForTests();
  const dir = freshDir('guard');
  fs.writeFileSync(path.join(dir, 'gemini.db'), fakeDb('FRESH-EMPTY-MARKER'));
  const good = state.encodeBackendStateDoc(
    [{ name: 'gemini.db', data: fakeDb() }], 'test-secret',
  );
  const store = mockStore(good);
  const early = await state.backupBackendState({
    store, env: ENV, dataDir: dir, reason: 'periodic', poolCount: 1, capture: 'copy',
  });
  assert.equal(early.backedUp, false);
  assert.equal(early.reason, 'restore-not-attempted');
  assert.equal(store.state.saves.length, 0);

  // Absent snapshot + empty pool: no empty snapshot is created.
  state.resetBackendStateForTests();
  const emptyStore = mockStore(null);
  await state.restoreBackendState({ store: emptyStore, env: ENV, dataDir: dir });
  const empty = await state.backupBackendState({
    store: emptyStore, env: ENV, dataDir: dir, reason: 'periodic', poolCount: 0, capture: 'copy',
  });
  assert.equal(empty.backedUp, false);
  assert.equal(emptyStore.state.saves.length, 0);
});

test('WAL set is captured consistently and restored; shm never stored', async () => {
  state.resetBackendStateForTests();
  const dir = freshDir('wal');
  fs.writeFileSync(path.join(dir, 'gemini.db'), fakeDb());
  const wal = fakeWal();
  // Garbage tail after the last valid frame (torn append) is trimmed.
  fs.writeFileSync(path.join(dir, 'gemini.db-wal'), Buffer.concat([wal, Buffer.from('TORN')]));
  fs.writeFileSync(path.join(dir, 'gemini.db-shm'), 'shm-index');
  const store = mockStore(null);
  await state.restoreBackendState({ store, env: ENV, dataDir: dir });
  const backed = await state.backupBackendState({
    store, env: ENV, dataDir: dir, reason: 'periodic', poolCount: 1, capture: 'copy',
  });
  assert.equal(backed.backedUp, true);
  const decoded = state.decodeBackendStateDoc(store.state.doc, ['test-secret']);
  assert.deepEqual(decoded.files.map((f) => f.name).sort(), ['gemini.db', 'gemini.db-wal']);
  const walFile = decoded.files.find((f) => f.name === 'gemini.db-wal');
  assert.equal(walFile.data.length, wal.length);
  assert.ok(walFile.data.includes('WAL-PAGE-MARKER'));

  state.resetBackendStateForTests();
  const dirB = freshDir('wal-b');
  const restored = await state.restoreBackendState({ store, env: ENV, dataDir: dirB });
  assert.equal(restored.restored, true);
  assert.equal(fs.readFileSync(path.join(dirB, 'gemini.db-wal')).length, wal.length);
  assert.equal(fs.existsSync(path.join(dirB, 'gemini.db-shm')), false);
});

test('real SQLite WAL database snapshots via online backup when available', async (t) => {
  let DatabaseSync;
  try {
    ({ DatabaseSync } = await import('node:sqlite'));
  } catch {
    t.skip('node:sqlite unavailable');
    return;
  }
  state.resetBackendStateForTests();
  const dir = freshDir('real-wal');
  const dbPath = path.join(dir, 'gemini.db');
  const db = new DatabaseSync(dbPath);
  db.exec('PRAGMA journal_mode=WAL; CREATE TABLE pool (cookie TEXT);');
  db.prepare('INSERT INTO pool VALUES (?)').run(MARKER);
  // Connection stays open with data only in the WAL, like the live backend.
  const store = mockStore(null);
  await state.restoreBackendState({ store, env: ENV, dataDir: dir });
  const backed = await state.backupBackendState({
    store, env: ENV, dataDir: dir, reason: 'periodic', poolCount: 1,
  });
  db.close();
  assert.equal(backed.backedUp, true);
  assert.equal(JSON.stringify(store.state.doc).includes(MARKER), false);

  state.resetBackendStateForTests();
  const dirB = freshDir('real-wal-b');
  const restored = await state.restoreBackendState({ store, env: ENV, dataDir: dirB });
  assert.equal(restored.restored, true);
  const reopened = new DatabaseSync(path.join(dirB, 'gemini.db'), { readOnly: true });
  const row = reopened.prepare('SELECT cookie FROM pool').get();
  reopened.close();
  assert.equal(row.cookie, MARKER);
});

test('size guard refuses an oversized DB and keeps the old snapshot', async () => {
  state.resetBackendStateForTests();
  const dir = freshDir('size');
  fs.writeFileSync(path.join(dir, 'gemini.db'), fakeDb(MARKER, 8192));
  const store = mockStore(null);
  await state.restoreBackendState({ store, env: ENV, dataDir: dir });
  const result = await state.backupBackendState({
    store, env: ENV, dataDir: dir, reason: 'paste', poolNonEmpty: true,
    capture: 'copy', maxBytes: 4096,
  });
  assert.equal(result.backedUp, false);
  assert.equal(result.reason, 'too-large');
  assert.equal(store.state.saves.length, 0);
  assert.match(state.backendStateStatus().lastError, /too large|exceeds/i);
});

test('local DB newer than the snapshot is kept; older is replaced', async () => {
  const doc = state.encodeBackendStateDoc(
    [{ name: 'gemini.db', data: fakeDb() }], 'test-secret',
    { now: new Date('2026-12-03T00:00:00.000Z') },
  );
  state.resetBackendStateForTests();
  const dirNew = freshDir('newer');
  const localPath = path.join(dirNew, 'gemini.db');
  fs.writeFileSync(localPath, fakeDb('LOCAL-NEWER-MARKER'));
  const future = new Date('2026-12-03T01:00:00.000Z');
  fs.utimesSync(localPath, future, future);
  const kept = await state.restoreBackendState({
    store: mockStore(doc), env: ENV, dataDir: dirNew,
  });
  assert.equal(kept.restored, false);
  assert.equal(kept.reason, 'local-newer');
  assert.ok(fs.readFileSync(localPath).includes('LOCAL-NEWER-MARKER'));

  state.resetBackendStateForTests();
  const dirOld = freshDir('older');
  const oldPath = path.join(dirOld, 'gemini.db');
  fs.writeFileSync(oldPath, fakeDb('LOCAL-OLDER-MARKER'));
  const past = new Date('2026-12-02T00:00:00.000Z');
  fs.utimesSync(oldPath, past, past);
  const replaced = await state.restoreBackendState({
    store: mockStore(doc), env: ENV, dataDir: dirOld,
  });
  assert.equal(replaced.restored, true);
  assert.ok(fs.readFileSync(oldPath).includes(MARKER));
});

test('without a storage secret nothing is stored in plain text', async () => {
  state.resetBackendStateForTests();
  const dir = freshDir('no-secret');
  fs.writeFileSync(path.join(dir, 'gemini.db'), fakeDb());
  const store = mockStore(null);
  const env = { MONGODB_URI: 'mongodb://x' };
  await state.restoreBackendState({ store, env, dataDir: dir });
  const result = await state.backupBackendState({
    store, env, dataDir: dir, reason: 'paste', poolNonEmpty: true, capture: 'copy',
  });
  assert.equal(result.backedUp, false);
  assert.equal(result.reason, 'no-storage-secret');
  assert.equal(store.state.saves.length, 0);
});

test('periodic worker uploads rotations in the background', async () => {
  state.resetBackendStateForTests();
  const dir = freshDir('worker');
  fs.writeFileSync(path.join(dir, 'gemini.db'), fakeDb());
  const store = mockStore(null);
  await state.restoreBackendState({ store, env: ENV, dataDir: dir });
  const timer = state.startBackendStateWorker({
    store, env: ENV, dataDir: dir, intervalMs: 25, capture: 'copy',
    poolCheck: async () => ({ poolCount: 1 }),
  });
  try {
    await new Promise((r) => setTimeout(r, 120));
    assert.equal(store.state.saves.length, 1);
    fs.writeFileSync(path.join(dir, 'gemini.db'), fakeDb('WORKER-ROTATED'));
    await new Promise((r) => setTimeout(r, 120));
    assert.equal(store.state.saves.length, 2);
  } finally {
    state.stopBackendStateWorker();
    assert.ok(timer);
  }
});
