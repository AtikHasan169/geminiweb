// MongoDB storage tests (offline, mocked doc stores): shared env
// resolution, cookie + usage cold load, file migration, encrypted cookie
// documents, debounced usage write-back, awaited admin writes, fallback.
import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'geminiweb-mongo-'));
process.env.GEMINIWEB_DATA_DIR = tmpDir;
delete process.env.MONGODB_URI;
delete process.env.MONGO_URI;
delete process.env.MONGODB_URL;
delete process.env.MONGO_URL;
delete process.env.MONGO_PUBLIC_URL;

const mongo = await import('../src/mongo.mjs');
const cookies = await import('../src/cookies.mjs');
const { Usage } = await import('../src/usage.mjs');

function mockStore(initial = null) {
  const state = { doc: initial, saves: [], deletes: 0, loads: 0 };
  return {
    state,
    async loadDoc() { state.loads += 1; return state.doc; },
    async saveDoc(id, doc) { state.saves.push({ id, doc }); state.doc = doc; },
    async deleteDoc() { state.deletes += 1; state.doc = null; },
  };
}

const FULL_HEADER = [
  'SID=a', 'HSID=b', 'SSID=c', 'APISID=d', 'SAPISID=e',
  '__Secure-1PSID=secret-psid-value', '__Secure-1PSIDTS=secret-ts', 'OSID=f',
].join('; ');

function cookieRecord() {
  return {
    configured: true,
    source: 'admin_store',
    mode: 'header',
    authUser: '0',
    fingerprint: 'abc123abc123',
    cookieId: 7,
    updatedAt: '2026-12-02T00:00:00.000Z',
    lastRefreshedAt: '2026-12-02T00:00:00.000Z',
    cookie_header: FULL_HEADER,
    secure_1psid: 'secret-psid-value',
    secure_1psidts: 'secret-ts',
  };
}

test('shared Mongo env resolution accepts Railway names in order', () => {
  assert.equal(mongo.mongoUriFromEnv({ MONGO_URL: 'mongodb://railway' }), 'mongodb://railway');
  assert.equal(
    mongo.mongoUriFromEnv({ MONGO_PUBLIC_URL: 'mongodb://public' }),
    'mongodb://public',
  );
  assert.equal(
    mongo.mongoUriFromEnv({ MONGODB_URI: 'mongodb://a', MONGO_URL: 'mongodb://b' }),
    'mongodb://a',
  );
  assert.equal(mongo.mongoConfigured({ MONGO_PUBLIC_URL: 'mongodb://public' }), true);
  assert.equal(mongo.mongoConfigured({}), false);
  assert.equal(mongo.resolveMongoDbName({}, 'mongodb://h:27017/mydb'), 'mydb');
  assert.equal(mongo.resolveMongoDbName({}, 'mongodb://h:27017'), 'gemini_gateway');
  assert.equal(
    mongo.resolveMongoDbName({ MONGODB_DB_NAME: 'chosen' }, 'mongodb://h/other'),
    'chosen',
  );
});

test('cookie doc is encrypted at rest and round-trips', () => {
  const doc = cookies.encodeCookieDoc(cookieRecord(), 'test-secret');
  assert.ok(doc.blob);
  assert.equal(JSON.stringify(doc).includes('secret-psid-value'), false);
  const decoded = cookies.decodeCookieDoc(doc, 'test-secret');
  assert.equal(decoded.cookie_header, FULL_HEADER);
  assert.equal(decoded.cookieId, 7);
});

test('legacy STD1 cookie payload decodes', () => {
  const secret = 'legacy-secret';
  const plain = Buffer.from(JSON.stringify(cookieRecord()), 'utf8');
  const key = crypto.pbkdf2Sync(
    secret, 'gemini-gateway-cookie-store-v1', 200_000, 32, 'sha256',
  );
  const nonce = Buffer.from('0123456789abcdef');
  const stream = [];
  let counter = 0;
  while (Buffer.concat(stream).length < plain.length) {
    const block = Buffer.alloc(4);
    block.writeUInt32BE(counter);
    stream.push(crypto.createHash('sha256').update(key).update(nonce).update(block).digest());
    counter += 1;
  }
  const keystream = Buffer.concat(stream).subarray(0, plain.length);
  const cipher = Buffer.from(plain.map((b, i) => b ^ keystream[i]));
  const tag = crypto.createHmac('sha256', key).update(nonce).update(cipher).digest();
  const payload = `STD1:${Buffer.concat([nonce, tag, cipher]).toString('base64url')}`;
  const decoded = cookies.decodeCookieDoc({ encrypted_payload: payload }, secret);
  assert.equal(decoded.secure_1psid, 'secret-psid-value');
});

test('cookie cold load from MongoDB serves status from cache', async () => {
  cookies.resetCookieCacheForTests();
  fs.rmSync(path.join(tmpDir, 'cookie-status.json'), { force: true });
  const env = { MONGO_URL: 'mongodb://railway', APP_PASSWORD: 'test-secret' };
  const store = mockStore(cookies.encodeCookieDoc(cookieRecord(), 'test-secret'));
  const status = await cookies.initCookieStore({ store, env, force: true });
  assert.equal(status.configured, true);
  assert.equal(status.storageBackend, 'mongodb');
  assert.equal(status.mongoConfigured, true);
  assert.equal(status.mongoConnected, true);
  assert.equal(status.fingerprint, 'abc123abc123');
  // File fallback copy holds metadata only, never the raw cookie.
  const fileText = fs.readFileSync(path.join(tmpDir, 'cookie-status.json'), 'utf8');
  assert.equal(fileText.includes('secret-psid-value'), false);
});

test('cookie file record migrates to MongoDB on cold load', async () => {
  cookies.resetCookieCacheForTests();
  fs.writeFileSync(
    path.join(tmpDir, 'cookie-status.json'),
    JSON.stringify(cookieRecord()),
  );
  const env = { MONGODB_URI: 'mongodb://x', APP_PASSWORD: 'test-secret' };
  const store = mockStore(null);
  const status = await cookies.initCookieStore({ store, env, force: true });
  assert.equal(status.storageBackend, 'mongodb');
  assert.equal(store.state.saves.length, 1);
  assert.equal(store.state.saves[0].id, 'active_session');
  assert.ok(store.state.saves[0].doc.blob);
  assert.equal(JSON.stringify(store.state.saves[0].doc).includes('secret-psid-value'), false);
});

test('metadata-only file record never creates a MongoDB cookie doc', async () => {
  cookies.resetCookieCacheForTests();
  fs.writeFileSync(
    path.join(tmpDir, 'cookie-status.json'),
    JSON.stringify({ ...cookieRecord(), cookie_header: '', secure_1psid: '', secure_1psidts: '' }),
  );
  const env = { MONGODB_URI: 'mongodb://x', APP_PASSWORD: 'test-secret' };
  const store = mockStore(null);
  await cookies.initCookieStore({ store, env, force: true });
  assert.equal(store.state.saves.length, 0);
});

test('cookie blob decrypts under any secret in the chain', () => {
  const doc = cookies.encodeCookieDoc(cookieRecord(), 'old-app-password');
  const decoded = cookies.decodeCookieDoc(doc, ['new-epassport-secret', 'old-app-password']);
  assert.equal(decoded.cookie_header, FULL_HEADER);
  assert.deepEqual(
    mongo.storageSecretsFromEnv({ EPASSPORT_STATE_SECRET: 's1', APP_PASSWORD: 's2' }),
    ['s1', 's2'],
  );
});

test('failed cold load is retried, not cached forever', async () => {
  cookies.resetCookieCacheForTests();
  fs.rmSync(path.join(tmpDir, 'cookie-status.json'), { force: true });
  const failing = {
    async loadDoc() { throw new Error('connection refused'); },
    async saveDoc() {},
    async deleteDoc() {},
  };
  const env = { MONGODB_URI: 'mongodb://x', APP_PASSWORD: 'test-secret' };
  const first = await cookies.initCookieStore({
    store: failing, env, force: true, retryDelayMs: 0,
  });
  assert.equal(first.mongoConnected, false);
  // Retry window passed: next init reloads (here from a healthy store).
  const store = mockStore(cookies.encodeCookieDoc(cookieRecord(), 'test-secret'));
  const second = await cookies.initCookieStore({ store, env });
  assert.equal(second.mongoConnected, true);
  assert.equal(second.configured, true);
});

test('cookie store falls back to file without MongoDB', async () => {
  cookies.resetCookieCacheForTests();
  const status = await cookies.initCookieStore({ env: {}, force: true });
  assert.equal(status.mongoConfigured, false);
  assert.equal(status.mongoConnected, false);
  assert.equal(status.storageBackend, 'file');
});

test('file fallback keeps the raw cookie encrypted for restart sync', async () => {
  cookies.resetCookieCacheForTests();
  const env = { MONGODB_URI: 'mongodb://x', APP_PASSWORD: 'test-secret' };
  const store = mockStore(cookies.encodeCookieDoc(cookieRecord(), 'test-secret'));
  await cookies.initCookieStore({ store, env, force: true });
  const fileText = fs.readFileSync(path.join(tmpDir, 'cookie-status.json'), 'utf8');
  assert.equal(fileText.includes('secret-psid-value'), false);
  assert.ok(JSON.parse(fileText).blob);
  // Restart without MongoDB: record (incl. raw header) recovered from file.
  cookies.resetCookieCacheForTests();
  const status = await cookies.initCookieStore({ env: { APP_PASSWORD: 'test-secret' }, force: true });
  assert.equal(status.configured, true);
  assert.equal(status.storageBackend, 'file');
});

test('cookie MongoDB failure falls back to file and reports error', async () => {
  cookies.resetCookieCacheForTests();
  const store = {
    async loadDoc() { throw new Error('connection refused'); },
    async saveDoc() {},
    async deleteDoc() {},
  };
  const status = await cookies.initCookieStore({
    store, env: { MONGODB_URI: 'mongodb://x' }, force: true,
  });
  assert.equal(status.storageBackend, 'file');
  assert.equal(status.mongoConnected, false);
  assert.match(status.mongoError, /connection refused/);
});

function usageState(rpmLimit = 7) {
  return {
    config: { enabled: true, rpmLimit, rpdLimit: 100, tpmLimit: 1000, tpdLimit: 10000, modelLimits: {} },
    updatedAt: null,
    dayUtc: new Date().toISOString().slice(0, 10),
    minuteSlot: Math.floor(Date.now() / 60000),
    global: {
      requestsThisMinute: 0, requestsToday: 3, tokensThisMinute: 0,
      tokensToday: 30, totalRequestsAllTime: 9,
    },
    models: {},
  };
}

test('usage cold load from MongoDB + debounced background write-back', async () => {
  const file = path.join(tmpDir, 'usage-cold.json');
  const store = mockStore({ _id: 'gateway_usage_state', state: usageState(7) });
  const usage = new Usage({
    file, store, env: { MONGO_PUBLIC_URL: 'mongodb://public' }, debounceMs: 5,
  });
  const snap = await usage.init();
  assert.equal(snap.storageBackend, 'mongodb');
  assert.equal(snap.mongoConfigured, true);
  assert.equal(snap.mongoConnected, true);
  assert.equal(snap.config.rpmLimit, 7);
  assert.equal(snap.global.requestsToday, 3);
  usage.checkAndReserve('gemini-3.6-flash', 10);
  usage.recordCompleted('gemini-3.6-flash', 10, 5, 0);
  assert.equal(store.state.saves.length, 0); // debounced, not per-request
  await new Promise((r) => setTimeout(r, 40));
  assert.equal(store.state.saves.length, 1);
  assert.equal(store.state.saves[0].doc.state.global.requestsToday, 4);
});

test('concurrent cold loads share one in-flight Mongo connect (boot race)', async () => {
  // Regression: at boot, cookie sync and usage cold load call into the
  // shared Mongo client concurrently. The second caller used to receive
  // the half-built cache entry ({uri, dbName, pending}, no db) and crash
  // with "Cannot read properties of undefined (reading 'collection')",
  // silently dropping usage to the file store.
  await mongo.resetMongoClientCache();
  const docs = new Map([
    ['usage_limits:gateway_usage_state', { _id: 'gateway_usage_state', state: usageState(7) }],
  ]);
  let connects = 0;
  class FakeMongoClient {
    async connect() {
      connects += 1;
      await new Promise((r) => setTimeout(r, 30));
    }
    db() {
      return {
        collection: (name) => ({
          findOne: async ({ _id }) => docs.get(`${name}:${_id}`) || null,
          replaceOne: async ({ _id }, doc) => { docs.set(`${name}:${_id}`, doc); },
          deleteOne: async ({ _id }) => { docs.delete(`${name}:${_id}`); },
        }),
      };
    }
    async close() {}
  }
  const env = { MONGODB_URI: 'mongodb://fake/gemini_gateway' };
  const usage = new Usage({
    file: path.join(tmpDir, 'usage-race.json'),
    env,
    MongoClient: FakeMongoClient,
    debounceMs: 5,
  });
  // Cookie-style collection fetch and usage init race the first connect.
  const [cookieCollection, snap] = await Promise.all([
    mongo.getMongoCollection('cookie_sessions', env, { MongoClient: FakeMongoClient }),
    usage.init(),
  ]);
  assert.equal(cookieCollection.findOne.length >= 0, true);
  assert.equal(snap.storageBackend, 'mongodb');
  assert.equal(snap.mongoConnected, true);
  assert.equal(snap.mongoError, null);
  assert.equal(snap.config.rpmLimit, 7);
  assert.equal(snap.global.requestsToday, 3);
  assert.equal(connects, 1);
  // Write-back through the same shared client works after the race.
  usage.checkAndReserve('gemini-3.6-flash', 10);
  usage.recordCompleted('gemini-3.6-flash', 10, 5, 0);
  await new Promise((r) => setTimeout(r, 40));
  assert.equal(
    docs.get('usage_limits:gateway_usage_state').state.global.requestsToday,
    4,
  );
  await mongo.resetMongoClientCache();
});

test('usage admin config/reset await the MongoDB write', async () => {
  const file = path.join(tmpDir, 'usage-admin.json');
  const store = mockStore(null);
  const usage = new Usage({
    file, store, env: { MONGODB_URI: 'mongodb://x' }, debounceMs: 60_000,
  });
  await usage.init();
  const snap = await usage.updateConfig({ rpmLimit: 11 });
  assert.equal(snap.config.rpmLimit, 11);
  assert.equal(store.state.saves.length, 1);
  assert.equal(store.state.saves[0].doc.state.config.rpmLimit, 11);
  usage.recordCompleted('gemini-3.6-flash', 1, 1, 0);
  const reset = await usage.reset();
  assert.equal(reset.global.requestsToday, 0);
  assert.equal(store.state.saves.at(-1).doc.state.global.requestsToday, 0);
});

test('usage file state migrates to MongoDB; no MongoDB keeps file backend', async () => {
  const file = path.join(tmpDir, 'usage-migrate.json');
  fs.writeFileSync(file, JSON.stringify(usageState(13)));
  const store = mockStore(null);
  const usage = new Usage({ file, store, env: { MONGO_URL: 'mongodb://railway' } });
  const snap = await usage.init();
  assert.equal(snap.storageBackend, 'mongodb');
  assert.equal(snap.config.rpmLimit, 13);
  assert.equal(store.state.saves.length, 1);

  const fileOnly = new Usage({ file: path.join(tmpDir, 'usage-file.json'), env: {} });
  const fileSnap = await fileOnly.init();
  assert.equal(fileSnap.storageBackend, 'file');
  assert.equal(fileSnap.mongoConfigured, false);
});

test('index creation is once across fresh Collection objects and retries after failure', async () => {
  mongo.resetMongoIndexCacheForTests();
  let calls = 0;
  const makeCollection = () => ({
    namespace: 'gemini_gateway.family_card_families',
    async createIndex() {
      calls += 1;
      await new Promise((r) => setTimeout(r, 10));
      return 'idx';
    },
  });
  const specs = [[{ headHashes: 1 }], [{ updatedAt: -1 }]];
  const first = mongo.ensureMongoIndexesOnce(
    'family_card_families', makeCollection(), specs);
  const concurrent = mongo.ensureMongoIndexesOnce(
    'family_card_families', makeCollection(), specs);
  assert.equal(concurrent, first, 'concurrent callers share one promise');
  assert.equal(await first, true);
  assert.equal(await mongo.ensureMongoIndexesOnce(
    'family_card_families', makeCollection(), specs), true);
  assert.equal(calls, 2, 'two indexes created once, not per operation/object');

  mongo.resetMongoIndexCacheForTests();
  let attempts = 0;
  const flaky = () => ({
    namespace: 'gemini_gateway.flaky',
    async createIndex() {
      attempts += 1;
      if (attempts === 1) throw new Error('transient index failure');
      return 'idx';
    },
  });
  assert.equal(await mongo.ensureMongoIndexesOnce(
    'flaky', flaky(), [[{ a: 1 }]]), false);
  assert.equal(await mongo.ensureMongoIndexesOnce(
    'flaky', flaky(), [[{ a: 1 }]]), true);
  assert.equal(attempts, 2, 'failed attempt is forgotten for a later retry');
  mongo.resetMongoIndexCacheForTests();
});
