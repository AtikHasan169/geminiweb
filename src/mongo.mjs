// Shared MongoDB access for geminiweb storage.
//
// MongoDB is a cold-start load + write-back store: callers load their
// document once into memory, serve reads from the cache, and write back
// on change (awaited for admin actions, debounced/background for hot
// paths). One cached client is shared by the cookie store, the usage
// store and the e-Passport checker, with identical env/DB resolution.
import crypto from 'node:crypto';

export const DEFAULT_MONGO_DB_NAME = 'gemini_gateway';

export function cleanEnvValue(value) {
  let v = String(value ?? '').trim();
  if (v.length >= 2 && ((v[0] === '"' && v.at(-1) === '"') || (v[0] === "'" && v.at(-1) === "'"))) {
    v = v.slice(1, -1).trim();
  }
  return v;
}

export function trimmedEnv(env, name) {
  const value = env ? env[name] : undefined;
  return typeof value === 'string' ? value.trim() : '';
}

export function mongoUriFromEnv(env = process.env) {
  return trimmedEnv(env, 'MONGODB_URI')
    || trimmedEnv(env, 'MONGO_URI')
    || trimmedEnv(env, 'MONGODB_URL')
    // Railway's MongoDB service exposes these names; prefer the private
    // MONGO_URL over the public one.
    || trimmedEnv(env, 'MONGO_URL')
    || trimmedEnv(env, 'MONGO_PUBLIC_URL');
}

export function mongoConfigured(env = process.env) {
  return Boolean(mongoUriFromEnv(env));
}

export function resolveMongoDbName(env = process.env, uri = mongoUriFromEnv(env)) {
  const fromEnv = trimmedEnv(env, 'MONGODB_DB_NAME') || trimmedEnv(env, 'MONGODB_DATABASE');
  if (fromEnv) return fromEnv;
  const match = String(uri || '').match(/^mongodb(?:\+srv)?:\/\/[^/]+\/([^/?]+)/);
  if (match) {
    try {
      const name = decodeURIComponent(match[1]).trim();
      if (name) return name;
    } catch { /* fall through to the default */ }
  }
  return DEFAULT_MONGO_DB_NAME;
}

// Secret for encrypting stored secrets (Google cookie) at rest. Same
// fallback chain as geminiwebapi's cookie_store, plus EPASSPORT_STATE_SECRET
// so a deployment that already set that one gets encryption too.
const STORAGE_SECRET_NAMES = [
  'COOKIE_ENCRYPTION_SECRET',
  'SESSION_SECRET',
  'EPASSPORT_STATE_SECRET',
  'APP_PASSWORD',
  'ADMIN_PASSWORD',
  'GATEWAY_PASSWORD',
  'VITE_APP_PASSWORD',
];

export function storageSecretFromEnv(env = process.env) {
  for (const name of STORAGE_SECRET_NAMES) {
    const value = cleanEnvValue(env ? env[name] : '');
    if (value) return value;
  }
  return '';
}

// Every distinct secret in the chain. Decryption tries all of them, so
// adding e.g. EPASSPORT_STATE_SECRET after a cookie was encrypted under
// APP_PASSWORD does not make the stored cookie unreadable.
export function storageSecretsFromEnv(env = process.env) {
  const secrets = [];
  for (const name of STORAGE_SECRET_NAMES) {
    const value = cleanEnvValue(env ? env[name] : '');
    if (value && !secrets.includes(value)) secrets.push(value);
  }
  return secrets;
}

// AES-256-GCM blob: base64(iv12 | tag16 | ciphertext), key = SHA256(secret),
// plaintext is the JSON encoding of the given object. Same format the
// e-Passport state/config documents already use.
export function encryptJsonBlob(value, secret) {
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

export function decryptJsonBlob(blob, secret) {
  return JSON.parse(decryptBytesBlob(blob, secret).toString('utf8'));
}

// Same AES-256-GCM blob shape for binary payloads (backend DB snapshot).
export function encryptBytesBlob(bytes, secret) {
  const key = crypto.createHash('sha256').update(String(secret), 'utf8').digest();
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const ciphertext = Buffer.concat([
    cipher.update(Buffer.from(bytes)),
    cipher.final(),
  ]);
  const tag = cipher.getAuthTag();
  return Buffer.concat([iv, tag, ciphertext]).toString('base64');
}

export function decryptBytesBlob(blob, secret) {
  const raw = Buffer.from(String(blob), 'base64');
  if (raw.length < 12 + 16) throw new Error('blob too short');
  const iv = raw.subarray(0, 12);
  const tag = raw.subarray(12, 28);
  const ciphertext = raw.subarray(28);
  const key = crypto.createHash('sha256').update(String(secret), 'utf8').digest();
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
}

// Legacy geminiwebapi cookie_store payload ("STD1:" + urlsafe-base64
// nonce16 | hmac32 | xor-ciphertext, PBKDF2-HMAC-SHA256 key). Read-only
// support so a cookie document written by that project in the same
// MongoDB can be loaded and migrated to the AES-GCM blob shape.
export function decryptLegacyStd1Json(payload, secret) {
  const text = String(payload || '').trim();
  if (!text.startsWith('STD1:')) throw new Error('not an STD1 payload');
  const raw = Buffer.from(text.slice(5), 'base64url');
  if (raw.length < 48) throw new Error('corrupted STD1 payload');
  const nonce = raw.subarray(0, 16);
  const mac = raw.subarray(16, 48);
  const cipher = raw.subarray(48);
  const key = crypto.pbkdf2Sync(
    String(secret), 'gemini-gateway-cookie-store-v1', 200_000, 32, 'sha256',
  );
  const expected = crypto.createHmac('sha256', key).update(nonce).update(cipher).digest();
  if (!crypto.timingSafeEqual(mac, expected)) {
    throw new Error('cookie store signature mismatch');
  }
  const plain = Buffer.alloc(cipher.length);
  for (let offset = 0, idx = 0; offset < cipher.length; offset += 32, idx += 1) {
    const block = crypto.createHash('sha256')
      .update(key)
      .update(nonce)
      .update(Buffer.from([(idx >>> 24) & 255, (idx >>> 16) & 255, (idx >>> 8) & 255, idx & 255]))
      .digest();
    for (let i = 0; i < Math.min(32, cipher.length - offset); i += 1) {
      plain[offset + i] = cipher[offset + i] ^ block[i];
    }
  }
  return JSON.parse(plain.toString('utf8'));
}

// Cached Mongo client; the driver is imported dynamically so unit tests
// with an injected store never need the package installed.
let clientCache = null;

export async function getMongoClient(env = process.env, options = {}) {
  const uri = options.uri || mongoUriFromEnv(env);
  if (!uri) return null;
  const dbName = options.dbName || resolveMongoDbName(env, uri);
  if (clientCache && clientCache.uri === uri && clientCache.dbName === dbName) {
    // A concurrent caller may arrive while the first connect is still
    // in flight: the cache then holds only {uri, dbName, pending} with
    // no db yet. Await that same connect instead of returning the
    // half-built entry (which crashed callers on resolved.db.collection
    // at boot when cookie + usage cold loads raced).
    if (clientCache.pending) return clientCache.pending;
    return clientCache;
  }
  const pending = (async () => {
    let MongoClient = options.MongoClient;
    if (!MongoClient) {
      try {
        ({ MongoClient } = await import('mongodb'));
      } catch {
        throw Object.assign(new Error('MongoDB driver is unavailable.'), {
          code: 'mongo_unavailable',
        });
      }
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
    return { uri, dbName, client, db: client.db(dbName) };
  })();
  const previous = clientCache;
  clientCache = { uri, dbName, pending };
  try {
    const resolved = await pending;
    if (clientCache && clientCache.pending === pending) clientCache = resolved;
    if (previous && previous !== clientCache) {
      const old = previous.client || (previous.pending ? await previous.pending.catch(() => null) : null);
      if (old && old.client && old.client !== resolved.client) {
        try { await old.client.close(); } catch { /* ignore */ }
      }
    }
    return resolved;
  } catch (err) {
    if (clientCache && clientCache.pending === pending) clientCache = null;
    throw err;
  }
}

export async function getMongoCollection(collectionName, env = process.env, options = {}) {
  const resolved = await getMongoClient(env, options);
  if (!resolved) return null;
  // The driver returns a fresh Collection object on every call, so
  // callers must not key "indexes ensured" state by object identity.
  return resolved.db.collection(collectionName);
}

// Index creation is once per process + collection identity. Concurrent
// callers share the same in-flight promise; normal operations do not
// await it. A failed attempt is forgotten after it settles so a later
// operation can retry, without concurrent callers stampeding MongoDB
// with duplicate createIndex commands on every request.
const mongoIndexPromises = new Map();

function mongoIndexIdentity(key, collection) {
  const namespace = collection && (
    collection.namespace
    || (collection.s && collection.s.namespace)
    || [collection.dbName || (collection.s && collection.s.dbName),
      collection.collectionName || (collection.s && collection.s.name)]
      .filter(Boolean).join('.')
  );
  return `${String(key)}|${String(namespace || '')}`;
}

export function ensureMongoIndexesOnce(key, collection, specs) {
  if (!collection || typeof collection.createIndex !== 'function'
    || !Array.isArray(specs) || !specs.length) {
    return Promise.resolve(false);
  }
  const identity = mongoIndexIdentity(key, collection);
  const existing = mongoIndexPromises.get(identity);
  if (existing) return existing;

  const pending = (async () => {
    const settled = await Promise.allSettled(specs.map((spec) => {
      const [indexKey, indexOptions] = Array.isArray(spec)
        ? spec : [spec && spec.key, spec && spec.options];
      return collection.createIndex(indexKey, indexOptions);
    }));
    return settled.every((item) => item.status === 'fulfilled');
  })();
  mongoIndexPromises.set(identity, pending);
  pending.then((ok) => {
    if (!ok && mongoIndexPromises.get(identity) === pending) {
      mongoIndexPromises.delete(identity);
    }
  }, () => {
    if (mongoIndexPromises.get(identity) === pending) {
      mongoIndexPromises.delete(identity);
    }
  });
  return pending;
}

export function resetMongoIndexCacheForTests() {
  mongoIndexPromises.clear();
}

export async function resetMongoClientCache() {
  const previous = clientCache;
  clientCache = null;
  if (!previous) return;
  const resolved = previous.client
    ? previous
    : (previous.pending ? await previous.pending.catch(() => null) : null);
  if (resolved && resolved.client) {
    try { await resolved.client.close(); } catch { /* ignore */ }
  }
}

// Normalize an injected store (tests) or a real Mongo collection into
// loadDoc(id) / saveDoc(id, doc) / deleteDoc(id).
export function docStoreFromCollection(collection) {
  if (!collection) return null;
  if (typeof collection.loadDoc === 'function'
    || typeof collection.saveDoc === 'function'
    || typeof collection.deleteDoc === 'function') {
    return {
      loadDoc: async (id) => (collection.loadDoc ? collection.loadDoc(id) : null),
      saveDoc: async (id, doc) => {
        if (!collection.saveDoc) throw new Error('MongoDB document store is not writable.');
        return collection.saveDoc(id, doc);
      },
      deleteDoc: async (id) => (collection.deleteDoc ? collection.deleteDoc(id) : undefined),
      acquireLease: collection.acquireLease
        ? (id, owner, ttlMs) => collection.acquireLease(id, owner, ttlMs)
        : undefined,
      releaseLease: collection.releaseLease
        ? (id, owner) => collection.releaseLease(id, owner)
        : undefined,
    };
  }
  if (typeof collection.findOne === 'function'
    || typeof collection.replaceOne === 'function'
    || typeof collection.deleteOne === 'function') {
    return {
      loadDoc: (id) => collection.findOne({ _id: id }),
      saveDoc: (id, doc) => collection.replaceOne({ _id: id }, doc, { upsert: true }),
      deleteDoc: (id) => collection.deleteOne({ _id: id }),
      // Atomic cross-instance lease (redeploy overlap / replicas): only
      // one owner may hold it until expiry. Returns false when held.
      acquireLease: async (id, owner, ttlMs) => {
        // Fail closed: no atomic update means no lease, never a
        // silently unleased critical section.
        if (typeof collection.findOneAndUpdate !== 'function') return false;
        const now = Date.now();
        try {
          const doc = await collection.findOneAndUpdate(
            { _id: id, $or: [{ expires_at_ms: { $lte: now } }, { owner }] },
            { $set: { owner, expires_at_ms: now + ttlMs } },
            { upsert: true, returnDocument: 'after' },
          );
          const value = doc && doc.value !== undefined ? doc.value : doc;
          return Boolean(value && value.owner === owner);
        } catch (err) {
          if (err && (err.code === 11000 || /duplicate/i.test(String(err.message)))) return false;
          throw err;
        }
      },
      releaseLease: async (id, owner) => {
        if (typeof collection.updateOne !== 'function') return;
        await collection.updateOne(
          { _id: id, owner },
          { $set: { expires_at_ms: 0 } },
        );
      },
    };
  }
  if (typeof collection.get === 'function'
    || typeof collection.set === 'function'
    || typeof collection.delete === 'function') {
    return {
      loadDoc: async (id) => (collection.get ? collection.get(id) : null),
      saveDoc: async (id, doc) => {
        if (!collection.set) throw new Error('MongoDB document store is not writable.');
        return collection.set(id, doc);
      },
      deleteDoc: async (id) => (collection.delete ? collection.delete(id) : undefined),
    };
  }
  return null;
}

// Document store for one collection. options.store / options.collection
// inject a store (tests); otherwise the shared Mongo client is used.
// Returns null when MongoDB is not configured and nothing was injected.
export async function getDocStore(collectionName, env = process.env, options = {}) {
  const injected = docStoreFromCollection(options.store || options.collection || null);
  if (injected) return injected;
  if (!mongoConfigured(env) && !options.uri) return null;
  const collection = await getMongoCollection(collectionName, env, options);
  return docStoreFromCollection(collection);
}

export function mongoErrorMessage(err) {
  const message = String((err && err.message) || err || 'MongoDB error');
  return message.slice(0, 180);
}
