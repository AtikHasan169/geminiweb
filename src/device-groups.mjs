// Admin device groups + unified device chat (text + voice messages,
// personal DMs, and the Public room) + live-call authorization.
//
// Conversations:
//   group   Admin-managed set of bookmarklet devices (existing).
//   public  Every ACTIVE device (not off/expired) + Admin. No
//           add/remove; membership is derived from device status.
//           Admin can turn the whole Public room off (persisted
//           device_chat_settings doc 'public-room', default on):
//           while off, Public messages/calls are refused with
//           403 public_disabled and getPublic returns null room
//           so Admin/panel hide it; groups and DMs continue.
//   dm      Exactly two parties: Admin<->device or device<->device.
//           PRIVACY CHOICE: DM history is visible only to its two
//           parties. Admin sees Admin's own DMs, never device-device
//           DMs Admin is not a party to (no list, read, delete, or
//           socket fan-out for those).
//
// Messages are one unified model: kind 'text' | 'voice' |
// 'attachment' | 'location', stored in the existing
// device_voice_messages collection (legacy group voice docs have
// no kind/conversation fields and read back as group voice). Text,
// audio, attachment bytes + metadata (file name/mime/size/caption)
// and location fields are all AES-256-GCM encrypted at rest
// (encryptBytesBlob) with a server-only secret — never the
// panel-held APP_PASSWORD. With no server-only secret configured,
// message storage is refused (503) rather than storing plaintext.
// List/socket payloads carry decrypted text, attachment metadata
// (never file bytes) and location fields only to authorized
// parties/members; audio/attachment bytes only via their download
// endpoints, which re-check current membership/party/active
// status on every fetch (removal revokes access).
//
// Read/played state: readBy/playedBy hold actor keys ('admin' or
// 'device:<id>'); unread = others' unexpired messages not in
// readBy. History is stored, so offline parties list it on open.
//
// Live calls (signaling in device-socket.mjs) are authorized here
// per room: group, public, or DM (2-person room).
//
// Limits: 100 groups, 50 members/group, text/caption <= 2000
// chars, voice <= 120 s and <= 2 MiB decoded, attachment <= 5 MiB
// decoded (allowlisted image/pdf/txt/office/zip types only,
// magic-byte checked), 500 messages/conversation (oldest pruned),
// 30-day retention (expired pruned on read/write).
import crypto from 'node:crypto';
import {
  decryptBytesBlob, encryptBytesBlob, getMongoCollection,
} from './mongo.mjs';
import { DEVICE_COLLECTION } from './devices.mjs';

export const GROUP_COLLECTION = 'device_groups';
export const CHAT_SETTINGS_COLLECTION = 'device_chat_settings';
export const PUBLIC_ROOM_SETTINGS_ID = 'public-room';
export const VOICE_MESSAGE_COLLECTION = 'device_voice_messages';
export const CHAT_MESSAGE_COLLECTION = VOICE_MESSAGE_COLLECTION;
export const PUBLIC_ROOM_ID = 'public';
export const PUBLIC_ROOM_NAME = 'Public';

export const GROUP_LIMITS = {
  maxGroups: 100,
  maxMembersPerGroup: 50,
  maxNameLength: 80,
  textMaxChars: 2000,
  textMaxBodyBytes: 32 * 1024,
  voiceMaxDurationMs: 120_000,
  voiceMinDurationMs: 300,
  voiceMaxBytes: 2 * 1024 * 1024,
  attachmentMaxBytes: 5 * 1024 * 1024,
  captionMaxChars: 2000,
  locationLabelMaxChars: 200,
  locationAccuracyMaxMeters: 100_000,
  messageMaxPerConversation: 500,
  voiceMaxPerGroup: 500,
  messageRetentionDays: 30,
  voiceRetentionDays: 30,
  // JSON body cap for an upload: base64 of attachmentMaxBytes
  // (~7 MiB) + metadata.
  voiceMaxBodyBytes: 4 * 1024 * 1024,
  attachmentMaxBodyBytes: 8 * 1024 * 1024,
  messageMaxBodyBytes: 8 * 1024 * 1024,
};

const VOICE_MIME_TYPES = new Set([
  'audio/webm', 'audio/ogg', 'audio/mp4', 'audio/mpeg', 'audio/wav',
  'audio/x-wav', 'audio/x-m4a', 'audio/aac', 'audio/opus',
]);

function result(status, payload) { return { status, payload }; }
function errorResult(status, code, error) {
  return result(status, { ok: false, error, code });
}
function storeUnavailable() {
  return errorResult(503, 'store_unavailable',
    'Group store is unavailable (MongoDB is not configured or unreachable).');
}
function isPlainObject(v) {
  return v !== null && typeof v === 'object' && !Array.isArray(v);
}
function cleanId(value) {
  return typeof value === 'string' ? value.trim().slice(0, 128) : '';
}
function cleanName(value) {
  return typeof value === 'string'
    ? value.trim().replace(/\s+/g, ' ').slice(0, GROUP_LIMITS.maxNameLength) : '';
}
function cleanMemberIds(value) {
  if (!Array.isArray(value)) return null;
  const ids = [];
  for (const entry of value) {
    const id = cleanId(entry);
    if (id && !ids.includes(id)) ids.push(id);
  }
  return ids;
}

export function actorKey(actor) {
  return actor && actor.kind === 'admin' ? 'admin' : `device:${actor.deviceId}`;
}

// Deterministic DM conversation id from the two party actor keys,
// e.g. 'dm:admin|device:<id>' or 'dm:device:<a>|device:<b>'.
export function dmConversationId(keyA, keyB) {
  return `dm:${[keyA, keyB].sort().join('|')}`;
}
export function parseDmConversationId(id) {
  if (typeof id !== 'string' || !id.startsWith('dm:')) return null;
  const parts = id.slice(3).split('|');
  if (parts.length !== 2) return null;
  const valid = (k) => k === 'admin' || (k.startsWith('device:') && k.length > 7);
  if (!parts.every(valid) || parts[0] === parts[1]) return null;
  return parts;
}

export function sanitizeVoiceMimeType(raw) {
  if (typeof raw !== 'string') return null;
  const mime = raw.split(';')[0].trim().toLowerCase();
  return VOICE_MIME_TYPES.has(mime) ? mime : null;
}

// Strict base64 (padding optional): rejects whitespace/garbage so a
// malformed upload cannot smuggle arbitrary bytes past the size cap.
export function decodeVoiceAudioBase64(raw) {
  if (typeof raw !== 'string' || !raw) return null;
  const compact = raw.startsWith('data:')
    ? raw.slice(raw.indexOf(',') + 1) : raw;
  if (compact.length > Math.ceil(GROUP_LIMITS.voiceMaxBytes / 3) * 4 + 4) return null;
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(compact)) return null;
  const bytes = Buffer.from(compact, 'base64');
  if (!bytes.length || bytes.length > GROUP_LIMITS.voiceMaxBytes) return null;
  return bytes;
}

export function sanitizeChatText(raw) {
  if (typeof raw !== 'string') return null;
  const text = raw.replace(/\0/g, '').trim();
  if (!text || [...text].length > GROUP_LIMITS.textMaxChars) return null;
  return text;
}

// Attachment allowlist: extension -> canonical mime type. Anything
// else (executables, html, svg, scripts, archives other than zip)
// is rejected, and the declared mime must match the extension.
export const ATTACHMENT_TYPES = {
  jpg: 'image/jpeg',
  jpeg: 'image/jpeg',
  png: 'image/png',
  webp: 'image/webp',
  gif: 'image/gif',
  pdf: 'application/pdf',
  txt: 'text/plain',
  doc: 'application/msword',
  docx: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
  xls: 'application/vnd.ms-excel',
  xlsx: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
  ppt: 'application/vnd.ms-powerpoint',
  pptx: 'application/vnd.openxmlformats-officedocument.presentationml.presentation',
  zip: 'application/zip',
};
const ATTACHMENT_MIME_ALIASES = { 'image/jpg': 'image/jpeg' };

// Basename only, no path separators / header-breaking or control
// characters, no leading dots (hidden files / traversal), length
// capped with the extension preserved. Returns null when nothing
// usable (or no extension) remains.
export function sanitizeAttachmentFileName(raw) {
  if (typeof raw !== 'string') return null;
  let name = raw.split(/[\\/]/).pop() || '';
  name = name.replace(/[\u0000-\u001f\u007f<>:"|?*]/g, '')
    .replace(/\s+/g, ' ').trim()
    .replace(/^\.+/, '').replace(/[. ]+$/, '');
  const dot = name.lastIndexOf('.');
  if (dot <= 0 || dot === name.length - 1) return null;
  const ext = name.slice(dot + 1).toLowerCase();
  if (!/^[a-z0-9]{1,10}$/.test(ext)) return null;
  let base = name.slice(0, dot).replace(/[. ]+$/, '').trim();
  if (!base) return null;
  const maxBase = 120 - ext.length - 1;
  if ([...base].length > maxBase) base = [...base].slice(0, maxBase).join('').trim();
  if (!base) return null;
  return `${base}.${ext}`;
}

export function sanitizeAttachmentMimeType(raw) {
  if (typeof raw !== 'string') return null;
  const mime = raw.split(';')[0].trim().toLowerCase();
  const canonical = ATTACHMENT_MIME_ALIASES[mime] || mime;
  return Object.values(ATTACHMENT_TYPES).includes(canonical) ? canonical : null;
}

// Strict base64 like voice, capped at attachmentMaxBytes decoded.
export function decodeAttachmentBase64(raw) {
  if (typeof raw !== 'string' || !raw) return null;
  const compact = raw.startsWith('data:')
    ? raw.slice(raw.indexOf(',') + 1) : raw;
  if (compact.length > Math.ceil(GROUP_LIMITS.attachmentMaxBytes / 3) * 4 + 4) {
    return null;
  }
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(compact)) return null;
  const bytes = Buffer.from(compact, 'base64');
  if (!bytes.length || bytes.length > GROUP_LIMITS.attachmentMaxBytes) return null;
  return bytes;
}

// Magic-byte check so a renamed executable / html / svg / script
// cannot pass under an allowlisted extension + mime pair.
function attachmentBytesMatchType(ext, bytes) {
  const starts = (...nums) => nums.every((n, i) => bytes[i] === n);
  const ascii = (from, text) => bytes.subarray(from, from + text.length)
    .toString('latin1') === text;
  switch (ext) {
    case 'jpg': case 'jpeg': return starts(0xff, 0xd8, 0xff);
    case 'png': return starts(0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a);
    case 'gif': return ascii(0, 'GIF87a') || ascii(0, 'GIF89a');
    case 'webp': return ascii(0, 'RIFF') && ascii(8, 'WEBP');
    case 'pdf': return ascii(0, '%PDF-');
    case 'zip': case 'docx': case 'xlsx': case 'pptx':
      // Local file header, empty archive, or spanned archive.
      return starts(0x50, 0x4b, 0x03, 0x04)
        || starts(0x50, 0x4b, 0x05, 0x06)
        || starts(0x50, 0x4b, 0x07, 0x08);
    case 'doc': case 'xls': case 'ppt':
      return starts(0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1);
    case 'txt': {
      if (bytes.includes(0)) return false;
      let text;
      try {
        text = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
      } catch { return false; }
      const head = text.replace(/^\uFEFF/, '').trimStart().toLowerCase();
      // No markup or shebang scripts hiding in a .txt.
      return !head.startsWith('<') && !head.startsWith('#!');
    }
    default: return false;
  }
}

// Validate one attachment create body. Returns
// {fileName,mimeType,size,bytes,caption} or {error} (message).
export function validateAttachmentBody(body) {
  const fileName = sanitizeAttachmentFileName(body.fileName);
  if (!fileName) return { error: 'fileName must be a plain file name with an extension.' };
  const ext = fileName.slice(fileName.lastIndexOf('.') + 1);
  const expectedMime = ATTACHMENT_TYPES[ext];
  if (!expectedMime) {
    return {
      error: 'Attachment type is not allowed. Allowed: jpeg/png/webp/gif images, pdf, txt, doc/docx/xls/xlsx/ppt/pptx, zip.',
    };
  }
  const mimeType = sanitizeAttachmentMimeType(body.mimeType);
  if (!mimeType || mimeType !== expectedMime) {
    return { error: `mimeType must be ${expectedMime} for a .${ext} file.` };
  }
  const bytes = decodeAttachmentBase64(body.dataBase64);
  if (!bytes) {
    return {
      error: `dataBase64 must be base64 file data of at most ${GROUP_LIMITS.attachmentMaxBytes} bytes.`,
    };
  }
  if (body.size !== undefined
    && (!Number.isInteger(body.size) || body.size !== bytes.length)) {
    return { error: 'size must equal the decoded dataBase64 byte length.' };
  }
  if (!attachmentBytesMatchType(ext, bytes)) {
    return { error: 'File contents do not match the declared attachment type.' };
  }
  let caption = null;
  if (body.caption !== undefined && body.caption !== null && body.caption !== '') {
    if (typeof body.caption !== 'string') return { error: 'caption must be a string.' };
    caption = sanitizeChatText(body.caption);
    if (!caption || [...caption].length > GROUP_LIMITS.captionMaxChars) {
      return { error: `caption must be at most ${GROUP_LIMITS.captionMaxChars} characters.` };
    }
  }
  return { fileName, mimeType, size: bytes.length, bytes, caption };
}

// Validate one location create body. Returns
// {latitude,longitude,accuracy,capturedAt,label} or {error}.
export function validateLocationBody(body, nowMs = Date.now()) {
  const { latitude, longitude, accuracy } = body;
  if (typeof latitude !== 'number' || !Number.isFinite(latitude)
    || latitude < -90 || latitude > 90) {
    return { error: 'latitude must be a number between -90 and 90.' };
  }
  if (typeof longitude !== 'number' || !Number.isFinite(longitude)
    || longitude < -180 || longitude > 180) {
    return { error: 'longitude must be a number between -180 and 180.' };
  }
  if (typeof accuracy !== 'number' || !Number.isFinite(accuracy)
    || accuracy < 0 || accuracy > GROUP_LIMITS.locationAccuracyMaxMeters) {
    return {
      error: `accuracy must be a number of metres between 0 and ${GROUP_LIMITS.locationAccuracyMaxMeters}.`,
    };
  }
  let capturedMs = NaN;
  if (typeof body.capturedAt === 'number') capturedMs = body.capturedAt;
  else if (typeof body.capturedAt === 'string') capturedMs = Date.parse(body.capturedAt);
  if (!Number.isFinite(capturedMs)
    || capturedMs < Date.UTC(2000, 0, 1)
    || capturedMs > nowMs + 24 * 60 * 60_000) {
    return { error: 'capturedAt must be an ISO timestamp or epoch milliseconds.' };
  }
  let label = null;
  if (body.label !== undefined && body.label !== null && body.label !== '') {
    if (typeof body.label !== 'string') return { error: 'label must be a string.' };
    label = body.label.replace(/[\u0000-\u001f\u007f]/g, '')
      .replace(/\s+/g, ' ').trim();
    if (!label || [...label].length > GROUP_LIMITS.locationLabelMaxChars) {
      return { error: `label must be at most ${GROUP_LIMITS.locationLabelMaxChars} characters.` };
    }
  }
  return {
    latitude,
    longitude,
    accuracy,
    capturedAt: new Date(capturedMs).toISOString(),
    label,
  };
}

export function createDeviceGroupService(options = {}) {
  const env = options.env || process.env;
  const now = typeof options.now === 'function' ? options.now : () => Date.now();
  const onEvent = typeof options.onEvent === 'function' ? options.onEvent : null;
  const isDeviceOnline = typeof options.isDeviceOnline === 'function'
    ? options.isDeviceOnline : null;

  // Write queue only: mutations serialize (read-modify-write on
  // RAM docs); pure reads serve concurrently from RAM and must
  // not wait behind writes (Admin loadAll fires 5 reads at once).
  let queue = Promise.resolve();
  function enqueue(fn) {
    const run = queue.then(fn, fn);
    queue = run.then(() => undefined, () => undefined);
    return run;
  }

  // Server-only secrets only (same rule as device location): a
  // panel-held password must never decrypt stored messages.
  function voiceSecrets() {
    const secrets = [];
    if (options.voiceSecret) secrets.push(String(options.voiceSecret));
    for (const name of [
      'VOICE_MESSAGE_SECRET', 'DEVICE_GROUP_SECRET',
      'COOKIE_ENCRYPTION_SECRET', 'SESSION_SECRET',
      'EPASSPORT_STATE_SECRET', 'ADMIN_PASSWORD',
    ]) {
      const value = env && typeof env[name] === 'string' ? env[name].trim() : '';
      if (value && !secrets.includes(value)) secrets.push(value);
    }
    return secrets;
  }

  async function rawCollection(name) {
    if (options.collections && options.collections[name]) {
      return options.collections[name];
    }
    if (typeof options.getCollection === 'function') {
      return options.getCollection(name);
    }
    return getMongoCollection(name, env);
  }

  // ---- RAM cache + background Mongo persistence -------------------
  // Startup/redeploy: warmCache() downloads groups/messages/devices
  // from Mongo into RAM before serving (server.mjs awaits it with a
  // timeout). Reads then serve from RAM; writes update RAM at once
  // (message docs stay encrypted blobs exactly as in Mongo) and a
  // sequential background queue syncs them back with retry.
  // flushPersistence() drains the queue (shutdown/tests). Devices
  // are also written by the devices service, so that cache
  // refreshes from Mongo every 15s; groups/messages are written
  // only here, so RAM stays authoritative after load.
  const cacheByName = new Map();
  const persistQueue = [];
  let persistRunning = false;
  let persistWaiters = [];
  function schedulePersist(op) {
    persistQueue.push(op);
    void runPersistQueue();
  }
  async function runPersistQueue() {
    if (persistRunning) return;
    persistRunning = true;
    while (persistQueue.length) {
      const op = persistQueue[0];
      let done = false;
      for (let attempt = 0; attempt < 8 && !done; attempt += 1) {
        try { await op(); done = true; } catch {
          if (attempt < 7) {
            await new Promise((r) => setTimeout(
              r, Math.min(5000, 250 * 2 ** attempt)));
          }
        }
      }
      // After 8 failures keep the op queued for the next flush /
      // write instead of dropping it (no silent data loss).
      if (!done) break;
      persistQueue.shift();
    }
    persistRunning = false;
    const waiters = persistWaiters;
    persistWaiters = [];
    for (const resolve of waiters) resolve(persistQueue.length === 0);
  }
  async function flushPersistence(timeoutMs = 4000) {
    void runPersistQueue();
    if (!persistQueue.length && !persistRunning) return true;
    return Promise.race([
      new Promise((resolve) => persistWaiters.push(resolve)),
      new Promise((resolve) => setTimeout(
        () => resolve(persistQueue.length === 0), timeoutMs)),
    ]);
  }
  const cloneDoc = (doc) => (doc ? structuredClone(doc) : doc);
  const matchesQuery = (doc, query) => Object.entries(query || {})
    .every(([k, v]) => doc[k] === v);
  function cachedCollection(name, real) {
    let entry = cacheByName.get(name);
    if (entry) { entry.real = real; return entry.api; }
    entry = {
      real, docs: new Map(), loaded: false, loadPromise: null,
      indexGroup: new Map(), indexConversation: new Map(),
      loadedAt: 0,
      refreshMs: name === DEVICE_COLLECTION ? 15000 : Infinity,
    };
    entry.load = async (force = false) => {
      if (entry.loadPromise) return entry.loadPromise;
      if (entry.loaded && !force
        && Date.now() - entry.loadedAt < entry.refreshMs) return true;
      entry.loadPromise = (async () => {
        const docs = await entry.real.find({}).toArray();
        // Refresh must not drop not-yet-persisted RAM writes:
        // keep cached docs whose persist op is still queued by
        // merging Mongo under RAM for groups/messages; devices
        // (externally written) take Mongo as truth.
        const next = new Map(docs.map((d) => [d._id, cloneDoc(d)]));
        if (name !== DEVICE_COLLECTION && entry.loaded) {
          for (const [id, doc] of entry.docs) {
            if (!next.has(id)) next.set(id, doc);
          }
        }
        entry.docs = next;
        entry.reindex();
        entry.loaded = true;
        entry.loadedAt = Date.now();
        return true;
      })();
      try { return await entry.loadPromise; } finally {
        entry.loadPromise = null;
      }
    };
    entry.reindex = () => {
      entry.indexGroup = new Map();
      entry.indexConversation = new Map();
      for (const doc of entry.docs.values()) {
        if (doc.groupId) {
          if (!entry.indexGroup.has(doc.groupId)) {
            entry.indexGroup.set(doc.groupId, new Set());
          }
          entry.indexGroup.get(doc.groupId).add(doc._id);
        }
        if (doc.conversationId) {
          if (!entry.indexConversation.has(doc.conversationId)) {
            entry.indexConversation.set(doc.conversationId, new Set());
          }
          entry.indexConversation.get(doc.conversationId).add(doc._id);
        }
      }
    };
    entry.indexAdd = (doc) => {
      for (const [field, index] of [['groupId', entry.indexGroup],
        ['conversationId', entry.indexConversation]]) {
        if (!doc[field]) continue;
        if (!index.has(doc[field])) index.set(doc[field], new Set());
        index.get(doc[field]).add(doc._id);
      }
    };
    entry.indexRemove = (doc) => {
      for (const [field, index] of [['groupId', entry.indexGroup],
        ['conversationId', entry.indexConversation]]) {
        const set = doc[field] && index.get(doc[field]);
        if (set) set.delete(doc._id);
      }
    };
    const lightDoc = (doc) => {
      // Scan projection: never clone audio/attachment bytes for
      // counts/lists/previews. Small encrypted blobs (text/meta/
      // location) stay so messageView can decrypt on demand.
      if (!doc || (doc.audioBlob == null && doc.attachmentBlob == null)) {
        return doc ? { ...doc } : doc;
      }
      const { audioBlob, attachmentBlob, ...rest } = doc;
      void audioBlob; void attachmentBlob;
      return rest;
    };
    entry.api = {
      // Light scan (see lightDoc): counts, unread, DM/group lists,
      // history pages. Full find/findOne remain for downloads.
      findLight(query = {}) {
        return {
          toArray: async () => {
            const rows = await entry.api.find(query).toArrayRaw();
            return rows.map(lightDoc);
          },
        };
      },
      find(query = {}) {
        const toArrayRaw = async () => {
            await entry.load();
            // RAM indexes: conversation/group queries never scan
            // every message; _id is the primary Map.
            let rows;
            if (query && query._id !== undefined) {
              const doc = entry.docs.get(query._id);
              rows = doc ? [doc] : [];
            } else if (query && query.conversationId !== undefined) {
              rows = [...(entry.indexConversation
                .get(query.conversationId) || [])]
                .map((id) => entry.docs.get(id)).filter(Boolean);
            } else if (query && query.groupId !== undefined) {
              rows = [...(entry.indexGroup.get(query.groupId) || [])]
                .map((id) => entry.docs.get(id)).filter(Boolean);
            } else {
              rows = [...entry.docs.values()];
            }
            return rows.filter((d) => matchesQuery(d, query));
        };
        return {
          toArrayRaw,
          toArray: async () => (await toArrayRaw()).map(cloneDoc),
        };
      },
      async findOne(query = {}) {
        await entry.load();
        const doc = query && query._id !== undefined
          ? entry.docs.get(query._id)
          : [...entry.docs.values()].find((d) => matchesQuery(d, query));
        return doc && matchesQuery(doc, query) ? cloneDoc(doc) : null;
      },
      async insertOne(doc) {
        await entry.load();
        entry.docs.set(doc._id, cloneDoc(doc));
        entry.indexAdd(doc);
        const snapshot = cloneDoc(doc);
        schedulePersist(() => entry.real.insertOne(snapshot));
        return { insertedId: doc._id };
      },
      async updateOne(query, update) {
        await entry.load();
        const byId = query && query._id !== undefined
          ? entry.docs.get(query._id) : null;
        const doc = byId && matchesQuery(byId, query) ? byId
          : [...entry.docs.values()].find((d) => matchesQuery(d, query));
        if (doc && update && update.$set) {
          Object.assign(doc, cloneDoc(update.$set));
        }
        const q = cloneDoc(query); const u = cloneDoc(update);
        schedulePersist(() => entry.real.updateOne(q, u));
        return { matchedCount: doc ? 1 : 0, modifiedCount: doc ? 1 : 0 };
      },
      async deleteOne(query) {
        await entry.load();
        const byId = query && query._id !== undefined
          ? entry.docs.get(query._id) : null;
        const doc = byId && matchesQuery(byId, query) ? byId
          : [...entry.docs.values()].find((d) => matchesQuery(d, query));
        if (doc) { entry.indexRemove(doc); entry.docs.delete(doc._id); }
        const q = cloneDoc(query);
        schedulePersist(() => entry.real.deleteOne(q));
        return { deletedCount: doc ? 1 : 0 };
      },
    };
    cacheByName.set(name, entry);
    return entry.api;
  }
  async function collection(name) {
    const real = await rawCollection(name);
    return real ? cachedCollection(name, real) : real;
  }
  async function warmCache() {
    const names = [GROUP_COLLECTION, VOICE_MESSAGE_COLLECTION,
      DEVICE_COLLECTION, CHAT_SETTINGS_COLLECTION];
    const counts = {};
    // Parallel: collections are independent; sequential warm
    // multiplied Mongo round-trips at startup.
    const results = await Promise.all(names.map(async (name) => {
      const real = await rawCollection(name);
      if (!real) return { name, ok: name === CHAT_SETTINGS_COLLECTION };
      cachedCollection(name, real);
      await cacheByName.get(name).load(true);
      return { name, ok: true, count: cacheByName.get(name).docs.size };
    }));
    let ok = true;
    for (const r of results) {
      counts[r.name] = r.count || 0;
      if (!r.ok) ok = false;
    }
    return { ok, counts };
  }
  function invalidateCache(name) {
    const entry = cacheByName.get(name);
    if (entry) { entry.loaded = false; entry.loadedAt = 0; }
  }
  function cacheStats() {
    const stats = { pendingWrites: persistQueue.length, collections: {} };
    for (const [name, entry] of cacheByName) {
      stats.collections[name] = {
        loaded: entry.loaded, docs: entry.docs.size,
      };
    }
    return stats;
  }

  async function withStore(fn) {
    let groups; let voice; let devices; let settings;
    try {
      [groups, voice, devices, settings] = await Promise.all([
        collection(GROUP_COLLECTION),
        collection(VOICE_MESSAGE_COLLECTION),
        collection(DEVICE_COLLECTION),
        collection(CHAT_SETTINGS_COLLECTION),
      ]);
    } catch {
      return storeUnavailable();
    }
    if (!groups || !voice || !devices) return storeUnavailable();
    try {
      return await fn({ groups, voice, devices, settings });
    } catch {
      return storeUnavailable();
    }
  }

  function emit(evt) {
    if (!onEvent) return;
    try { onEvent(evt); } catch { /* socket notify must never break a write */ }
  }

  // ---- Public room on/off setting --------------------------------------
  // Persisted doc {_id:'public-room', publicEnabled, enabled,
  // updatedAt} in device_chat_settings, served from the RAM cache
  // (warmCache loads it at startup; writes update RAM at once and
  // sync to Mongo in the background like groups/messages).
  // Missing doc / missing collection = enabled (default on).
  async function readPublicEnabled(store) {
    if (!store || !store.settings) return true;
    const doc = await store.settings.findOne({ _id: PUBLIC_ROOM_SETTINGS_ID });
    if (!doc) return true;
    if (typeof doc.publicEnabled === 'boolean') return doc.publicEnabled;
    return doc.enabled !== false;
  }
  const publicEnabledFields = (enabled) => ({
    publicEnabled: enabled, enabled,
  });
  function publicDisabledError() {
    return result(403, {
      ok: false,
      error: 'Public room is turned off by Admin.',
      code: 'public_disabled',
      publicEnabled: false,
      enabled: false,
    });
  }

  // Boolean getter for socket auth_ok / directory decoration:
  // clients learn Public on/off from payloads they already get,
  // never from an extra status request.
  async function getPublicEnabled() {
    const r = await withStore(async (store) => readPublicEnabled(store));
    return typeof r === 'boolean' ? r : true;
  }

  async function getChatSettings() {
    return withStore(async (store) => {
      const enabled = await readPublicEnabled(store);
      return result(200, {
        ok: true,
        ...publicEnabledFields(enabled),
        settings: publicEnabledFields(enabled),
      });
    });
  }

  // Admin only (route enforces admin auth). Accepts a boolean or
  // {publicEnabled:boolean} / {enabled:boolean}.
  async function adminSetPublicEnabled(body) {
    const enabled = typeof body === 'boolean' ? body
      : isPlainObject(body) && typeof body.publicEnabled === 'boolean'
        ? body.publicEnabled
        : isPlainObject(body) && typeof body.enabled === 'boolean'
          ? body.enabled : null;
    if (enabled === null) {
      return errorResult(400, 'bad_request',
        'publicEnabled must be a boolean.');
    }
    return enqueue(() => withStore(async (store) => {
      if (!store.settings) return storeUnavailable();
      const updatedAt = new Date(now()).toISOString();
      const existing = await store.settings.findOne(
        { _id: PUBLIC_ROOM_SETTINGS_ID });
      if (existing) {
        await store.settings.updateOne(
          { _id: PUBLIC_ROOM_SETTINGS_ID },
          { $set: { publicEnabled: enabled, enabled, updatedAt } });
      } else {
        await store.settings.insertOne({
          _id: PUBLIC_ROOM_SETTINGS_ID,
          publicEnabled: enabled, enabled, updatedAt,
        });
      }
      emit({
        kind: 'public_room_updated',
        publicEnabled: enabled,
        enabled,
      });
      return result(200, {
        ok: true,
        ...publicEnabledFields(enabled),
        settings: publicEnabledFields(enabled),
      });
    }));
  }

  async function deviceDirectory(devicesCol) {
    const docs = await devicesCol.findLight({}).toArray();
    const byId = new Map();
    for (const doc of docs) {
      const status = doc.status === 'off' ? 'off'
        : (doc.expiresAt && Date.parse(doc.expiresAt) <= now() ? 'expired' : 'active');
      byId.set(doc._id, {
        id: doc._id,
        name: typeof doc.name === 'string' ? doc.name : '',
        status,
        online: (() => {
          if (isDeviceOnline) {
            const verdict = isDeviceOnline(doc._id, doc.lastSeenAt || null);
            if (verdict !== null && verdict !== undefined) return Boolean(verdict);
          }
          return Boolean(doc.lastSeenAt
            && now() - Date.parse(doc.lastSeenAt) <= 3 * 60_000);
        })(),
      });
    }
    return byId;
  }

  function groupView(doc, directory, { forDeviceId = null, unreadCount = undefined } = {}) {
    const memberDeviceIds = Array.isArray(doc.memberDeviceIds)
      ? doc.memberDeviceIds : [];
    return {
      id: doc._id,
      type: 'group',
      name: doc.name,
      memberDeviceIds,
      members: memberDeviceIds.map((id) => directory.get(id)
        || { id, name: '(deleted device)', status: 'off', online: false }),
      memberCount: memberDeviceIds.length,
      isMember: forDeviceId ? memberDeviceIds.includes(forDeviceId) : undefined,
      ...(unreadCount !== undefined ? { unreadCount } : {}),
      createdAt: doc.createdAt,
      updatedAt: doc.updatedAt,
    };
  }

  function docConversation(doc) {
    if (doc.conversationType && doc.conversationId) {
      return { type: doc.conversationType, id: doc.conversationId };
    }
    return { type: 'group', id: doc.groupId };
  }
  function docKind(doc) {
    return ['text', 'attachment', 'location'].includes(doc.kind)
      ? doc.kind : 'voice';
  }
  function isLive(doc) {
    return !(doc.expiresAt && Date.parse(doc.expiresAt) <= now());
  }
  function senderKeyOf(doc) {
    return doc.senderKind === 'admin' ? 'admin' : `device:${doc.senderDeviceId}`;
  }

  function decryptBlob(blob) {
    if (!blob) return null;
    for (const secret of voiceSecrets()) {
      try { return decryptBytesBlob(blob, secret); }
      catch { /* try next configured secret */ }
    }
    return null;
  }
  function decryptText(doc) {
    const bytes = decryptBlob(doc.textBlob);
    return bytes ? bytes.toString('utf8') : null;
  }
  // Attachment metadata / location fields: encrypted JSON blobs,
  // so no file name, caption, label or coordinates sit in MongoDB
  // as plaintext. Null when undecryptable (wrong/rotated secret).
  function decryptJsonBlob(blob) {
    const bytes = decryptBlob(blob);
    if (!bytes) return null;
    try {
      const value = JSON.parse(bytes.toString('utf8'));
      return isPlainObject(value) ? value : null;
    } catch { return null; }
  }
  function attachmentMetaOf(doc) {
    if (docKind(doc) !== 'attachment') return null;
    const meta = decryptJsonBlob(doc.attachmentMetaBlob);
    if (!meta) return null;
    // Re-sanitize on the way out: stored metadata is ours, but a
    // hand-edited doc must not inject a header-breaking file name.
    const fileName = sanitizeAttachmentFileName(meta.fileName);
    const mimeType = sanitizeAttachmentMimeType(meta.mimeType);
    if (!fileName || !mimeType) return null;
    return {
      fileName,
      mimeType,
      size: Number.isInteger(meta.size) ? meta.size : null,
      sizeBytes: Number.isInteger(meta.size) ? meta.size : null,
      caption: typeof meta.caption === 'string' ? meta.caption : null,
    };
  }
  function locationOf(doc) {
    if (docKind(doc) !== 'location') return null;
    const loc = decryptJsonBlob(doc.locationBlob);
    if (!loc) return null;
    const checked = validateLocationBody(loc, Number.MAX_SAFE_INTEGER);
    return checked.error ? null : checked;
  }

  // Short popup preview (never file bytes / coordinates).
  function previewOf(kind, text, attachment, durationMs) {
    if (kind === 'text') return text ? String(text).slice(0, 140) : '';
    if (kind === 'voice') {
      const secs = Math.max(0, Math.round((durationMs || 0) / 1000));
      return `Voice message (${Math.floor(secs / 60)}:${String(secs % 60).padStart(2, '0')})`;
    }
    if (kind === 'attachment') {
      const image = attachment && String(attachment.mimeType || '').startsWith('image/');
      return `${image ? 'Photo' : 'File'}: ${attachment ? attachment.fileName : 'attachment'}`;
    }
    if (kind === 'location') return 'Shared location';
    return 'Message';
  }

  function messageView(doc, actor = null) {
    const conv = docConversation(doc);
    const kind = docKind(doc);
    const readBy = Array.isArray(doc.readBy) ? doc.readBy : [];
    const playedBy = Array.isArray(doc.playedBy) ? doc.playedBy : [];
    const mine = actor ? senderKeyOf(doc) === actorKey(actor) : false;
    const text = kind === 'text' ? decryptText(doc) : null;
    const attachment = attachmentMetaOf(doc);
    const location = locationOf(doc);
    return {
      id: doc._id,
      kind,
      conversationType: conv.type,
      conversationId: conv.id,
      groupId: conv.type === 'group' ? conv.id : null,
      senderKind: doc.senderKind,
      senderDeviceId: doc.senderDeviceId || null,
      senderName: doc.senderName,
      sender: {
        kind: doc.senderKind,
        deviceId: doc.senderDeviceId || null,
        name: doc.senderName,
      },
      preview: previewOf(kind, text, attachment, doc.durationMs),
      replyToId: doc.replyToId || null,
      text,
      ...(kind === 'text' && text === null ? { textUnavailable: true } : {}),
      // Attachment metadata only — file bytes come from the
      // attachment download endpoint, never list/socket payloads.
      attachment,
      ...(kind === 'attachment' && attachment === null
        ? { attachmentUnavailable: true } : {}),
      caption: attachment ? attachment.caption : null,
      location,
      ...(kind === 'location' && location === null
        ? { locationUnavailable: true } : {}),
      latitude: location ? location.latitude : null,
      longitude: location ? location.longitude : null,
      accuracy: location ? location.accuracy : null,
      capturedAt: location ? location.capturedAt : null,
      label: location ? location.label : null,
      mimeType: kind === 'voice' ? doc.mimeType
        : attachment ? attachment.mimeType : null,
      durationMs: kind === 'voice' ? doc.durationMs : null,
      sizeBytes: kind === 'voice' ? doc.sizeBytes
        : attachment ? attachment.sizeBytes : null,
      readBy,
      playedBy,
      readCount: readBy.filter((k) => k !== senderKeyOf(doc)).length,
      ...(actor ? {
        mine,
        read: mine || readBy.includes(actorKey(actor)),
        played: kind === 'voice'
          ? (mine || playedBy.includes(actorKey(actor))) : undefined,
      } : {}),
      createdAt: doc.createdAt,
      expiresAt: doc.expiresAt,
    };
  }

  // All live messages (for unread counts / DM last-message). Caps
  // keep this bounded: <=500 per conversation.
  async function allLiveMessages(store) {
    const docs = await store.voice.findLight({}).toArray();
    return docs.filter(isLive)
      .sort((a, b) => String(a.createdAt).localeCompare(String(b.createdAt)));
  }

  // One pass over messages -> unread per conversation key
  // ('group:<id>' | 'public:public' | 'dm:<id>'). List endpoints
  // used unreadFor per group/DM: O(conversations x messages).
  function unreadCountsByConv(docs, actor) {
    const key = actorKey(actor);
    const counts = new Map();
    for (const doc of docs) {
      if (senderKeyOf(doc) === key) continue;
      const readBy = Array.isArray(doc.readBy) ? doc.readBy : [];
      if (readBy.includes(key)) continue;
      const conv = docConversation(doc);
      const mapKey = `${conv.type}:${conv.id}`;
      counts.set(mapKey, (counts.get(mapKey) || 0) + 1);
    }
    return counts;
  }

  function unreadFor(docs, actor, convType = null, convId = null) {
    const key = actorKey(actor);
    let count = 0;
    for (const doc of docs) {
      const conv = docConversation(doc);
      if (convType && (conv.type !== convType || conv.id !== convId)) continue;
      if (senderKeyOf(doc) === key) continue;
      const readBy = Array.isArray(doc.readBy) ? doc.readBy : [];
      if (!readBy.includes(key)) count += 1;
    }
    return count;
  }

  async function pruneConversation(store, conv) {
    const query = conv.type === 'group'
      ? { groupId: conv.id } : { conversationId: conv.id };
    const docs = await store.voice.findLight(query).toArray();
    const live = [];
    for (const doc of docs) {
      const c = docConversation(doc);
      if (c.type !== conv.type || c.id !== conv.id) continue;
      if (!isLive(doc)) {
        await store.voice.deleteOne({ _id: doc._id });
      } else {
        live.push(doc);
      }
    }
    live.sort((a, b) => String(a.createdAt).localeCompare(String(b.createdAt)));
    while (live.length > GROUP_LIMITS.messageMaxPerConversation) {
      const oldest = live.shift();
      await store.voice.deleteOne({ _id: oldest._id });
    }
    return live;
  }

  async function loadGroupForActor(store, groupId, actor) {
    const doc = await store.groups.findOne({ _id: groupId });
    if (!doc) return { error: errorResult(404, 'not_found', 'Group not found.') };
    if (actor.kind === 'device'
      && !(Array.isArray(doc.memberDeviceIds)
        && doc.memberDeviceIds.includes(actor.deviceId))) {
      // Same answer as a missing group: non-members learn nothing.
      return { error: errorResult(404, 'not_found', 'Group not found.') };
    }
    return { doc };
  }

  function peerView(directory, peerKey) {
    if (peerKey === 'admin') {
      return { kind: 'admin', deviceId: null, name: 'Admin', status: 'active', online: null };
    }
    const id = peerKey.slice('device:'.length);
    const device = directory.get(id);
    return {
      kind: 'device',
      deviceId: id,
      name: device ? device.name : '(deleted device)',
      status: device ? device.status : 'off',
      online: device ? device.online : false,
    };
  }

  // Resolve + authorize a conversation reference for an actor.
  // ref: {type:'group', id} | {type:'public'} |
  //      {type:'dm', peer:'admin'|<deviceId>} |
  //      {type:'dm', conversationId:'dm:...'} (call rooms)
  // Returns {conv:{type,id,name,peer,memberDeviceIds,notifyAdmin,
  // groupDoc}} or {error}. memberDeviceIds = socket audience.
  async function resolveConversation(store, ref, actor) {
    const directory = await deviceDirectory(store.devices);
    if (!ref || typeof ref !== 'object') {
      return { error: errorResult(400, 'bad_request', 'Conversation is required.') };
    }
    if (ref.type === 'group') {
      const groupId = cleanId(ref.id);
      const { doc, error } = await loadGroupForActor(store, groupId, actor);
      if (error) return { error };
      return {
        directory,
        conv: {
          type: 'group', id: doc._id, name: doc.name, peer: null,
          memberDeviceIds: Array.isArray(doc.memberDeviceIds)
            ? [...doc.memberDeviceIds] : [],
          notifyAdmin: true, groupDoc: doc,
        },
      };
    }
    if (ref.type === 'public') {
      if (!(await readPublicEnabled(store))) {
        return { error: publicDisabledError() };
      }
      if (actor.kind === 'device') {
        const self = directory.get(actor.deviceId);
        if (!self || self.status !== 'active') {
          return {
            error: errorResult(403, 'device_inactive',
              'Only active devices can use the Public room.'),
          };
        }
      }
      const memberDeviceIds = [...directory.values()]
        .filter((d) => d.status === 'active').map((d) => d.id);
      return {
        directory,
        conv: {
          type: 'public', id: PUBLIC_ROOM_ID, name: PUBLIC_ROOM_NAME,
          peer: null, memberDeviceIds, notifyAdmin: true, groupDoc: null,
        },
      };
    }
    if (ref.type === 'dm') {
      let parties = null;
      if (ref.conversationId) {
        parties = parseDmConversationId(String(ref.conversationId));
        if (!parties || !parties.includes(actorKey(actor))) {
          // Non-party (including Admin on a device-device DM): 404.
          return { error: errorResult(404, 'not_found', 'Conversation not found.') };
        }
      } else {
        const peer = typeof ref.peer === 'string' ? ref.peer.trim() : '';
        if (actor.kind === 'admin') {
          if (!peer || peer === 'admin' || !directory.has(peer)) {
            return { error: errorResult(404, 'not_found', 'Device not found.') };
          }
          parties = ['admin', `device:${peer}`];
        } else if (peer === 'admin') {
          parties = ['admin', `device:${actor.deviceId}`];
        } else {
          if (!peer || peer === actor.deviceId || !directory.has(peer)) {
            return { error: errorResult(404, 'not_found', 'Device not found.') };
          }
          parties = [`device:${actor.deviceId}`, `device:${peer}`];
        }
      }
      // A deleted device party ends the DM (history stays stored
      // until retention, but no new access through a dead party).
      for (const key of parties) {
        if (key.startsWith('device:')
          && !directory.has(key.slice('device:'.length))) {
          return { error: errorResult(404, 'not_found', 'Conversation not found.') };
        }
      }
      const peerKey = parties.find((k) => k !== actorKey(actor));
      const peer = peerView(directory, peerKey);
      return {
        directory,
        conv: {
          type: 'dm',
          id: dmConversationId(parties[0], parties[1]),
          name: peer.name,
          peer,
          parties,
          memberDeviceIds: parties
            .filter((k) => k.startsWith('device:'))
            .map((k) => k.slice('device:'.length)),
          notifyAdmin: parties.includes('admin'),
          groupDoc: null,
        },
      };
    }
    return { error: errorResult(400, 'bad_request', 'Unknown conversation type.') };
  }

  function conversationView(conv, directory, actor, docs) {
    return {
      type: conv.type,
      id: conv.id,
      name: conv.name,
      peer: conv.peer || null,
      memberDeviceIds: conv.memberDeviceIds,
      members: conv.type === 'dm' ? undefined
        : conv.memberDeviceIds.map((id) => directory.get(id)
          || { id, name: '(deleted device)', status: 'off', online: false }),
      memberCount: conv.type === 'dm' ? 2 : conv.memberDeviceIds.length,
      unreadCount: docs ? unreadFor(docs, actor, conv.type, conv.id) : undefined,
    };
  }

  function emitChat(kind, conv, extra) {
    emit({
      kind,
      conversation: { type: conv.type, id: conv.id, name: conv.name, peer: conv.peer || null },
      groupId: conv.type === 'group' ? conv.id : null,
      memberDeviceIds: conv.memberDeviceIds,
      recipientDeviceIds: conv.memberDeviceIds,
      notifyAdmin: conv.notifyAdmin,
      ...extra,
    });
  }

  // ---- Admin group CRUD -------------------------------------------------

  // Public room view for directory/list payloads: the room when
  // enabled, null when off (clients hide Public everywhere).
  function publicRoomView(directory, messages, actor, enabled) {
    if (!enabled) return null;
    if (actor.kind === 'device'
      && directory.get(actor.deviceId)?.status !== 'active') return null;
    const memberDeviceIds = [...directory.values()]
      .filter((d) => d.status === 'active').map((d) => d.id);
    return conversationView({
      type: 'public', id: PUBLIC_ROOM_ID, name: PUBLIC_ROOM_NAME,
      peer: null, memberDeviceIds, notifyAdmin: true,
    }, directory, actor, messages);
  }

  async function adminListGroups() {
    return withStore(async (store) => {
      const [docs, directory, messages] = await Promise.all([
        store.groups.findLight({}).toArray(),
        deviceDirectory(store.devices),
        allLiveMessages(store),
      ]);
      const actor = { kind: 'admin' };
      const unread = unreadCountsByConv(messages, actor);
      const groups = docs
        .sort((a, b) => String(a.createdAt).localeCompare(String(b.createdAt)))
        .map((doc) => groupView(doc, directory, {
          unreadCount: unread.get(`group:${doc._id}`) || 0,
        }));
      const enabled = await readPublicEnabled(store);
      return result(200, {
        ok: true, groups, limits: GROUP_LIMITS,
        public: publicRoomView(directory, messages, actor, enabled),
        ...publicEnabledFields(enabled),
      });
    });
  }

  async function validateMembers(store, memberDeviceIds) {
    if (memberDeviceIds.length > GROUP_LIMITS.maxMembersPerGroup) {
      return errorResult(400, 'bad_request',
        `A group can have at most ${GROUP_LIMITS.maxMembersPerGroup} devices.`);
    }
    const directory = await deviceDirectory(store.devices);
    const unknown = memberDeviceIds.filter((id) => !directory.has(id));
    if (unknown.length) {
      return errorResult(400, 'unknown_device',
        'One or more member devices do not exist.');
    }
    return null;
  }

  async function adminCreateGroup(body) {
    if (!isPlainObject(body)) {
      return errorResult(400, 'bad_request', 'Request body must be a JSON object.');
    }
    const name = cleanName(body.name);
    if (!name) return errorResult(400, 'bad_request', 'name is required.');
    const memberDeviceIds = body.memberDeviceIds === undefined
      ? [] : cleanMemberIds(body.memberDeviceIds);
    if (!memberDeviceIds) {
      return errorResult(400, 'bad_request', 'memberDeviceIds must be an array.');
    }
    return enqueue(() => withStore(async (store) => {
      const existing = await store.groups.find({}).toArray();
      if (existing.length >= GROUP_LIMITS.maxGroups) {
        return errorResult(400, 'limit_reached',
          `At most ${GROUP_LIMITS.maxGroups} groups can exist.`);
      }
      const invalid = await validateMembers(store, memberDeviceIds);
      if (invalid) return invalid;
      const nowIso = new Date(now()).toISOString();
      const doc = {
        _id: crypto.randomUUID(),
        name,
        memberDeviceIds,
        createdAt: nowIso,
        updatedAt: nowIso,
      };
      await store.groups.insertOne(doc);
      const directory = await deviceDirectory(store.devices);
      const group = groupView(doc, directory, { unreadCount: 0 });
      emit({ kind: 'group_created', group });
      return result(200, { ok: true, group });
    }));
  }

  async function adminPatchGroup(groupId, body) {
    if (!isPlainObject(body)) {
      return errorResult(400, 'bad_request', 'Request body must be a JSON object.');
    }
    return enqueue(() => withStore(async (store) => {
      const doc = await store.groups.findOne({ _id: groupId });
      if (!doc) return errorResult(404, 'not_found', 'Group not found.');
      const beforeMembers = Array.isArray(doc.memberDeviceIds)
        ? [...doc.memberDeviceIds] : [];
      if (body.name !== undefined) {
        const name = cleanName(body.name);
        if (!name) return errorResult(400, 'bad_request', 'name must not be empty.');
        doc.name = name;
      }
      if (body.memberDeviceIds !== undefined) {
        const memberDeviceIds = cleanMemberIds(body.memberDeviceIds);
        if (!memberDeviceIds) {
          return errorResult(400, 'bad_request', 'memberDeviceIds must be an array.');
        }
        const invalid = await validateMembers(store, memberDeviceIds);
        if (invalid) return invalid;
        doc.memberDeviceIds = memberDeviceIds;
      }
      doc.updatedAt = new Date(now()).toISOString();
      const { _id, ...fields } = doc;
      await store.groups.updateOne({ _id }, { $set: fields });
      const directory = await deviceDirectory(store.devices);
      const group = groupView(doc, directory);
      const removedDeviceIds = beforeMembers
        .filter((id) => !doc.memberDeviceIds.includes(id));
      emit({ kind: 'group_updated', group, removedDeviceIds });
      return result(200, { ok: true, group });
    }));
  }

  async function adminAddMember(groupId, body) {
    const deviceId = isPlainObject(body) ? cleanId(body.deviceId) : '';
    if (!deviceId) return errorResult(400, 'bad_request', 'deviceId is required.');
    return enqueue(() => withStore(async (store) => {
      const doc = await store.groups.findOne({ _id: groupId });
      if (!doc) return errorResult(404, 'not_found', 'Group not found.');
      const members = Array.isArray(doc.memberDeviceIds) ? doc.memberDeviceIds : [];
      if (!members.includes(deviceId)) {
        const invalid = await validateMembers(store, [...members, deviceId]);
        if (invalid) return invalid;
        doc.memberDeviceIds = [...members, deviceId];
        doc.updatedAt = new Date(now()).toISOString();
        const { _id, ...fields } = doc;
        await store.groups.updateOne({ _id }, { $set: fields });
      }
      const directory = await deviceDirectory(store.devices);
      const group = groupView(doc, directory);
      emit({ kind: 'group_updated', group, removedDeviceIds: [] });
      return result(200, { ok: true, group });
    }));
  }

  async function adminRemoveMember(groupId, deviceId) {
    return enqueue(() => withStore(async (store) => {
      const doc = await store.groups.findOne({ _id: groupId });
      if (!doc) return errorResult(404, 'not_found', 'Group not found.');
      const members = Array.isArray(doc.memberDeviceIds) ? doc.memberDeviceIds : [];
      doc.memberDeviceIds = members.filter((id) => id !== deviceId);
      doc.updatedAt = new Date(now()).toISOString();
      const { _id, ...fields } = doc;
      await store.groups.updateOne({ _id }, { $set: fields });
      const directory = await deviceDirectory(store.devices);
      const group = groupView(doc, directory);
      emit({
        kind: 'group_updated',
        group,
        removedDeviceIds: members.includes(deviceId) ? [deviceId] : [],
      });
      return result(200, { ok: true, group });
    }));
  }

  async function adminDeleteGroup(groupId) {
    return enqueue(() => withStore(async (store) => {
      const doc = await store.groups.findOne({ _id: groupId });
      if (!doc) return errorResult(404, 'not_found', 'Group not found.');
      const messages = await store.voice.findLight({ groupId }).toArray();
      for (const message of messages) {
        await store.voice.deleteOne({ _id: message._id });
      }
      await store.groups.deleteOne({ _id: groupId });
      emit({
        kind: 'group_deleted',
        groupId,
        memberDeviceIds: Array.isArray(doc.memberDeviceIds)
          ? doc.memberDeviceIds : [],
      });
      return result(200, { ok: true, deletedGroupId: groupId });
    }));
  }

  // ---- Group / Public / DM reads -----------------------------------------

  async function deviceListGroups(device) {
    return withStore(async (store) => {
      const actor = { kind: 'device', deviceId: device.id };
      const [docs, directory, messages] = await Promise.all([
        store.groups.findLight({}).toArray(),
        deviceDirectory(store.devices),
        allLiveMessages(store),
      ]);
      const unread = unreadCountsByConv(messages, actor);
      const groups = docs
        .filter((doc) => Array.isArray(doc.memberDeviceIds)
          && doc.memberDeviceIds.includes(device.id))
        .sort((a, b) => String(a.createdAt).localeCompare(String(b.createdAt)))
        .map((doc) => groupView(doc, directory, {
          forDeviceId: device.id,
          unreadCount: unread.get(`group:${doc._id}`) || 0,
        }));
      const enabled = await readPublicEnabled(store);
      return result(200, {
        ok: true, groups, limits: GROUP_LIMITS,
        public: publicRoomView(directory, messages, actor, enabled),
        ...publicEnabledFields(enabled),
      });
    });
  }

  async function getGroup(groupId, actor) {
    return withStore(async (store) => {
      const { doc, error } = await loadGroupForActor(store, groupId, actor);
      if (error) return error;
      const [directory, messages] = await Promise.all([
        deviceDirectory(store.devices), allLiveMessages(store),
      ]);
      const enabled = await readPublicEnabled(store);
      return result(200, {
        ok: true,
        group: groupView(doc, directory, {
          forDeviceId: actor.kind === 'device' ? actor.deviceId : null,
          unreadCount: unreadFor(messages, actor, 'group', doc._id),
        }),
        limits: GROUP_LIMITS,
        ...publicEnabledFields(enabled),
      });
    });
  }

  async function getPublic(actor) {
    return withStore(async (store) => {
      // Off is not an error here: Admin/panel read this to hide
      // the Public room, so answer ok with a null room.
      if (!(await readPublicEnabled(store))) {
        return result(200, {
          ok: true,
          publicEnabled: false,
          enabled: false,
          public: null,
          room: null,
          limits: GROUP_LIMITS,
        });
      }
      const { conv, directory, error } = await resolveConversation(
        store, { type: 'public' }, actor);
      if (error) return error;
      const messages = await allLiveMessages(store);
      return result(200, {
        ok: true,
        publicEnabled: true,
        enabled: true,
        public: conversationView(conv, directory, actor, messages),
        room: conversationView(conv, directory, actor, messages),
        limits: GROUP_LIMITS,
      });
    });
  }

  // DM conversation list for the actor only. Admin: one per device.
  // Device: Admin + every other device (to start a DM). Peers with
  // no history are included with unreadCount 0 / lastMessage null.
  async function listDms(actor) {
    return withStore(async (store) => {
      const [directory, messages] = await Promise.all([
        deviceDirectory(store.devices), allLiveMessages(store),
      ]);
      const peerKeys = actor.kind === 'admin'
        ? [...directory.keys()].map((id) => `device:${id}`)
        : ['admin', ...[...directory.keys()]
          .filter((id) => id !== actor.deviceId).map((id) => `device:${id}`)];
      const unread = unreadCountsByConv(messages, actor);
      const dmDocsById = new Map();
      for (const d of messages) {
        const c = docConversation(d);
        if (c.type !== 'dm') continue;
        if (!dmDocsById.has(c.id)) dmDocsById.set(c.id, []);
        dmDocsById.get(c.id).push(d);
      }
      const conversations = peerKeys.map((peerKey) => {
        const id = dmConversationId(actorKey(actor), peerKey);
        const docs = dmDocsById.get(id) || [];
        const last = docs.at(-1) || null;
        const peer = peerView(directory, peerKey);
        return {
          type: 'dm',
          id,
          conversationId: id,
          name: peer.name,
          peer,
          unreadCount: unread.get(`dm:${id}`) || 0,
          lastMessageAt: last ? last.createdAt : null,
          lastMessage: last ? messageView(last, actor) : null,
        };
      });
      conversations.sort((a, b) => {
        if (a.lastMessageAt && b.lastMessageAt) {
          return b.lastMessageAt.localeCompare(a.lastMessageAt);
        }
        if (a.lastMessageAt) return -1;
        if (b.lastMessageAt) return 1;
        return String(a.name).localeCompare(String(b.name));
      });
      const enabled = await readPublicEnabled(store);
      return result(200, {
        ok: true, conversations, limits: GROUP_LIMITS,
        ...publicEnabledFields(enabled),
      });
    });
  }

  async function unreadSummary(actor) {
    return withStore(async (store) => {
      const [groupDocs, directory, messages] = await Promise.all([
        store.groups.findLight({}).toArray(),
        deviceDirectory(store.devices),
        allLiveMessages(store),
      ]);
      const unread = unreadCountsByConv(messages, actor);
      const groups = {};
      for (const doc of groupDocs) {
        if (actor.kind === 'device'
          && !(Array.isArray(doc.memberDeviceIds)
            && doc.memberDeviceIds.includes(actor.deviceId))) continue;
        groups[doc._id] = unread.get(`group:${doc._id}`) || 0;
      }
      const enabled = await readPublicEnabled(store);
      let publicUnread = 0;
      if (enabled && (actor.kind === 'admin'
        || directory.get(actor.deviceId)?.status === 'active')) {
        publicUnread = unread.get(`public:${PUBLIC_ROOM_ID}`) || 0;
      }
      const dm = {};
      const dmIds = new Set(messages
        .map((d) => docConversation(d))
        .filter((c) => c.type === 'dm')
        .map((c) => c.id));
      for (const id of dmIds) {
        const parties = parseDmConversationId(id);
        if (!parties || !parties.includes(actorKey(actor))) continue;
        const peerKey = parties.find((k) => k !== actorKey(actor));
        const peerId = peerKey === 'admin' ? 'admin' : peerKey.slice(7);
        dm[peerId] = unread.get(`dm:${id}`) || 0;
      }
      const total = Object.values(groups).reduce((a, b) => a + b, 0)
        + publicUnread + Object.values(dm).reduce((a, b) => a + b, 0);
      // Missed-message sync for offline -> online popups: latest
      // unread per conversation the actor may see (same audience
      // rules as the counts: member groups only, Public only
      // while enabled + active/Admin, DM parties only — Admin
      // never gets device-device DM metadata). Small payload:
      // truncated text, no read rosters, no location coordinates.
      const groupNames = new Map(groupDocs.map((d) => [d._id, d.name]));
      const latestByConv = new Map();
      for (const doc of messages) {
        const conv = docConversation(doc);
        if (senderKeyOf(doc) === actorKey(actor)) continue;
        const readBy = Array.isArray(doc.readBy) ? doc.readBy : [];
        if (readBy.includes(actorKey(actor))) continue;
        let conversationName = null;
        if (conv.type === 'group') {
          if (!(conv.id in groups)) continue;
          conversationName = groupNames.get(conv.id) || 'Group';
        } else if (conv.type === 'public') {
          if (!enabled || (actor.kind !== 'admin'
            && directory.get(actor.deviceId)?.status !== 'active')) continue;
          conversationName = PUBLIC_ROOM_NAME;
        } else if (conv.type === 'dm') {
          const parties = parseDmConversationId(conv.id);
          if (!parties || !parties.includes(actorKey(actor))) continue;
          const peerKey = parties.find((k) => k !== actorKey(actor));
          conversationName = peerKey === 'admin' ? 'Admin'
            : (directory.get(peerKey.slice(7))?.name || 'Direct message');
        } else continue;
        latestByConv.set(`${conv.type}:${conv.id}`, { doc, conversationName });
      }
      const latest = [...latestByConv.values()]
        .sort((a, b) => String(b.doc.createdAt)
          .localeCompare(String(a.doc.createdAt)))
        .slice(0, 5)
        .map(({ doc, conversationName }) => {
          const view = messageView(doc, actor);
          return {
          id: view.id,
          kind: view.kind,
          conversationType: view.conversationType,
          conversationId: view.conversationId,
          conversationName,
          groupId: view.groupId,
          senderKind: view.senderKind,
          senderDeviceId: view.senderDeviceId,
          senderName: view.senderName,
          sender: view.sender,
          preview: view.preview,
          text: view.text ? String(view.text).slice(0, 140) : null,
          mimeType: view.mimeType,
          durationMs: view.durationMs,
          attachment: view.attachment ? {
            fileName: view.attachment.fileName,
            mimeType: view.attachment.mimeType,
            size: view.attachment.size,
            caption: view.attachment.caption
              ? String(view.attachment.caption).slice(0, 140) : null,
          } : null,
          mine: false,
          read: false,
          createdAt: view.createdAt,
          };
        });
      return result(200, {
        ok: true, total, groups, public: publicUnread, dm,
        latest, latestMessage: latest[0] || null,
        limits: GROUP_LIMITS,
        ...publicEnabledFields(enabled),
      });
    });
  }

  // Membership/party check for live-call signaling (socket hub).
  async function authorizeCallRoom(ref, actor) {
    const r = await withStore(async (store) => {
      const { conv, error } = await resolveConversation(store, ref, actor);
      if (error) {
        return {
          ok: false,
          code: error.payload?.code || 'not_member',
          ...(typeof error.payload?.publicEnabled === 'boolean'
            ? publicEnabledFields(error.payload.publicEnabled) : {}),
        };
      }
      const enabled = await readPublicEnabled(store);
      return {
        ok: true,
        ...publicEnabledFields(enabled),
        roomType: conv.type,
        roomId: conv.type === 'group' ? conv.id
          : conv.type === 'public' ? PUBLIC_ROOM_ID : conv.id,
        conversationType: conv.type,
        conversationId: conv.id,
        name: conv.name,
        groupName: conv.name,
        peer: conv.peer || null,
        memberDeviceIds: conv.memberDeviceIds,
        notifyAdmin: conv.notifyAdmin,
      };
    });
    if (r && r.payload && r.payload.code === 'store_unavailable') {
      return { ok: false, code: 'store_unavailable' };
    }
    return r;
  }

  async function authorizeCall(groupId, actor) {
    return authorizeCallRoom({ type: 'group', id: groupId }, actor);
  }

  // ---- Unified messages (text + voice + attachment + location) ----------

  async function listMessages(ref, actor, query = {}, { voiceOnly = false } = {}) {
    return enqueue(() => withStore(async (store) => {
      const { conv, directory, error } = await resolveConversation(store, ref, actor);
      if (error) return error;
      let docs = await pruneConversation(store, conv);
      if (voiceOnly) docs = docs.filter((d) => docKind(d) === 'voice');
      const before = cleanId(query.before);
      if (before) {
        const at = docs.findIndex((d) => d._id === before);
        if (at >= 0) docs = docs.slice(0, at);
      }
      const rawLimit = Number(query.limit);
      const limit = Number.isFinite(rawLimit) && rawLimit > 0
        ? Math.min(Math.floor(rawLimit), 100) : 50;
      const page = docs.slice(-limit);
      const enabled = await readPublicEnabled(store);
      return result(200, {
        ok: true,
        ...publicEnabledFields(enabled),
        conversation: conversationView(conv, directory, actor, docs),
        messages: page.map((d) => messageView(d, actor)),
        hasMore: docs.length > page.length,
        unreadCount: unreadFor(docs, actor, conv.type, conv.id),
        limits: GROUP_LIMITS,
      });
    }));
  }

  async function createMessage(ref, actor, body, { forceKind = null } = {}) {
    if (!isPlainObject(body)) {
      return errorResult(400, 'bad_request', 'Request body must be a JSON object.');
    }
    const kind = forceKind || body.kind
      || (typeof body.text === 'string' ? 'text' : 'voice');
    if (!['text', 'voice', 'attachment', 'location'].includes(kind)) {
      return errorResult(400, 'bad_request',
        'kind must be "text", "voice", "attachment" or "location".');
    }
    let text = null; let mimeType = null; let durationMs = null; let audio = null;
    let attachment = null; let location = null;
    if (kind === 'attachment') {
      attachment = validateAttachmentBody(body);
      if (attachment.error) {
        return errorResult(400, 'bad_request', attachment.error);
      }
    } else if (kind === 'location') {
      location = validateLocationBody(body, now());
      if (location.error) {
        return errorResult(400, 'bad_request', location.error);
      }
    } else if (kind === 'text') {
      text = sanitizeChatText(body.text);
      if (!text) {
        return errorResult(400, 'bad_request',
          `text must be 1-${GROUP_LIMITS.textMaxChars} characters.`);
      }
    } else {
      mimeType = sanitizeVoiceMimeType(body.mimeType);
      if (!mimeType) {
        return errorResult(400, 'bad_request',
          'mimeType must be a supported audio type (webm/ogg/mp4/mpeg/wav/m4a/aac/opus).');
      }
      durationMs = Number(body.durationMs);
      if (!Number.isFinite(durationMs)
        || durationMs < GROUP_LIMITS.voiceMinDurationMs
        || durationMs > GROUP_LIMITS.voiceMaxDurationMs) {
        return errorResult(400, 'bad_request',
          `durationMs must be between ${GROUP_LIMITS.voiceMinDurationMs} and ${GROUP_LIMITS.voiceMaxDurationMs}.`);
      }
      audio = decodeVoiceAudioBase64(body.audioBase64);
      if (!audio) {
        return errorResult(400, 'bad_request',
          `audioBase64 must be base64 audio of at most ${GROUP_LIMITS.voiceMaxBytes} bytes.`);
      }
    }
    const replyToId = body.replyToId ? cleanId(body.replyToId) : null;
    const secrets = voiceSecrets();
    if (!secrets.length) {
      return errorResult(503, 'encryption_unavailable',
        'Message storage needs a server encryption secret (VOICE_MESSAGE_SECRET / SESSION_SECRET / COOKIE_ENCRYPTION_SECRET / EPASSPORT_STATE_SECRET / ADMIN_PASSWORD).');
    }
    return enqueue(() => withStore(async (store) => {
      const { conv, directory, error } = await resolveConversation(store, ref, actor);
      if (error) return error;
      if (replyToId) {
        const target = await store.voice.findOne({ _id: replyToId });
        const tc = target ? docConversation(target) : null;
        if (!target || tc.type !== conv.type || tc.id !== conv.id || !isLive(target)) {
          return errorResult(400, 'bad_request',
            'replyToId must be a message in this conversation.');
        }
      }
      const senderName = actor.kind === 'admin'
        ? 'Admin'
        : (directory.get(actor.deviceId)?.name || actor.deviceName || 'Device');
      const createdMs = now();
      const doc = {
        _id: crypto.randomUUID(),
        kind,
        conversationType: conv.type,
        conversationId: conv.id,
        groupId: conv.type === 'group' ? conv.id : null,
        senderKind: actor.kind,
        senderDeviceId: actor.kind === 'device' ? actor.deviceId : null,
        senderName,
        replyToId,
        textBlob: kind === 'text'
          ? encryptBytesBlob(Buffer.from(text, 'utf8'), secrets[0]) : null,
        mimeType: kind === 'voice' ? mimeType : null,
        durationMs: kind === 'voice' ? Math.round(durationMs) : null,
        sizeBytes: kind === 'voice' ? audio.length : null,
        audioBlob: kind === 'voice' ? encryptBytesBlob(audio, secrets[0]) : null,
        // Attachment bytes and metadata encrypted separately; no
        // plaintext fileName/mimeType/size/caption fields at rest.
        attachmentBlob: kind === 'attachment'
          ? encryptBytesBlob(attachment.bytes, secrets[0]) : null,
        attachmentMetaBlob: kind === 'attachment'
          ? encryptBytesBlob(Buffer.from(JSON.stringify({
            fileName: attachment.fileName,
            mimeType: attachment.mimeType,
            size: attachment.size,
            caption: attachment.caption,
          }), 'utf8'), secrets[0]) : null,
        locationBlob: kind === 'location'
          ? encryptBytesBlob(
            Buffer.from(JSON.stringify(location), 'utf8'), secrets[0]) : null,
        readBy: [actorKey(actor)],
        playedBy: [],
        createdAt: new Date(createdMs).toISOString(),
        expiresAt: new Date(
          createdMs + GROUP_LIMITS.messageRetentionDays * 24 * 60 * 60_000,
        ).toISOString(),
      };
      await store.voice.insertOne(doc);
      await pruneConversation(store, conv);
      const message = messageView(doc, actor);
      // Broadcast view must be actor-neutral: messageView(doc, actor)
      // sets mine/read/played relative to the SENDER, and sending
      // that object to every recipient made panel/Admin treat each
      // incoming message as their own and suppress the popup.
      const broadcastMessage = messageView(doc);
      // Minimal socket payload: read/played rosters and expiry
      // are list/read-state data, not needed for popup/render.
      delete broadcastMessage.readBy;
      delete broadcastMessage.playedBy;
      delete broadcastMessage.expiresAt;
      broadcastMessage.conversationName = conv.name;
      emitChat('chat_message_created', conv, { message: broadcastMessage });
      if (kind !== 'text') {
        // Kind alias (voice/attachment/location_message_created)
        // for clients that listen per kind; same audience/privacy
        // as chat_message_created. Clients dedupe by message id.
        // (Replaces the old group-voice-only legacy emit, which
        // missed DM/Public voice and all attachment/location.)
        emitChat(`${kind}_message_created`, conv, {
          message: broadcastMessage,
          groupName: conv.type === 'group' ? conv.name : null,
        });
      }
      return result(200, { ok: true, message });
    }));
  }

  async function findMessage(store, conv, messageId) {
    const doc = await store.voice.findOne({ _id: messageId });
    if (!doc) return null;
    const c = docConversation(doc);
    if (c.type !== conv.type || c.id !== conv.id || !isLive(doc)) return null;
    return doc;
  }

  // {status,payload} errors, or {status:200,audio,mimeType,message}.
  async function getMessageAudio(ref, messageId, actor) {
    return enqueue(() => withStore(async (store) => {
      const { conv, error } = await resolveConversation(store, ref, actor);
      if (error) return error;
      const doc = await findMessage(store, conv, messageId);
      if (!doc || docKind(doc) !== 'voice') {
        return errorResult(404, 'not_found', 'Voice message not found.');
      }
      for (const secret of voiceSecrets()) {
        try {
          const audio = decryptBytesBlob(doc.audioBlob, secret);
          return {
            status: 200, audio, mimeType: doc.mimeType,
            message: messageView(doc, actor),
          };
        } catch { /* try next configured secret */ }
      }
      return errorResult(503, 'decryption_unavailable',
        'Stored voice message cannot be decrypted; check the storage encryption secret.');
    }));
  }

  // {status,payload} errors, or {status:200,data,fileName,mimeType,
  // size,message}. resolveConversation re-checks CURRENT group
  // membership / DM party / Public active status, so a removed or
  // deactivated device is revoked even for old messages.
  async function getMessageAttachment(ref, messageId, actor) {
    return enqueue(() => withStore(async (store) => {
      const { conv, error } = await resolveConversation(store, ref, actor);
      if (error) return error;
      const doc = await findMessage(store, conv, messageId);
      if (!doc || docKind(doc) !== 'attachment') {
        return errorResult(404, 'not_found', 'Attachment not found.');
      }
      const meta = attachmentMetaOf(doc);
      const data = decryptBlob(doc.attachmentBlob);
      if (!meta || !data) {
        return errorResult(503, 'decryption_unavailable',
          'Stored attachment cannot be decrypted; check the storage encryption secret.');
      }
      return {
        status: 200,
        data,
        fileName: meta.fileName,
        mimeType: meta.mimeType,
        size: data.length,
        message: messageView(doc, actor),
      };
    }));
  }

  async function deleteMessage(ref, messageId, actor) {
    return enqueue(() => withStore(async (store) => {
      const { conv, error } = await resolveConversation(store, ref, actor);
      if (error) return error;
      const doc = await findMessage(store, conv, messageId);
      if (!doc) return errorResult(404, 'not_found', 'Message not found.');
      if (actor.kind === 'device' && doc.senderDeviceId !== actor.deviceId) {
        return errorResult(403, 'forbidden',
          'Only Admin or the sender can delete this message.');
      }
      await store.voice.deleteOne({ _id: messageId });
      emitChat('chat_message_deleted', conv, { messageId });
      if (docKind(doc) !== 'text') {
        emitChat(`${docKind(doc)}_message_deleted`, conv, { messageId });
      }
      return result(200, { ok: true, deletedMessageId: messageId });
    }));
  }

  // Mark others' messages read. Body: {} = all, {upToId}, or
  // {messageIds:[...]}. Returns updated ids + remaining unread.
  async function markRead(ref, actor, body = {}) {
    return enqueue(() => withStore(async (store) => {
      const { conv, directory, error } = await resolveConversation(store, ref, actor);
      if (error) return error;
      const docs = await pruneConversation(store, conv);
      let targets = docs;
      if (isPlainObject(body) && Array.isArray(body.messageIds)) {
        const wanted = new Set(body.messageIds.map(cleanId).filter(Boolean));
        targets = docs.filter((d) => wanted.has(d._id));
      } else if (isPlainObject(body) && body.upToId) {
        const at = docs.findIndex((d) => d._id === cleanId(body.upToId));
        if (at >= 0) targets = docs.slice(0, at + 1);
      }
      const key = actorKey(actor);
      const updated = [];
      for (const doc of targets) {
        if (senderKeyOf(doc) === key) continue;
        const readBy = Array.isArray(doc.readBy) ? doc.readBy : [];
        if (readBy.includes(key)) continue;
        doc.readBy = [...readBy, key];
        await store.voice.updateOne(
          { _id: doc._id }, { $set: { readBy: doc.readBy } });
        updated.push(doc._id);
      }
      const readAt = new Date(now()).toISOString();
      if (updated.length) {
        emitChat('chat_messages_read', conv, {
          reader: {
            kind: actor.kind,
            deviceId: actor.kind === 'device' ? actor.deviceId : null,
            name: actor.kind === 'admin' ? 'Admin'
              : (directory.get(actor.deviceId)?.name || actor.deviceName || 'Device'),
          },
          messageIds: updated,
          readAt,
        });
      }
      return result(200, {
        ok: true,
        readMessageIds: updated,
        unreadCount: unreadFor(docs, actor, conv.type, conv.id),
        readAt,
      });
    }));
  }

  // Voice played state (also marks read).
  async function markPlayed(ref, messageId, actor) {
    return enqueue(() => withStore(async (store) => {
      const { conv, directory, error } = await resolveConversation(store, ref, actor);
      if (error) return error;
      const doc = await findMessage(store, conv, messageId);
      if (!doc || docKind(doc) !== 'voice') {
        return errorResult(404, 'not_found', 'Voice message not found.');
      }
      const key = actorKey(actor);
      const playedBy = Array.isArray(doc.playedBy) ? doc.playedBy : [];
      const readBy = Array.isArray(doc.readBy) ? doc.readBy : [];
      let changed = false;
      if (!playedBy.includes(key)) { doc.playedBy = [...playedBy, key]; changed = true; }
      if (!readBy.includes(key)) { doc.readBy = [...readBy, key]; changed = true; }
      if (changed) {
        await store.voice.updateOne({ _id: doc._id }, {
          $set: { readBy: doc.readBy, playedBy: doc.playedBy },
        });
        emitChat('chat_messages_read', conv, {
          reader: {
            kind: actor.kind,
            deviceId: actor.kind === 'device' ? actor.deviceId : null,
            name: actor.kind === 'admin' ? 'Admin'
              : (directory.get(actor.deviceId)?.name || actor.deviceName || 'Device'),
          },
          messageIds: [doc._id],
          playedMessageId: doc._id,
          readAt: new Date(now()).toISOString(),
        });
      }
      return result(200, { ok: true, message: messageView(doc, actor) });
    }));
  }

  // Legacy group-voice surface (unchanged contract).
  const groupRef = (groupId) => ({ type: 'group', id: groupId });
  return {
    warmCache,
    flushPersistence,
    invalidateCache,
    cacheStats,
    getChatSettings,
    getPublicEnabled,
    adminSetPublicEnabled,
    adminListGroups,
    adminCreateGroup,
    adminPatchGroup,
    adminAddMember,
    adminRemoveMember,
    adminDeleteGroup,
    deviceListGroups,
    getGroup,
    getPublic,
    listDms,
    unreadSummary,
    authorizeCall,
    authorizeCallRoom,
    listMessages,
    createMessage,
    getMessageAudio,
    getMessageAttachment,
    deleteMessage,
    markRead,
    markPlayed,
    listVoiceMessages: (groupId, actor, query) => (
      listMessages(groupRef(groupId), actor, query, { voiceOnly: true })),
    createVoiceMessage: (groupId, actor, body) => (
      createMessage(groupRef(groupId), actor, body, { forceKind: 'voice' })),
    getVoiceAudio: (groupId, messageId, actor) => (
      getMessageAudio(groupRef(groupId), messageId, actor)),
    deleteVoiceMessage: (groupId, messageId, actor) => (
      deleteMessage(groupRef(groupId), messageId, actor)),
  };
}

// Default singleton wired in server.mjs (socket notify + presence
// hooks are set there, mirroring setDeviceLiveHooks).
let liveHooks = { onEvent: null, isDeviceOnline: null };
export function setDeviceGroupLiveHooks(hooks) {
  liveHooks = {
    onEvent: hooks && typeof hooks.onEvent === 'function' ? hooks.onEvent : null,
    isDeviceOnline: hooks && typeof hooks.isDeviceOnline === 'function'
      ? hooks.isDeviceOnline : null,
  };
}
const defaultService = createDeviceGroupService({
  onEvent: (evt) => { if (liveHooks.onEvent) liveHooks.onEvent(evt); },
  isDeviceOnline: (id, lastSeenAt) => (liveHooks.isDeviceOnline
    ? liveHooks.isDeviceOnline(id, lastSeenAt) : null),
});
export const chatWarmCache = () => defaultService.warmCache();
export const chatFlushPersistence = (timeoutMs) => (
  defaultService.flushPersistence(timeoutMs));
export const chatInvalidateCache = (name) => defaultService.invalidateCache(name);
export const chatCacheStats = () => defaultService.cacheStats();
export const deviceGroupsAdminList = () => defaultService.adminListGroups();
export const deviceGroupsAdminCreate = (body) => defaultService.adminCreateGroup(body);
export const deviceGroupsAdminPatch = (id, body) => defaultService.adminPatchGroup(id, body);
export const deviceGroupsAdminAddMember = (id, body) => defaultService.adminAddMember(id, body);
export const deviceGroupsAdminRemoveMember = (id, deviceId) => (
  defaultService.adminRemoveMember(id, deviceId));
export const deviceGroupsAdminDelete = (id) => defaultService.adminDeleteGroup(id);
export const deviceGroupsForDevice = (device) => defaultService.deviceListGroups(device);
export const deviceGroupGet = (id, actor) => defaultService.getGroup(id, actor);
export const deviceGroupAuthorizeCall = (id, actor) => defaultService.authorizeCall(id, actor);
export const chatAuthorizeCallRoom = (ref, actor) => defaultService.authorizeCallRoom(ref, actor);
export const chatPublicGet = (actor) => defaultService.getPublic(actor);
export const chatSettingsGet = () => defaultService.getChatSettings();
export const chatPublicEnabled = () => defaultService.getPublicEnabled();
export const chatPublicSetEnabled = (body) => (
  defaultService.adminSetPublicEnabled(body));
export const chatAdminSetPublicEnabled = chatPublicSetEnabled;
export const chatDmList = (actor) => defaultService.listDms(actor);
export const chatUnreadSummary = (actor) => defaultService.unreadSummary(actor);
export const chatMessagesList = (ref, actor, query) => defaultService.listMessages(ref, actor, query);
export const chatMessageCreate = (ref, actor, body) => defaultService.createMessage(ref, actor, body);
export const chatMessageAudio = (ref, messageId, actor) => (
  defaultService.getMessageAudio(ref, messageId, actor));
export const chatMessageAttachment = (ref, messageId, actor) => (
  defaultService.getMessageAttachment(ref, messageId, actor));
export const chatMessageDelete = (ref, messageId, actor) => (
  defaultService.deleteMessage(ref, messageId, actor));
export const chatMessagesMarkRead = (ref, actor, body) => (
  defaultService.markRead(ref, actor, body));
export const chatMessageMarkPlayed = (ref, messageId, actor) => (
  defaultService.markPlayed(ref, messageId, actor));
export const voiceMessagesList = (id, actor, query) => (
  defaultService.listVoiceMessages(id, actor, query));
export const voiceMessageCreate = (id, actor, body) => (
  defaultService.createVoiceMessage(id, actor, body));
export const voiceMessageAudio = (id, messageId, actor) => (
  defaultService.getVoiceAudio(id, messageId, actor));
export const voiceMessageDelete = (id, messageId, actor) => (
  defaultService.deleteVoiceMessage(id, messageId, actor));
