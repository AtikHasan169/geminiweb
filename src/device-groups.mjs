// Admin device groups + group voice messages.
//
// A group is an Admin-managed set of bookmarklet devices. Group
// members (active device token) and Admin can exchange recorded
// voice messages and join the group's live WebRTC voice call
// (signaling lives in device-socket.mjs; this module owns the
// persisted data and the membership rules both sides check).
//
// Storage (MongoDB, same DB as devices):
//   device_groups        {_id, name, memberDeviceIds, createdAt, updatedAt}
//   device_voice_messages{_id, groupId, senderKind, senderDeviceId,
//                         senderName, replyToId, mimeType, durationMs,
//                         sizeBytes, audioBlob, createdAt, expiresAt}
// Audio is AES-256-GCM encrypted at rest (encryptBytesBlob) with a
// server-only secret — never the panel-held APP_PASSWORD. With no
// server-only secret configured, voice storage is refused (503)
// rather than storing audio in plaintext. Audio bytes are only ever
// returned to Admin or a current group member; list/socket payloads
// carry metadata only.
//
// Limits: 100 groups, 50 members/group, voice message <= 120 s and
// <= 2 MiB decoded, 200 messages/group (oldest pruned), 30-day
// retention (expired pruned on read/write).
import crypto from 'node:crypto';
import {
  decryptBytesBlob, encryptBytesBlob, getMongoCollection,
} from './mongo.mjs';
import { DEVICE_COLLECTION } from './devices.mjs';

export const GROUP_COLLECTION = 'device_groups';
export const VOICE_MESSAGE_COLLECTION = 'device_voice_messages';

export const GROUP_LIMITS = {
  maxGroups: 100,
  maxMembersPerGroup: 50,
  maxNameLength: 80,
  voiceMaxDurationMs: 120_000,
  voiceMinDurationMs: 300,
  voiceMaxBytes: 2 * 1024 * 1024,
  voiceMaxPerGroup: 200,
  voiceRetentionDays: 30,
  // JSON body cap for an upload: base64 of voiceMaxBytes + metadata.
  voiceMaxBodyBytes: 4 * 1024 * 1024,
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

export function createDeviceGroupService(options = {}) {
  const env = options.env || process.env;
  const now = typeof options.now === 'function' ? options.now : () => Date.now();
  const onEvent = typeof options.onEvent === 'function' ? options.onEvent : null;
  const isDeviceOnline = typeof options.isDeviceOnline === 'function'
    ? options.isDeviceOnline : null;

  let queue = Promise.resolve();
  function enqueue(fn) {
    const run = queue.then(fn, fn);
    queue = run.then(() => undefined, () => undefined);
    return run;
  }

  // Server-only secrets only (same rule as device location): a
  // panel-held password must never decrypt stored audio.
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

  async function collection(name) {
    if (options.collections && options.collections[name]) {
      return options.collections[name];
    }
    if (typeof options.getCollection === 'function') {
      return options.getCollection(name);
    }
    return getMongoCollection(name, env);
  }

  async function withStore(fn) {
    let groups; let voice; let devices;
    try {
      [groups, voice, devices] = await Promise.all([
        collection(GROUP_COLLECTION),
        collection(VOICE_MESSAGE_COLLECTION),
        collection(DEVICE_COLLECTION),
      ]);
    } catch {
      return storeUnavailable();
    }
    if (!groups || !voice || !devices) return storeUnavailable();
    try {
      return await fn({ groups, voice, devices });
    } catch {
      return storeUnavailable();
    }
  }

  function emit(evt) {
    if (!onEvent) return;
    try { onEvent(evt); } catch { /* socket notify must never break a write */ }
  }

  async function deviceDirectory(devicesCol) {
    const docs = await devicesCol.find({}).toArray();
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

  function groupView(doc, directory, { forDeviceId = null } = {}) {
    const memberDeviceIds = Array.isArray(doc.memberDeviceIds)
      ? doc.memberDeviceIds : [];
    return {
      id: doc._id,
      name: doc.name,
      memberDeviceIds,
      members: memberDeviceIds.map((id) => directory.get(id)
        || { id, name: '(deleted device)', status: 'off', online: false }),
      memberCount: memberDeviceIds.length,
      isMember: forDeviceId ? memberDeviceIds.includes(forDeviceId) : undefined,
      createdAt: doc.createdAt,
      updatedAt: doc.updatedAt,
    };
  }

  function messageView(doc) {
    return {
      id: doc._id,
      groupId: doc.groupId,
      senderKind: doc.senderKind,
      senderDeviceId: doc.senderDeviceId || null,
      senderName: doc.senderName,
      replyToId: doc.replyToId || null,
      mimeType: doc.mimeType,
      durationMs: doc.durationMs,
      sizeBytes: doc.sizeBytes,
      createdAt: doc.createdAt,
      expiresAt: doc.expiresAt,
    };
  }

  async function pruneVoice(voiceCol, groupId) {
    const docs = await voiceCol.find({ groupId }).toArray();
    const nowMs = now();
    const live = [];
    for (const doc of docs) {
      if (doc.expiresAt && Date.parse(doc.expiresAt) <= nowMs) {
        await voiceCol.deleteOne({ _id: doc._id });
      } else {
        live.push(doc);
      }
    }
    live.sort((a, b) => String(a.createdAt).localeCompare(String(b.createdAt)));
    while (live.length > GROUP_LIMITS.voiceMaxPerGroup) {
      const oldest = live.shift();
      await voiceCol.deleteOne({ _id: oldest._id });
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

  // ---- Admin group CRUD -------------------------------------------------

  async function adminListGroups() {
    return enqueue(() => withStore(async (store) => {
      const [docs, directory] = await Promise.all([
        store.groups.find({}).toArray(),
        deviceDirectory(store.devices),
      ]);
      const groups = docs
        .sort((a, b) => String(a.createdAt).localeCompare(String(b.createdAt)))
        .map((doc) => groupView(doc, directory));
      return result(200, { ok: true, groups, limits: GROUP_LIMITS });
    }));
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
      const group = groupView(doc, directory);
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
      const messages = await store.voice.find({ groupId }).toArray();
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

  // ---- Device-facing group reads ----------------------------------------

  async function deviceListGroups(device) {
    return enqueue(() => withStore(async (store) => {
      const [docs, directory] = await Promise.all([
        store.groups.find({}).toArray(),
        deviceDirectory(store.devices),
      ]);
      const groups = docs
        .filter((doc) => Array.isArray(doc.memberDeviceIds)
          && doc.memberDeviceIds.includes(device.id))
        .sort((a, b) => String(a.createdAt).localeCompare(String(b.createdAt)))
        .map((doc) => groupView(doc, directory, { forDeviceId: device.id }));
      return result(200, { ok: true, groups, limits: GROUP_LIMITS });
    }));
  }

  async function getGroup(groupId, actor) {
    return enqueue(() => withStore(async (store) => {
      const { doc, error } = await loadGroupForActor(store, groupId, actor);
      if (error) return error;
      const directory = await deviceDirectory(store.devices);
      return result(200, {
        ok: true,
        group: groupView(doc, directory, {
          forDeviceId: actor.kind === 'device' ? actor.deviceId : null,
        }),
        limits: GROUP_LIMITS,
      });
    }));
  }

  // Membership check for live-call signaling (socket hub). Returns
  // {ok, groupName} — device must be a current member; Admin always.
  async function authorizeCall(groupId, actor) {
    const r = await enqueue(() => withStore(async (store) => {
      const { doc, error } = await loadGroupForActor(store, groupId, actor);
      if (error) return { ok: false };
      return {
        ok: true,
        groupName: doc.name,
        memberDeviceIds: Array.isArray(doc.memberDeviceIds)
          ? doc.memberDeviceIds : [],
      };
    }));
    if (r && r.payload && r.payload.code === 'store_unavailable') {
      return { ok: false, code: 'store_unavailable' };
    }
    return r;
  }

  // ---- Voice messages ----------------------------------------------------

  async function listVoiceMessages(groupId, actor, query = {}) {
    return enqueue(() => withStore(async (store) => {
      const { error } = await loadGroupForActor(store, groupId, actor);
      if (error) return error;
      let docs = await pruneVoice(store.voice, groupId);
      const before = cleanId(query.before);
      if (before) {
        const at = docs.findIndex((d) => d._id === before);
        if (at >= 0) docs = docs.slice(0, at);
      }
      const rawLimit = Number(query.limit);
      const limit = Number.isFinite(rawLimit) && rawLimit > 0
        ? Math.min(Math.floor(rawLimit), 100) : 50;
      const page = docs.slice(-limit);
      return result(200, {
        ok: true,
        messages: page.map(messageView),
        hasMore: docs.length > page.length,
        limits: GROUP_LIMITS,
      });
    }));
  }

  async function createVoiceMessage(groupId, actor, body) {
    if (!isPlainObject(body)) {
      return errorResult(400, 'bad_request', 'Request body must be a JSON object.');
    }
    const mimeType = sanitizeVoiceMimeType(body.mimeType);
    if (!mimeType) {
      return errorResult(400, 'bad_request',
        'mimeType must be a supported audio type (webm/ogg/mp4/mpeg/wav/m4a/aac/opus).');
    }
    const durationMs = Number(body.durationMs);
    if (!Number.isFinite(durationMs)
      || durationMs < GROUP_LIMITS.voiceMinDurationMs
      || durationMs > GROUP_LIMITS.voiceMaxDurationMs) {
      return errorResult(400, 'bad_request',
        `durationMs must be between ${GROUP_LIMITS.voiceMinDurationMs} and ${GROUP_LIMITS.voiceMaxDurationMs}.`);
    }
    const audio = decodeVoiceAudioBase64(body.audioBase64);
    if (!audio) {
      return errorResult(400, 'bad_request',
        `audioBase64 must be base64 audio of at most ${GROUP_LIMITS.voiceMaxBytes} bytes.`);
    }
    const replyToId = body.replyToId ? cleanId(body.replyToId) : null;
    const secrets = voiceSecrets();
    if (!secrets.length) {
      return errorResult(503, 'encryption_unavailable',
        'Voice message storage needs a server encryption secret (VOICE_MESSAGE_SECRET / SESSION_SECRET / COOKIE_ENCRYPTION_SECRET / EPASSPORT_STATE_SECRET / ADMIN_PASSWORD).');
    }
    return enqueue(() => withStore(async (store) => {
      const { doc: group, error } = await loadGroupForActor(store, groupId, actor);
      if (error) return error;
      if (replyToId) {
        const target = await store.voice.findOne({ _id: replyToId });
        if (!target || target.groupId !== groupId) {
          return errorResult(400, 'bad_request',
            'replyToId must be a voice message in this group.');
        }
      }
      const directory = await deviceDirectory(store.devices);
      const senderName = actor.kind === 'admin'
        ? 'Admin'
        : (directory.get(actor.deviceId)?.name || actor.deviceName || 'Device');
      const createdMs = now();
      const doc = {
        _id: crypto.randomUUID(),
        groupId,
        senderKind: actor.kind,
        senderDeviceId: actor.kind === 'device' ? actor.deviceId : null,
        senderName,
        replyToId,
        mimeType,
        durationMs: Math.round(durationMs),
        sizeBytes: audio.length,
        audioBlob: encryptBytesBlob(audio, secrets[0]),
        createdAt: new Date(createdMs).toISOString(),
        expiresAt: new Date(
          createdMs + GROUP_LIMITS.voiceRetentionDays * 24 * 60 * 60_000,
        ).toISOString(),
      };
      await store.voice.insertOne(doc);
      await pruneVoice(store.voice, groupId);
      const message = messageView(doc);
      emit({
        kind: 'voice_message_created',
        groupId,
        groupName: group.name,
        memberDeviceIds: Array.isArray(group.memberDeviceIds)
          ? group.memberDeviceIds : [],
        message,
      });
      return result(200, { ok: true, message });
    }));
  }

  // Returns {status, payload} for errors, or
  // {status:200, audio:Buffer, mimeType, message} for the route to
  // stream as binary with no-store headers.
  async function getVoiceAudio(groupId, messageId, actor) {
    return enqueue(() => withStore(async (store) => {
      const { error } = await loadGroupForActor(store, groupId, actor);
      if (error) return error;
      const doc = await store.voice.findOne({ _id: messageId });
      if (!doc || doc.groupId !== groupId
        || (doc.expiresAt && Date.parse(doc.expiresAt) <= now())) {
        return errorResult(404, 'not_found', 'Voice message not found.');
      }
      for (const secret of voiceSecrets()) {
        try {
          const audio = decryptBytesBlob(doc.audioBlob, secret);
          return {
            status: 200,
            audio,
            mimeType: doc.mimeType,
            message: messageView(doc),
          };
        } catch { /* try next configured secret */ }
      }
      return errorResult(503, 'decryption_unavailable',
        'Stored voice message cannot be decrypted; check the storage encryption secret.');
    }));
  }

  async function deleteVoiceMessage(groupId, messageId, actor) {
    return enqueue(() => withStore(async (store) => {
      const { doc: group, error } = await loadGroupForActor(store, groupId, actor);
      if (error) return error;
      const doc = await store.voice.findOne({ _id: messageId });
      if (!doc || doc.groupId !== groupId) {
        return errorResult(404, 'not_found', 'Voice message not found.');
      }
      if (actor.kind === 'device' && doc.senderDeviceId !== actor.deviceId) {
        return errorResult(403, 'forbidden',
          'Only Admin or the sender can delete this voice message.');
      }
      await store.voice.deleteOne({ _id: messageId });
      emit({
        kind: 'voice_message_deleted',
        groupId,
        memberDeviceIds: Array.isArray(group.memberDeviceIds)
          ? group.memberDeviceIds : [],
        messageId,
      });
      return result(200, { ok: true, deletedMessageId: messageId });
    }));
  }

  return {
    adminListGroups,
    adminCreateGroup,
    adminPatchGroup,
    adminAddMember,
    adminRemoveMember,
    adminDeleteGroup,
    deviceListGroups,
    getGroup,
    authorizeCall,
    listVoiceMessages,
    createVoiceMessage,
    getVoiceAudio,
    deleteVoiceMessage,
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
export const voiceMessagesList = (id, actor, query) => (
  defaultService.listVoiceMessages(id, actor, query));
export const voiceMessageCreate = (id, actor, body) => (
  defaultService.createVoiceMessage(id, actor, body));
export const voiceMessageAudio = (id, messageId, actor) => (
  defaultService.getVoiceAudio(id, messageId, actor));
export const voiceMessageDelete = (id, messageId, actor) => (
  defaultService.deleteVoiceMessage(id, messageId, actor));
