// Admin device groups + unified device chat (text + voice messages,
// personal DMs, and the Public room) + live-call authorization.
//
// Conversations:
//   group   Admin-managed set of bookmarklet devices (existing).
//   public  Every ACTIVE device (not off/expired) + Admin. No
//           add/remove; membership is derived from device status.
//   dm      Exactly two parties: Admin<->device or device<->device.
//           PRIVACY CHOICE: DM history is visible only to its two
//           parties. Admin sees Admin's own DMs, never device-device
//           DMs Admin is not a party to (no list, read, delete, or
//           socket fan-out for those).
//
// Messages are one unified model: kind 'text' | 'voice', stored in
// the existing device_voice_messages collection (legacy group voice
// docs have no kind/conversation fields and read back as group
// voice). Text and audio are both AES-256-GCM encrypted at rest
// (encryptBytesBlob) with a server-only secret — never the
// panel-held APP_PASSWORD. With no server-only secret configured,
// message storage is refused (503) rather than storing plaintext.
// List/socket payloads carry decrypted text only to authorized
// parties/members; audio bytes only via the audio endpoint.
//
// Read/played state: readBy/playedBy hold actor keys ('admin' or
// 'device:<id>'); unread = others' unexpired messages not in
// readBy. History is stored, so offline parties list it on open.
//
// Live calls (signaling in device-socket.mjs) are authorized here
// per room: group, public, or DM (2-person room).
//
// Limits: 100 groups, 50 members/group, text <= 2000 chars, voice
// <= 120 s and <= 2 MiB decoded, 500 messages/conversation (oldest
// pruned), 30-day retention (expired pruned on read/write).
import crypto from 'node:crypto';
import {
  decryptBytesBlob, encryptBytesBlob, getMongoCollection,
} from './mongo.mjs';
import { DEVICE_COLLECTION } from './devices.mjs';

export const GROUP_COLLECTION = 'device_groups';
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
  messageMaxPerConversation: 500,
  voiceMaxPerGroup: 500,
  messageRetentionDays: 30,
  voiceRetentionDays: 30,
  // JSON body cap for an upload: base64 of voiceMaxBytes + metadata.
  voiceMaxBodyBytes: 4 * 1024 * 1024,
  messageMaxBodyBytes: 4 * 1024 * 1024,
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
  function docKind(doc) { return doc.kind === 'text' ? 'text' : 'voice'; }
  function isLive(doc) {
    return !(doc.expiresAt && Date.parse(doc.expiresAt) <= now());
  }
  function senderKeyOf(doc) {
    return doc.senderKind === 'admin' ? 'admin' : `device:${doc.senderDeviceId}`;
  }

  function decryptText(doc) {
    if (!doc.textBlob) return null;
    for (const secret of voiceSecrets()) {
      try { return decryptBytesBlob(doc.textBlob, secret).toString('utf8'); }
      catch { /* try next configured secret */ }
    }
    return null;
  }

  function messageView(doc, actor = null) {
    const conv = docConversation(doc);
    const kind = docKind(doc);
    const readBy = Array.isArray(doc.readBy) ? doc.readBy : [];
    const playedBy = Array.isArray(doc.playedBy) ? doc.playedBy : [];
    const mine = actor ? senderKeyOf(doc) === actorKey(actor) : false;
    const text = kind === 'text' ? decryptText(doc) : null;
    return {
      id: doc._id,
      kind,
      conversationType: conv.type,
      conversationId: conv.id,
      groupId: conv.type === 'group' ? conv.id : null,
      senderKind: doc.senderKind,
      senderDeviceId: doc.senderDeviceId || null,
      senderName: doc.senderName,
      replyToId: doc.replyToId || null,
      text,
      ...(kind === 'text' && text === null ? { textUnavailable: true } : {}),
      mimeType: kind === 'voice' ? doc.mimeType : null,
      durationMs: kind === 'voice' ? doc.durationMs : null,
      sizeBytes: kind === 'voice' ? doc.sizeBytes : null,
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
    const docs = await store.voice.find({}).toArray();
    return docs.filter(isLive)
      .sort((a, b) => String(a.createdAt).localeCompare(String(b.createdAt)));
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
    const docs = await store.voice.find(query).toArray();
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

  async function adminListGroups() {
    return enqueue(() => withStore(async (store) => {
      const [docs, directory, messages] = await Promise.all([
        store.groups.find({}).toArray(),
        deviceDirectory(store.devices),
        allLiveMessages(store),
      ]);
      const actor = { kind: 'admin' };
      const groups = docs
        .sort((a, b) => String(a.createdAt).localeCompare(String(b.createdAt)))
        .map((doc) => groupView(doc, directory, {
          unreadCount: unreadFor(messages, actor, 'group', doc._id),
        }));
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

  // ---- Group / Public / DM reads -----------------------------------------

  async function deviceListGroups(device) {
    return enqueue(() => withStore(async (store) => {
      const actor = { kind: 'device', deviceId: device.id };
      const [docs, directory, messages] = await Promise.all([
        store.groups.find({}).toArray(),
        deviceDirectory(store.devices),
        allLiveMessages(store),
      ]);
      const groups = docs
        .filter((doc) => Array.isArray(doc.memberDeviceIds)
          && doc.memberDeviceIds.includes(device.id))
        .sort((a, b) => String(a.createdAt).localeCompare(String(b.createdAt)))
        .map((doc) => groupView(doc, directory, {
          forDeviceId: device.id,
          unreadCount: unreadFor(messages, actor, 'group', doc._id),
        }));
      return result(200, { ok: true, groups, limits: GROUP_LIMITS });
    }));
  }

  async function getGroup(groupId, actor) {
    return enqueue(() => withStore(async (store) => {
      const { doc, error } = await loadGroupForActor(store, groupId, actor);
      if (error) return error;
      const [directory, messages] = await Promise.all([
        deviceDirectory(store.devices), allLiveMessages(store),
      ]);
      return result(200, {
        ok: true,
        group: groupView(doc, directory, {
          forDeviceId: actor.kind === 'device' ? actor.deviceId : null,
          unreadCount: unreadFor(messages, actor, 'group', doc._id),
        }),
        limits: GROUP_LIMITS,
      });
    }));
  }

  async function getPublic(actor) {
    return enqueue(() => withStore(async (store) => {
      const { conv, directory, error } = await resolveConversation(
        store, { type: 'public' }, actor);
      if (error) return error;
      const messages = await allLiveMessages(store);
      return result(200, {
        ok: true,
        public: conversationView(conv, directory, actor, messages),
        room: conversationView(conv, directory, actor, messages),
        limits: GROUP_LIMITS,
      });
    }));
  }

  // DM conversation list for the actor only. Admin: one per device.
  // Device: Admin + every other device (to start a DM). Peers with
  // no history are included with unreadCount 0 / lastMessage null.
  async function listDms(actor) {
    return enqueue(() => withStore(async (store) => {
      const [directory, messages] = await Promise.all([
        deviceDirectory(store.devices), allLiveMessages(store),
      ]);
      const peerKeys = actor.kind === 'admin'
        ? [...directory.keys()].map((id) => `device:${id}`)
        : ['admin', ...[...directory.keys()]
          .filter((id) => id !== actor.deviceId).map((id) => `device:${id}`)];
      const conversations = peerKeys.map((peerKey) => {
        const id = dmConversationId(actorKey(actor), peerKey);
        const docs = messages.filter((d) => {
          const c = docConversation(d);
          return c.type === 'dm' && c.id === id;
        });
        const last = docs.at(-1) || null;
        const peer = peerView(directory, peerKey);
        return {
          type: 'dm',
          id,
          conversationId: id,
          name: peer.name,
          peer,
          unreadCount: unreadFor(messages, actor, 'dm', id),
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
      return result(200, { ok: true, conversations, limits: GROUP_LIMITS });
    }));
  }

  async function unreadSummary(actor) {
    return enqueue(() => withStore(async (store) => {
      const [groupDocs, directory, messages] = await Promise.all([
        store.groups.find({}).toArray(),
        deviceDirectory(store.devices),
        allLiveMessages(store),
      ]);
      const groups = {};
      for (const doc of groupDocs) {
        if (actor.kind === 'device'
          && !(Array.isArray(doc.memberDeviceIds)
            && doc.memberDeviceIds.includes(actor.deviceId))) continue;
        groups[doc._id] = unreadFor(messages, actor, 'group', doc._id);
      }
      let publicUnread = 0;
      if (actor.kind === 'admin'
        || directory.get(actor.deviceId)?.status === 'active') {
        publicUnread = unreadFor(messages, actor, 'public', PUBLIC_ROOM_ID);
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
        dm[peerId] = unreadFor(messages, actor, 'dm', id);
      }
      const total = Object.values(groups).reduce((a, b) => a + b, 0)
        + publicUnread + Object.values(dm).reduce((a, b) => a + b, 0);
      return result(200, {
        ok: true, total, groups, public: publicUnread, dm, limits: GROUP_LIMITS,
      });
    }));
  }

  // Membership/party check for live-call signaling (socket hub).
  async function authorizeCallRoom(ref, actor) {
    const r = await enqueue(() => withStore(async (store) => {
      const { conv, error } = await resolveConversation(store, ref, actor);
      if (error) {
        return { ok: false, code: error.payload?.code || 'not_member' };
      }
      return {
        ok: true,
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
    }));
    if (r && r.payload && r.payload.code === 'store_unavailable') {
      return { ok: false, code: 'store_unavailable' };
    }
    return r;
  }

  async function authorizeCall(groupId, actor) {
    return authorizeCallRoom({ type: 'group', id: groupId }, actor);
  }

  // ---- Unified messages (text + voice) -----------------------------------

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
      return result(200, {
        ok: true,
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
    if (kind !== 'text' && kind !== 'voice') {
      return errorResult(400, 'bad_request', 'kind must be "text" or "voice".');
    }
    let text = null; let mimeType = null; let durationMs = null; let audio = null;
    if (kind === 'text') {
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
        mimeType,
        durationMs: kind === 'voice' ? Math.round(durationMs) : null,
        sizeBytes: kind === 'voice' ? audio.length : null,
        audioBlob: kind === 'voice' ? encryptBytesBlob(audio, secrets[0]) : null,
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
      emitChat('chat_message_created', conv, { message });
      if (conv.type === 'group' && kind === 'voice') {
        // Legacy event for panels that only know group voice.
        emit({
          kind: 'voice_message_created',
          groupId: conv.id,
          groupName: conv.name,
          memberDeviceIds: conv.memberDeviceIds,
          message,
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
      if (conv.type === 'group' && docKind(doc) === 'voice') {
        emit({
          kind: 'voice_message_deleted',
          groupId: conv.id,
          memberDeviceIds: conv.memberDeviceIds,
          messageId,
        });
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
        const { _id, ...fields } = doc;
        await store.voice.updateOne({ _id }, { $set: fields });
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
      const after = await pruneConversation(store, conv);
      return result(200, {
        ok: true,
        readMessageIds: updated,
        unreadCount: unreadFor(after, actor, conv.type, conv.id),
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
        const { _id, ...fields } = doc;
        await store.voice.updateOne({ _id }, { $set: fields });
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
export const chatDmList = (actor) => defaultService.listDms(actor);
export const chatUnreadSummary = (actor) => defaultService.unreadSummary(actor);
export const chatMessagesList = (ref, actor, query) => defaultService.listMessages(ref, actor, query);
export const chatMessageCreate = (ref, actor, body) => defaultService.createMessage(ref, actor, body);
export const chatMessageAudio = (ref, messageId, actor) => (
  defaultService.getMessageAudio(ref, messageId, actor));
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
