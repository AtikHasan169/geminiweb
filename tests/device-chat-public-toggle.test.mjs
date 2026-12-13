// Admin Public room on/off toggle: persisted setting
// (device_chat_settings doc 'public-room', default enabled),
// public_disabled refusals while off, groups/DMs continue,
// call authorization blocked, socket broadcast + Public call end.
import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import net from 'node:net';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createDeviceGroupService } from '../src/device-groups.mjs';
import { createDeviceService } from '../src/devices.mjs';
import {
  createDeviceSocketHub, encodeWsFrame, WsFrameParser,
} from '../src/device-socket.mjs';

class FakeCollection {
  constructor() { this.docs = new Map(); }
  matches(doc, q) { return Object.entries(q).every(([k, v]) => doc[k] === v); }
  async findOne(q) {
    for (const doc of this.docs.values()) {
      if (this.matches(doc, q)) return structuredClone(doc);
    }
    return null;
  }
  find(q = {}) {
    const rows = [...this.docs.values()].filter((d) => this.matches(d, q));
    return { toArray: async () => structuredClone(rows) };
  }
  async insertOne(doc) {
    this.docs.set(doc._id, structuredClone(doc));
    return { insertedId: doc._id };
  }
  async updateOne(q, update) {
    for (const doc of this.docs.values()) {
      if (this.matches(doc, q)) {
        Object.assign(doc, structuredClone(update.$set || {}));
        return { matchedCount: 1, modifiedCount: 1 };
      }
    }
    return { matchedCount: 0, modifiedCount: 0 };
  }
  async deleteOne(q) {
    for (const doc of [...this.docs.values()]) {
      if (this.matches(doc, q)) {
        this.docs.delete(doc._id);
        return { deletedCount: 1 };
      }
    }
    return { deletedCount: 0 };
  }
}

const tick = (ms = 30) => new Promise((r) => setTimeout(r, ms));
const AUDIO_B64 = Buffer.from('fake-opus-audio').toString('base64');
const PNG_BYTES = Buffer.from([
  0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 1, 2, 3, 4,
]);
const ADMIN = { kind: 'admin' };
const as = (id) => ({ kind: 'device', deviceId: id });
const PUBLIC = { type: 'public' };

function makeWorld() {
  const collections = {
    device_groups: new FakeCollection(),
    device_voice_messages: new FakeCollection(),
    bookmarklet_devices: new FakeCollection(),
    device_chat_settings: new FakeCollection(),
  };
  const events = [];
  const service = createDeviceGroupService({
    collections,
    env: { SESSION_SECRET: 'public-toggle-test-secret' },
    onEvent: (evt) => events.push(evt),
  });
  const seed = (id, name, patch = {}) => collections.bookmarklet_devices.insertOne({
    _id: id, name, status: 'active', expiresAt: null,
    lastSeenAt: new Date().toISOString(), ...patch,
  });
  return { collections, service, events, seed };
}

test('Public toggle off: public_disabled everywhere, groups/DMs continue, on restores', async () => {
  const { service, collections, events, seed } = makeWorld();
  await seed('dev-a', 'A'); await seed('dev-b', 'B');

  // Default enabled, no settings doc yet.
  const settings0 = await service.getChatSettings();
  assert.equal(settings0.status, 200);
  assert.equal(settings0.payload.publicEnabled, true);
  assert.equal(settings0.payload.enabled, true);
  assert.equal(collections.device_chat_settings.docs.size, 0);
  const room0 = await service.getPublic(as('dev-a'));
  assert.equal(room0.payload.publicEnabled, true);
  assert.equal(room0.payload.public.memberCount, 2);

  // Seed Public content of every kind + unread for B.
  const text = await service.createMessage(PUBLIC, ADMIN,
    { kind: 'text', text: 'hello public' });
  assert.equal(text.status, 200);
  const voice = await service.createMessage(PUBLIC, as('dev-a'), {
    kind: 'voice', mimeType: 'audio/webm', durationMs: 900,
    audioBase64: AUDIO_B64,
  });
  assert.equal(voice.status, 200);
  const attachment = await service.createMessage(PUBLIC, as('dev-a'), {
    kind: 'attachment', fileName: 'photo.png', mimeType: 'image/png',
    size: PNG_BYTES.length, dataBase64: PNG_BYTES.toString('base64'),
  });
  assert.equal(attachment.status, 200);
  assert.equal((await service.unreadSummary(as('dev-b'))).payload.public, 3);
  assert.equal((await service.authorizeCallRoom(PUBLIC, as('dev-a'))).ok, true);

  // Invalid toggle bodies are rejected, setting unchanged.
  assert.equal((await service.adminSetPublicEnabled(
    { publicEnabled: 'yes' })).status, 400);
  assert.equal((await service.adminSetPublicEnabled({})).status, 400);
  assert.equal((await service.getChatSettings()).payload.publicEnabled, true);

  // Turn off.
  const off = await service.adminSetPublicEnabled({ publicEnabled: false });
  assert.equal(off.status, 200);
  assert.equal(off.payload.publicEnabled, false);
  assert.equal(off.payload.enabled, false);
  const evt = events.find((e) => e.kind === 'public_room_updated');
  assert.deepEqual(
    { publicEnabled: evt.publicEnabled, enabled: evt.enabled },
    { publicEnabled: false, enabled: false });
  assert.equal(await service.flushPersistence(), true);
  const stored = collections.device_chat_settings.docs.get('public-room');
  assert.equal(stored.publicEnabled, false);

  // getPublic: ok + null room so Admin/panel hide it.
  for (const actor of [ADMIN, as('dev-a')]) {
    const room = await service.getPublic(actor);
    assert.equal(room.status, 200);
    assert.equal(room.payload.ok, true);
    assert.equal(room.payload.publicEnabled, false);
    assert.equal(room.payload.enabled, false);
    assert.equal(room.payload.public, null);
    assert.equal(room.payload.room, null);
  }

  // Every Public message path: 403 public_disabled.
  const refused = [
    await service.listMessages(PUBLIC, ADMIN),
    await service.listMessages(PUBLIC, as('dev-a')),
    await service.createMessage(PUBLIC, ADMIN, { kind: 'text', text: 'x' }),
    await service.createMessage(PUBLIC, as('dev-a'), {
      kind: 'voice', mimeType: 'audio/webm', durationMs: 900,
      audioBase64: AUDIO_B64,
    }),
    await service.createMessage(PUBLIC, as('dev-a'), {
      kind: 'attachment', fileName: 'photo.png', mimeType: 'image/png',
      size: PNG_BYTES.length, dataBase64: PNG_BYTES.toString('base64'),
    }),
    await service.createMessage(PUBLIC, as('dev-a'), {
      kind: 'location', latitude: 23.8, longitude: 90.4, accuracy: 10,
      capturedAt: new Date().toISOString(),
    }),
    await service.markRead(PUBLIC, as('dev-b'), {}),
    await service.getMessageAudio(PUBLIC, voice.payload.message.id, ADMIN),
    await service.getMessageAttachment(
      PUBLIC, attachment.payload.message.id, ADMIN),
    await service.deleteMessage(PUBLIC, text.payload.message.id, ADMIN),
    await service.markPlayed(PUBLIC, voice.payload.message.id, as('dev-b')),
  ];
  for (const r of refused) {
    assert.equal(r.status, 403, JSON.stringify(r.payload));
    assert.equal(r.payload.code, 'public_disabled');
    assert.equal(r.payload.publicEnabled, false);
  }

  // Call authorization blocked for Admin and devices.
  for (const actor of [ADMIN, as('dev-a')]) {
    const verdict = await service.authorizeCallRoom(PUBLIC, actor);
    assert.equal(verdict.ok, false);
    assert.equal(verdict.code, 'public_disabled');
    assert.equal(verdict.publicEnabled, false);
  }

  // Unread: public excluded, publicEnabled reported.
  const unreadB = await service.unreadSummary(as('dev-b'));
  assert.equal(unreadB.payload.publicEnabled, false);
  assert.equal(unreadB.payload.public, 0);
  assert.equal(unreadB.payload.total, 0);

  // Groups continue while Public is off.
  const group = await service.adminCreateGroup({
    name: 'Team', memberDeviceIds: ['dev-a', 'dev-b'],
  });
  assert.equal(group.status, 200);
  const groupRef = { type: 'group', id: group.payload.group.id };
  const groupMsg = await service.createMessage(groupRef, as('dev-a'),
    { kind: 'text', text: 'group still works' });
  assert.equal(groupMsg.status, 200);
  const groupList = await service.listMessages(groupRef, as('dev-b'));
  assert.equal(groupList.payload.messages.at(-1).text, 'group still works');
  assert.equal(groupList.payload.publicEnabled, false);
  assert.equal((await service.authorizeCallRoom(groupRef, as('dev-a'))).ok, true);
  const adminGroups = await service.adminListGroups();
  assert.equal(adminGroups.payload.publicEnabled, false);
  assert.equal(adminGroups.payload.public, null);
  const deviceGroups = await service.deviceListGroups({ id: 'dev-a' });
  assert.equal(deviceGroups.payload.publicEnabled, false);
  assert.equal(deviceGroups.payload.public, null);
  assert.equal(await service.getPublicEnabled(), false);

  // DMs continue while Public is off.
  const dm = await service.createMessage({ type: 'dm', peer: 'dev-b' },
    as('dev-a'), { kind: 'text', text: 'dm still works' });
  assert.equal(dm.status, 200);
  const dmList = await service.listMessages(
    { type: 'dm', peer: 'dev-a' }, as('dev-b'));
  assert.equal(dmList.payload.messages.at(-1).text, 'dm still works');
  assert.equal((await service.listDms(ADMIN)).payload.publicEnabled, false);
  assert.equal((await service.authorizeCallRoom(
    { type: 'dm', peer: 'dev-b' }, as('dev-a'))).ok, true);

  // Total unread = group + DM only (Public's 3 excluded).
  const unreadB2 = await service.unreadSummary(as('dev-b'));
  assert.equal(unreadB2.payload.public, 0);
  assert.equal(unreadB2.payload.total, 2);

  // Turn back on: room, history, unread and calls return.
  const on = await service.adminSetPublicEnabled({ publicEnabled: true });
  assert.equal(on.payload.publicEnabled, true);
  assert.equal(events.filter((e) => e.kind === 'public_room_updated')
    .at(-1).publicEnabled, true);
  const room1 = await service.getPublic(as('dev-b'));
  assert.equal(room1.payload.publicEnabled, true);
  assert.equal(room1.payload.public.memberCount, 2);
  // Directory/list payloads carry the room + flag, so clients
  // need no extra Public status request.
  const adminGroupsOn = await service.adminListGroups();
  assert.equal(adminGroupsOn.payload.publicEnabled, true);
  assert.equal(adminGroupsOn.payload.public.type, 'public');
  assert.equal(adminGroupsOn.payload.public.memberCount, 2);
  const deviceGroupsOn = await service.deviceListGroups({ id: 'dev-a' });
  assert.equal(deviceGroupsOn.payload.publicEnabled, true);
  assert.equal(deviceGroupsOn.payload.public.type, 'public');
  assert.equal(await service.getPublicEnabled(), true);
  const list1 = await service.listMessages(PUBLIC, as('dev-b'));
  assert.equal(list1.payload.messages.length, 3);
  assert.equal(list1.payload.publicEnabled, true);
  assert.equal((await service.unreadSummary(as('dev-b'))).payload.public, 3);
  assert.equal((await service.authorizeCallRoom(PUBLIC, as('dev-b'))).ok, true);
  assert.equal((await service.createMessage(PUBLIC, as('dev-b'),
    { kind: 'text', text: 'back again' })).status, 200);
});

test('Public toggle persists across restart (warm cache from fake settings collection)', async () => {
  const { service, collections, seed } = makeWorld();
  await seed('dev-a', 'A');
  await service.adminSetPublicEnabled({ publicEnabled: false });
  assert.equal(await service.flushPersistence(), true);
  assert.equal(
    collections.device_chat_settings.docs.get('public-room').publicEnabled,
    false);

  // Simulated redeploy: fresh service over the same collections.
  const restarted = createDeviceGroupService({
    collections, env: { SESSION_SECRET: 'public-toggle-test-secret' },
  });
  const warm = await restarted.warmCache();
  assert.equal(warm.ok, true);
  assert.equal(warm.counts.device_chat_settings, 1);
  assert.equal((await restarted.getChatSettings()).payload.publicEnabled, false);
  const room = await restarted.getPublic(ADMIN);
  assert.equal(room.payload.publicEnabled, false);
  assert.equal(room.payload.public, null);
  assert.equal((await restarted.authorizeCallRoom(PUBLIC, ADMIN)).code,
    'public_disabled');
  assert.equal((await restarted.createMessage(PUBLIC, ADMIN,
    { kind: 'text', text: 'no' })).payload.code, 'public_disabled');

  // Turning on in the restarted service updates the same doc
  // (update path, not a second insert) and survives another restart.
  await restarted.adminSetPublicEnabled(true);
  assert.equal(await restarted.flushPersistence(), true);
  assert.equal(collections.device_chat_settings.docs.size, 1);
  assert.equal(
    collections.device_chat_settings.docs.get('public-room').publicEnabled,
    true);
  const restarted2 = createDeviceGroupService({
    collections, env: { SESSION_SECRET: 'public-toggle-test-secret' },
  });
  await restarted2.warmCache();
  assert.equal((await restarted2.getChatSettings()).payload.publicEnabled, true);
  assert.equal((await restarted2.getPublic(ADMIN)).payload.public.memberCount, 1);
});

// ---- Socket: broadcast to Admin + active devices, Public call ends ----

function wsClient(port) {
  return new Promise((resolve, reject) => {
    const key = crypto.randomBytes(16).toString('base64');
    const socket = net.connect(port, '127.0.0.1');
    const parser = new WsFrameParser({ requireMask: false, maxPayload: 1 << 20 });
    const client = {
      socket, messages: [],
      send(obj) {
        socket.write(encodeWsFrame(JSON.stringify(obj), { opcode: 1, mask: true }));
      },
      close() { try { socket.destroy(); } catch { /* ignore */ } },
      async waitFor(pred, label = 'message', timeoutMs = 3000) {
        const started = Date.now();
        for (;;) {
          const found = client.messages.find(pred);
          if (found) return found;
          if (Date.now() - started > timeoutMs) {
            throw new Error(`timeout waiting for ${label}; got ${JSON.stringify(client.messages)}`);
          }
          await tick(10);
        }
      },
    };
    let buffer = Buffer.alloc(0);
    let upgraded = false;
    socket.on('connect', () => {
      socket.write([
        'GET /api/device/socket HTTP/1.1', 'Host: 127.0.0.1',
        'Upgrade: websocket', 'Connection: Upgrade',
        `Sec-WebSocket-Key: ${key}`, 'Sec-WebSocket-Version: 13',
        'Origin: https://atikhasan169.github.io', '', '',
      ].join('\r\n'));
    });
    socket.on('data', (chunk) => {
      if (!upgraded) {
        buffer = Buffer.concat([buffer, chunk]);
        const split = buffer.indexOf('\r\n\r\n');
        if (split < 0) return;
        upgraded = true;
        const rest = buffer.subarray(split + 4);
        buffer = Buffer.alloc(0);
        resolve(client);
        if (rest.length) socket.emit('data', rest);
        return;
      }
      for (const ev of parser.push(chunk)) {
        if (ev.type === 'message') client.messages.push(JSON.parse(ev.data));
        else if (ev.type === 'ping') {
          socket.write(encodeWsFrame(ev.data, { opcode: 10, mask: true }));
        }
      }
    });
    socket.on('error', reject);
  });
}

test('socket: public_room_updated broadcast, Public call ended + join blocked while off', async () => {
  const deviceCollection = new FakeCollection();
  let hub;
  const devices = createDeviceService({
    collection: deviceCollection,
    env: { SESSION_SECRET: 'public-toggle-test-secret' },
    onDeviceChange: (evt) => { if (hub) hub.handleDeviceChange(evt); },
    isDeviceSocketOnline: (id, lastSeenAt) => (hub ? hub.isOnline(id, lastSeenAt) : null),
  });
  const chat = createDeviceGroupService({
    collections: {
      device_groups: new FakeCollection(),
      device_voice_messages: new FakeCollection(),
      bookmarklet_devices: deviceCollection,
      device_chat_settings: new FakeCollection(),
    },
    env: { SESSION_SECRET: 'public-toggle-test-secret' },
    onEvent: (evt) => { if (hub) hub.handleGroupEvent(evt); },
    isDeviceOnline: (id, lastSeenAt) => (hub ? hub.isOnline(id, lastSeenAt) : null),
  });
  hub = createDeviceSocketHub({
    validateDeviceToken: (token) => devices.validateTokenForSocket(token),
    validateAdminToken: (token) => token === 'admin-session-token',
    authorizeCallRoom: (ref, actor) => chat.authorizeCallRoom(ref, actor),
    getPublicEnabled: () => chat.getPublicEnabled(),
    iceServers: () => [{ urls: 'stun:stun.example.test:19302' }],
    authTimeoutMs: 2000,
    pingIntervalMs: 60_000,
  });
  const server = http.createServer((req, res) => { res.writeHead(404); res.end(); });
  server.on('upgrade', (req, socket, head) => hub.handleUpgrade(req, socket, head));
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const port = server.address().port;
  const clients = [];
  try {
    const created = await devices.adminCreate({ name: 'A tablet' });
    const activated = await devices.activate(
      { key: created.payload.key, installationId: 'install-a' },
      { ip: '10.0.0.1' });
    async function connect(auth) {
      const client = await wsClient(port);
      clients.push(client);
      client.send({ type: 'auth', ...auth });
      client.authOk = await client.waitFor(
        (m) => m.type === 'auth_ok', 'auth_ok');
      return client;
    }
    const clientA = await connect({ role: 'device', token: activated.payload.token });
    const clientAdmin = await connect({ role: 'admin', token: 'admin-session-token' });
    // auth_ok carries publicEnabled for device + Admin: no extra
    // status request to hide/show Public.
    assert.equal(clientA.authOk.publicEnabled, true);
    assert.equal(clientAdmin.authOk.publicEnabled, true);

    // Live Public call: Admin + device in it.
    clientAdmin.send({ type: 'call_join', conversationType: 'public' });
    await clientAdmin.waitFor(
      (m) => m.type === 'call_joined' && m.roomType === 'public', 'admin public');
    clientA.send({ type: 'call_join', conversationType: 'public' });
    await clientA.waitFor(
      (m) => m.type === 'call_joined' && m.roomType === 'public', 'A public');
    assert.equal(hub.getCallStateForRoom({ type: 'public' }).active, true);

    // Turn off: both get public_room_updated, the call ends.
    await chat.adminSetPublicEnabled({ publicEnabled: false });
    for (const client of [clientA, clientAdmin]) {
      const msg = await client.waitFor(
        (m) => m.type === 'public_room_updated', 'public_room_updated off');
      assert.equal(msg.publicEnabled, false);
      assert.equal(msg.enabled, false);
      await client.waitFor(
        (m) => (m.type === 'call_ended' || m.type === 'call_error')
          && m.roomType === 'public', 'public call ended');
    }
    assert.equal(hub.getCallStateForRoom({ type: 'public' }).active, false);

    // Reconnecting while off: auth_ok says publicEnabled false
    // for both roles, so Public hides from the first payload.
    const clientAOff = await connect(
      { role: 'device', token: activated.payload.token });
    const clientAdminOff = await connect(
      { role: 'admin', token: 'admin-session-token' });
    assert.equal(clientAOff.authOk.publicEnabled, false);
    assert.equal(clientAdminOff.authOk.publicEnabled, false);
    clientAOff.close();
    clientAdminOff.close();

    // Joining Public while off is refused with public_disabled.
    clientA.messages.length = 0;
    clientA.send({ type: 'call_join', conversationType: 'public' });
    const denied = await clientA.waitFor(
      (m) => m.type === 'call_error', 'public join denied');
    assert.equal(denied.code, 'public_disabled');

    // Turn back on: broadcast reaches both, join works again.
    clientA.messages.length = 0;
    clientAdmin.messages.length = 0;
    await chat.adminSetPublicEnabled({ publicEnabled: true });
    for (const client of [clientA, clientAdmin]) {
      const msg = await client.waitFor(
        (m) => m.type === 'public_room_updated', 'public_room_updated on');
      assert.equal(msg.publicEnabled, true);
      assert.equal(msg.enabled, true);
    }
    clientA.send({ type: 'call_join', conversationType: 'public' });
    await clientA.waitFor(
      (m) => m.type === 'call_joined' && m.roomType === 'public', 'A public again');
    clientA.send({ type: 'call_leave', conversationType: 'public' });
  } finally {
    for (const client of clients) client.close();
    hub.closeAll();
    await new Promise((r) => server.close(r));
  }
});

test('Admin settings endpoint + UI switch are wired (source contract)', () => {
  const root = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
  const server = fs.readFileSync(path.join(root, 'server.mjs'), 'utf8');
  assert.match(server, /pathname === '\/api\/admin\/chat\/settings'/);
  assert.match(server, /method === 'GET' \|\| method === 'PATCH'/);
  assert.match(server, /chatSettingsGet\(\)/);
  assert.match(server, /chatPublicSetEnabled\(body\)/);
  assert.ok(server.includes("'/api/admin/chat/settings',"),
    'knownPaths keeps settings (405 on wrong method)');
  const card = fs.readFileSync(
    path.join(root, 'ui', 'src', 'components', 'DeviceGroupsAdminCard.tsx'),
    'utf8');
  assert.match(card, /role="switch"/);
  assert.match(card, /Public room/);
  assert.match(card, /aria-checked=\{publicEnabled\}/);
  assert.match(card, /\/api\/admin\/chat\/settings/);
  assert.match(card, /public_room_updated/);
  assert.match(card, /\{publicEnabled && \(/);
  assert.match(card, /tab === 'public' && publicEnabled/);
  // No extra Public status request on load: only the toggle
  // PATCH hits settings, and /api/admin/public is never called
  // (directory payloads + auth_ok carry publicEnabled/room).
  assert.equal((card.match(/\/api\/admin\/chat\/settings/g) || []).length, 1);
  assert.match(card, /\/api\/admin\/chat\/settings', \{\s+method: 'PATCH'/);
  assert.ok(!card.includes("request('/api/admin/public'"));
  assert.match(card, /groupsRes\.body\.publicEnabled/);
  assert.match(card, /groupsRes\.body\.public as PublicRoom/);
  assert.match(card, /message\.publicEnabled/);
  assert.match(card, /applyPublicEnabled\(message\.publicEnabled\)/);
  // Hidden until known on: no Public flash when turned off.
  assert.match(card, /useState\(false\);\s+const \[publicEnabledKnown/);
  // Server: auth_ok provider + devices directory decoration.
  assert.match(server, /getPublicEnabled: \(\) => chatPublicEnabled\(\)/);
  assert.match(server, /publicEnabled, enabled: publicEnabled/);
  // Comfortable Admin composer: auto-growing textarea, not a
  // single-line input squeezed beside the Send button.
  assert.match(card, /<textarea/);
  assert.match(card, /rows=\{2\}/);
  assert.match(card, /min-h-\[64px\]/);
  assert.match(card, /composerRef/);
  assert.match(card, /el\.style\.height/);
  assert.match(card, /flex-1 resize-none/);
});
