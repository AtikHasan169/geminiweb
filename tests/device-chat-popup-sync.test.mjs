// Offline -> online missed-message sync + live popup fan-out:
// unreadSummary latest[] (privacy, Public-off, own/read excluded,
// preview fields), kind-alias socket events reaching Admin +
// devices (never device-device DMs), Admin UI sync wiring, and
// read-path perf invariants (light scans, reads off write queue).
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import crypto from 'node:crypto';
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
  async insertOne(doc) { this.docs.set(doc._id, structuredClone(doc)); return { insertedId: doc._id }; }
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

const ADMIN = { kind: 'admin' };
const as = (id) => ({ kind: 'device', deviceId: id });
const tick = (ms = 60) => new Promise((r) => setTimeout(r, ms));
const PNG = Buffer.concat([
  Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
  Buffer.from('fake-png-payload'),
]);
const pngBody = () => ({
  kind: 'attachment', fileName: 'photo.png', mimeType: 'image/png',
  size: PNG.length, dataBase64: PNG.toString('base64'),
});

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
    env: { SESSION_SECRET: 'popup-sync-secret' },
    onEvent: (evt) => events.push(evt),
  });
  const seed = (id, name) => collections.bookmarklet_devices.insertOne({
    _id: id, name, status: 'active', expiresAt: null,
    lastSeenAt: new Date().toISOString(),
  });
  return { collections, service, events, seed };
}

test('unread latest: missed per conversation, privacy + Public-off + own/read', async () => {
  const { service, seed, events } = makeWorld();
  await seed('dev-a', 'A'); await seed('dev-b', 'B');
  const { payload } = await service.adminCreateGroup({
    name: 'Team', memberDeviceIds: ['dev-a', 'dev-b'],
  });
  const group = { type: 'group', id: payload.group.id };

  await service.createMessage(group, as('dev-a'), { kind: 'text', text: 'group one' });
  const groupLatest = await service.createMessage(group, as('dev-a'),
    { kind: 'text', text: 'group latest' });
  await service.createMessage({ type: 'public' }, as('dev-b'),
    { kind: 'text', text: 'public hi' });
  await service.createMessage({ type: 'dm', peer: 'admin' }, as('dev-a'),
    { kind: 'text', text: 'dm to admin' });
  // Device-device DM: Admin must never see it in counts or latest.
  await service.createMessage({ type: 'dm', peer: 'dev-b' }, as('dev-a'),
    { kind: 'text', text: 'private ab' });
  // Own message: never unread/latest for Admin.
  await service.createMessage(group, ADMIN, { kind: 'text', text: 'admin own' });

  const unread = await service.unreadSummary(ADMIN);
  assert.equal(unread.payload.total, 4);
  assert.equal(unread.payload.latest.length, 3);
  const byType = Object.fromEntries(
    unread.payload.latest.map((m) => [m.conversationType, m]));
  assert.equal(byType.group.id, groupLatest.payload.message.id);
  assert.equal(byType.group.conversationName, 'Team');
  assert.equal(byType.group.preview, 'group latest');
  assert.equal(byType.group.sender.name, 'A');
  assert.equal(byType.group.mine, false);
  assert.equal(byType.group.read, false);
  assert.equal(byType.public.conversationName, 'Public');
  assert.equal(byType.dm.conversationName, 'A');
  assert.ok(!JSON.stringify(unread.payload.latest).includes('private ab'));
  assert.ok(!JSON.stringify(unread.payload.latest).includes('admin own'));
  assert.ok(!('readBy' in byType.group) && !('latitude' in byType.group));
  assert.equal(unread.payload.latestMessage.id, unread.payload.latest[0].id);

  // Broadcast carries preview fields + kind alias for attachment.
  const loc = await service.createMessage(group, as('dev-a'), {
    kind: 'location', latitude: 23.8, longitude: 90.4, accuracy: 10,
    capturedAt: new Date().toISOString(),
  });
  assert.equal(loc.status, 200);
  const created = events.filter((e) => e.kind === 'chat_message_created').at(-1);
  assert.equal(created.message.preview, 'Shared location');
  assert.equal(created.message.conversationName, 'Team');
  assert.equal(created.message.sender.name, 'A');
  assert.ok(events.some((e) => e.kind === 'location_message_created'
    && e.message.id === loc.payload.message.id && e.notifyAdmin === true));
  // Location latest carries no coordinates.
  const unread2 = await service.unreadSummary(ADMIN);
  const locLatest = unread2.payload.latest.find((m) => m.kind === 'location');
  assert.equal(locLatest.preview, 'Shared location');
  assert.ok(!JSON.stringify(locLatest).includes('23.8'));

  // Read conversation drops out of latest; Public off excludes it.
  await service.markRead(group, ADMIN, {});
  await service.adminSetPublicEnabled(false);
  const unread3 = await service.unreadSummary(ADMIN);
  assert.equal(unread3.payload.public, 0);
  assert.deepEqual(unread3.payload.latest.map((m) => m.conversationType), ['dm']);
  assert.equal(unread3.payload.total, 1);
});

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
          if (Date.now() - started > timeoutMs) throw new Error(`timeout: ${label}`);
          await tick(10);
        }
      },
    };
    let upgraded = false;
    let buffer = Buffer.alloc(0);
    socket.on('connect', () => {
      socket.write([
        'GET /api/device/socket HTTP/1.1',
        `Host: 127.0.0.1:${port}`,
        'Upgrade: websocket', 'Connection: Upgrade',
        `Sec-WebSocket-Key: ${key}`, 'Sec-WebSocket-Version: 13',
        'Origin: http://127.0.0.1', '', '',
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

test('socket live popup: chat + attachment alias reach Admin/devices, DM privacy', async () => {
  const deviceCollection = new FakeCollection();
  let hub;
  const devices = createDeviceService({
    collection: deviceCollection,
    env: { SESSION_SECRET: 'popup-sync-secret' },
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
    env: { SESSION_SECRET: 'popup-sync-secret' },
    onEvent: (evt) => { if (hub) hub.handleGroupEvent(evt); },
    isDeviceOnline: (id, lastSeenAt) => (hub ? hub.isOnline(id, lastSeenAt) : null),
  });
  hub = createDeviceSocketHub({
    validateDeviceToken: (token) => devices.validateTokenForSocket(token),
    validateAdminToken: (token) => token === 'admin-session-token',
    authorizeCallRoom: (ref, actor) => chat.authorizeCallRoom(ref, actor),
    iceServers: () => [],
    authTimeoutMs: 2000,
    pingIntervalMs: 60_000,
  });
  const server = http.createServer((req, res) => { res.writeHead(404); res.end(); });
  server.on('upgrade', (req, socket, head) => hub.handleUpgrade(req, socket, head));
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const port = server.address().port;
  const clients = [];
  try {
    async function makeDevice(name) {
      const created = await devices.adminCreate({ name });
      const activated = await devices.activate(
        { key: created.payload.key, installationId: `install-${name}` },
        { ip: '10.0.0.1' });
      return { id: created.payload.device.id, token: activated.payload.token, name };
    }
    const a = await makeDevice('A tablet');
    const b = await makeDevice('B phone');
    async function connect(auth) {
      const client = await wsClient(port);
      clients.push(client);
      client.send({ type: 'auth', ...auth });
      await client.waitFor((m) => m.type === 'auth_ok', 'auth_ok');
      return client;
    }
    const clientA = await connect({ role: 'device', token: a.token });
    const clientB = await connect({ role: 'device', token: b.token });
    const clientAdmin = await connect({ role: 'admin', token: 'admin-session-token' });
    const { payload } = await chat.adminCreateGroup({
      name: 'Team', memberDeviceIds: [a.id, b.id],
    });
    const group = { type: 'group', id: payload.group.id };

    // Group text from A: Admin + B get chat_message_created with
    // preview/sender/conversation fields (popup data).
    await chat.createMessage(group, as(a.id), { kind: 'text', text: 'hello admin' });
    for (const client of [clientAdmin, clientB]) {
      const evt = await client.waitFor(
        (m) => m.type === 'chat_message_created', 'group text');
      assert.equal(evt.message.text, 'hello admin');
      assert.equal(evt.message.preview, 'hello admin');
      assert.equal(evt.preview, 'hello admin');
      assert.equal(evt.message.senderName, 'A tablet');
      assert.equal(evt.message.sender.name, 'A tablet');
      assert.equal(evt.message.conversationName, 'Team');
      assert.equal(evt.conversationName, 'Team');
      assert.equal(evt.message.mine, undefined);
    }

    // Group attachment: both event names, same message id (dedupe).
    const att = await chat.createMessage(group, as(a.id), pngBody());
    const attId = att.payload.message.id;
    const alias = await clientAdmin.waitFor(
      (m) => m.type === 'attachment_message_created', 'attachment alias');
    assert.equal(alias.message.id, attId);
    assert.equal(alias.message.preview, 'Photo: photo.png');
    await clientB.waitFor(
      (m) => m.type === 'attachment_message_created', 'attachment alias B');

    // Device-device DM attachment: B only, Admin gets neither name.
    const before = clientAdmin.messages.length;
    await chat.createMessage({ type: 'dm', peer: b.id }, as(a.id), pngBody());
    await clientB.waitFor(
      (m) => m.type === 'attachment_message_created'
        && m.conversationType === 'dm', 'dm attachment B');
    await tick(80);
    assert.ok(!clientAdmin.messages.slice(before)
      .some((m) => m.type.endsWith('_message_created')));
    void clientA;
  } finally {
    for (const client of clients) client.close();
    hub.closeAll();
    await new Promise((r) => server.close(r));
  }
});

test('Admin UI: sync on every auth, dedupe, portal toasts; perf invariants', () => {
  const root = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
  const card = fs.readFileSync(
    path.join(root, 'ui/src/components/DeviceGroupsAdminCard.tsx'), 'utf8');
  for (const label of [
    'syncMissedPopups', '/api/admin/chat/unread', 'Missed messages',
    'unread message(s) — tap to open latest', 'seenToastIdsRef',
    'createPortal', 'document.body', 'z-[2147483000]',
    'loadAll({ reloadMessages: true })',
    '.then(() => syncMissedPopups())',
  ]) assert.ok(card.includes(label), label);
  assert.ok(!card.includes('unread-sync-${Date.now()}'));
  assert.ok(!card.includes('authedOnce'));
  const groups = fs.readFileSync(path.join(root, 'src/device-groups.mjs'), 'utf8');
  assert.ok(groups.includes('findLight'));
  assert.ok(groups.includes('unreadCountsByConv'));
  assert.ok(!groups.includes('async function unreadSummary(actor) {\n    return enqueue'));
  const server = fs.readFileSync(path.join(root, 'server.mjs'), 'utf8');
  assert.ok(server.includes('max-age=31536000, immutable'));
  assert.ok(!server.includes('const warmed = await Promise.race'));
});
