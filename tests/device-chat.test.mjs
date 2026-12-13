// Unified device chat: group text, DMs (party-only), Public room,
// unread/read/played, encrypted text, call invite auto-accept.
import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import net from 'node:net';
import crypto from 'node:crypto';
import {
  createDeviceGroupService, dmConversationId, sanitizeChatText,
} from '../src/device-groups.mjs';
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

const tick = (ms = 30) => new Promise((r) => setTimeout(r, ms));
const AUDIO_B64 = Buffer.from('fake-opus-audio').toString('base64');
const ADMIN = { kind: 'admin' };
const as = (id) => ({ kind: 'device', deviceId: id });

function makeWorld() {
  const collections = {
    device_groups: new FakeCollection(),
    device_voice_messages: new FakeCollection(),
    bookmarklet_devices: new FakeCollection(),
  };
  const events = [];
  const service = createDeviceGroupService({
    collections,
    env: { SESSION_SECRET: 'chat-test-secret' },
    onEvent: (evt) => events.push(evt),
  });
  const seed = (id, name, patch = {}) => collections.bookmarklet_devices.insertOne({
    _id: id, name, status: 'active', expiresAt: null,
    lastSeenAt: new Date().toISOString(), ...patch,
  });
  return { collections, service, events, seed };
}

test('group text: encrypted at rest, unread/read, voice played', async () => {
  const { service, collections, seed, events } = makeWorld();
  await seed('dev-a', 'A'); await seed('dev-b', 'B'); await seed('dev-c', 'C');
  const { payload } = await service.adminCreateGroup({
    name: 'Team', memberDeviceIds: ['dev-a', 'dev-b'],
  });
  const ref = { type: 'group', id: payload.group.id };

  assert.equal(sanitizeChatText('  hi  '), 'hi');
  assert.equal(sanitizeChatText('x'.repeat(2001)), null);
  assert.equal((await service.createMessage(ref, as('dev-c'),
    { kind: 'text', text: 'outsider' })).status, 404);
  assert.equal((await service.createMessage(ref, as('dev-a'),
    { kind: 'text', text: '   ' })).status, 400);

  const sent = await service.createMessage(ref, as('dev-a'),
    { kind: 'text', text: 'secret hello' });
  assert.equal(sent.status, 200);
  assert.equal(sent.payload.message.text, 'secret hello');
  assert.equal(sent.payload.message.kind, 'text');
  const stored = [...collections.device_voice_messages.docs.values()][0];
  assert.ok(!JSON.stringify(stored).includes('secret hello'));

  // Unread for B + Admin, not sender; list carries decrypted text.
  assert.equal((await service.unreadSummary(as('dev-b'))).payload.total, 1);
  assert.equal((await service.unreadSummary(ADMIN)).payload.total, 1);
  assert.equal((await service.unreadSummary(as('dev-a'))).payload.total, 0);
  const list = await service.listMessages(ref, as('dev-b'));
  assert.equal(list.payload.messages[0].text, 'secret hello');
  assert.equal(list.payload.messages[0].read, false);
  assert.equal(list.payload.unreadCount, 1);

  const read = await service.markRead(ref, as('dev-b'), {});
  assert.deepEqual(read.payload.readMessageIds, [sent.payload.message.id]);
  assert.equal(read.payload.unreadCount, 0);
  assert.ok(events.some((e) => e.kind === 'chat_messages_read'
    && e.notifyAdmin === true));

  // Voice in same conversation; played marks played + read.
  const voice = await service.createMessage(ref, ADMIN, {
    kind: 'voice', mimeType: 'audio/webm', durationMs: 1500,
    audioBase64: AUDIO_B64, replyToId: sent.payload.message.id,
  });
  assert.equal(voice.status, 200);
  assert.equal((await service.unreadSummary(as('dev-a'))).payload.total, 1);
  const played = await service.markPlayed(ref, voice.payload.message.id, as('dev-a'));
  assert.equal(played.payload.message.played, true);
  assert.equal(played.payload.message.read, true);
  assert.equal((await service.unreadSummary(as('dev-a'))).payload.total, 0);
  const audio = await service.getMessageAudio(ref, voice.payload.message.id, as('dev-b'));
  assert.equal(audio.status, 200);

  // Unified list order + legacy voice-only list still works.
  const all = await service.listMessages(ref, ADMIN);
  assert.deepEqual(all.payload.messages.map((m) => m.kind), ['text', 'voice']);
  const legacy = await service.listVoiceMessages(ref.id, ADMIN);
  assert.equal(legacy.payload.messages.length, 1);
});

test('DMs: device-device private from Admin, Admin-device works', async () => {
  const { service, seed, events } = makeWorld();
  await seed('dev-a', 'A'); await seed('dev-b', 'B'); await seed('dev-c', 'C');

  const dmAB = { type: 'dm', peer: 'dev-b' };
  const sent = await service.createMessage(dmAB, as('dev-a'),
    { kind: 'text', text: 'private ab' });
  assert.equal(sent.status, 200);
  assert.equal(sent.payload.message.conversationId,
    dmConversationId('device:dev-a', 'device:dev-b'));
  // Socket event must not notify Admin.
  const evt = events.find((e) => e.kind === 'chat_message_created');
  assert.equal(evt.notifyAdmin, false);
  assert.deepEqual(evt.recipientDeviceIds.sort(), ['dev-a', 'dev-b']);

  // B reads it; C and Admin (non-parties) cannot.
  const forB = await service.listMessages({ type: 'dm', peer: 'dev-a' }, as('dev-b'));
  assert.equal(forB.payload.messages[0].text, 'private ab');
  assert.equal((await service.listMessages(
    { type: 'dm', conversationId: sent.payload.message.conversationId }, ADMIN)).status, 404);
  assert.equal((await service.listMessages(
    { type: 'dm', conversationId: sent.payload.message.conversationId }, as('dev-c'))).status, 404);
  assert.equal((await service.deleteMessage(
    { type: 'dm', conversationId: sent.payload.message.conversationId },
    sent.payload.message.id, ADMIN)).status, 404);
  assert.equal((await service.authorizeCallRoom(
    { type: 'dm', conversationId: sent.payload.message.conversationId }, ADMIN)).ok, false);
  assert.equal((await service.authorizeCallRoom(
    { type: 'dm', peer: 'dev-b' }, as('dev-a'))).ok, true);

  // Admin DM list contains no A-B conversation content/unread.
  const adminDms = await service.listDms(ADMIN);
  assert.ok(adminDms.payload.conversations.every((c) => c.unreadCount === 0
    && c.lastMessage === null));
  assert.equal((await service.unreadSummary(ADMIN)).payload.total, 0);
  assert.equal((await service.unreadSummary(as('dev-b'))).payload.dm['dev-a'], 1);

  // Admin <-> device DM + voice.
  const toA = await service.createMessage({ type: 'dm', peer: 'dev-a' }, ADMIN,
    { kind: 'text', text: 'from admin' });
  assert.equal(toA.status, 200);
  const aList = await service.listMessages({ type: 'dm', peer: 'admin' }, as('dev-a'));
  assert.equal(aList.payload.messages[0].text, 'from admin');
  const voice = await service.createMessage({ type: 'dm', peer: 'admin' }, as('dev-a'), {
    kind: 'voice', mimeType: 'audio/ogg', durationMs: 900, audioBase64: AUDIO_B64,
  });
  assert.equal(voice.status, 200);
  assert.equal((await service.getMessageAudio(
    { type: 'dm', peer: 'dev-a' }, voice.payload.message.id, ADMIN)).status, 200);
  // Self-DM and unknown peer rejected.
  assert.equal((await service.createMessage({ type: 'dm', peer: 'dev-a' },
    as('dev-a'), { kind: 'text', text: 'me' })).status, 404);
  assert.equal((await service.createMessage({ type: 'dm', peer: 'nope' },
    as('dev-a'), { kind: 'text', text: 'x' })).status, 404);
});

test('Public room: active devices + Admin only, Admin deletes', async () => {
  const { service, seed } = makeWorld();
  await seed('dev-a', 'A');
  await seed('dev-off', 'Off', { status: 'off' });
  await seed('dev-exp', 'Exp', { expiresAt: new Date(Date.now() - 1000).toISOString() });
  const ref = { type: 'public' };

  const room = await service.getPublic(as('dev-a'));
  assert.equal(room.payload.public.memberCount, 1);
  assert.equal(room.payload.public.members[0].id, 'dev-a');
  assert.equal((await service.getPublic(as('dev-off'))).status, 403);
  assert.equal((await service.createMessage(ref, as('dev-exp'),
    { kind: 'text', text: 'no' })).status, 403);
  assert.equal((await service.authorizeCallRoom(ref, as('dev-off'))).ok, false);
  assert.equal((await service.authorizeCallRoom(ref, as('dev-a'))).ok, true);
  assert.equal((await service.authorizeCallRoom(ref, ADMIN)).ok, true);

  const sent = await service.createMessage(ref, as('dev-a'),
    { kind: 'text', text: 'hello public' });
  assert.equal(sent.status, 200);
  const voice = await service.createMessage(ref, ADMIN, {
    kind: 'voice', mimeType: 'audio/webm', durationMs: 800, audioBase64: AUDIO_B64,
  });
  assert.equal(voice.status, 200);
  assert.equal((await service.unreadSummary(as('dev-a'))).payload.public, 1);
  // Admin can delete a device message in Public; device cannot
  // delete Admin's.
  assert.equal((await service.deleteMessage(ref, voice.payload.message.id,
    as('dev-a'))).status, 403);
  assert.equal((await service.deleteMessage(ref, sent.payload.message.id,
    ADMIN)).status, 200);
  const list = await service.listMessages(ref, ADMIN);
  assert.equal(list.payload.messages.length, 1);
});

// ---- Socket: call_invite auto-accept + DM chat fan-out privacy ---------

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

test('socket: DM call invite to party only, Public invite, chat privacy', async () => {
  const deviceCollection = new FakeCollection();
  let hub;
  const devices = createDeviceService({
    collection: deviceCollection,
    env: { SESSION_SECRET: 'chat-test-secret' },
    onDeviceChange: (evt) => { if (hub) hub.handleDeviceChange(evt); },
    isDeviceSocketOnline: (id, lastSeenAt) => (hub ? hub.isOnline(id, lastSeenAt) : null),
  });
  const chat = createDeviceGroupService({
    collections: {
      device_groups: new FakeCollection(),
      device_voice_messages: new FakeCollection(),
      bookmarklet_devices: deviceCollection,
    },
    env: { SESSION_SECRET: 'chat-test-secret' },
    onEvent: (evt) => { if (hub) hub.handleGroupEvent(evt); },
    isDeviceOnline: (id, lastSeenAt) => (hub ? hub.isOnline(id, lastSeenAt) : null),
  });
  hub = createDeviceSocketHub({
    validateDeviceToken: (token) => devices.validateTokenForSocket(token),
    validateAdminToken: (token) => token === 'admin-session-token',
    authorizeCallRoom: (ref, actor) => chat.authorizeCallRoom(ref, actor),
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
    async function makeDevice(name) {
      const created = await devices.adminCreate({ name });
      const activated = await devices.activate(
        { key: created.payload.key, installationId: `install-${name}` },
        { ip: '10.0.0.1' });
      return { id: created.payload.device.id, token: activated.payload.token, name };
    }
    const a = await makeDevice('A tablet');
    const b = await makeDevice('B phone');
    const c = await makeDevice('C phone');
    async function connect(auth) {
      const client = await wsClient(port);
      clients.push(client);
      client.send({ type: 'auth', ...auth });
      await client.waitFor((m) => m.type === 'auth_ok', 'auth_ok');
      return client;
    }
    const clientA = await connect({ role: 'device', token: a.token });
    const clientB = await connect({ role: 'device', token: b.token });
    const clientC = await connect({ role: 'device', token: c.token });
    const clientAdmin = await connect({ role: 'admin', token: 'admin-session-token' });

    // Device-device DM text: B gets it, Admin and C do not.
    await chat.createMessage({ type: 'dm', peer: b.id },
      { kind: 'device', deviceId: a.id }, { kind: 'text', text: 'dm secret' });
    const dmAtB = await clientB.waitFor(
      (m) => m.type === 'chat_message_created', 'dm at B');
    assert.equal(dmAtB.message.text, 'dm secret');
    assert.equal(dmAtB.conversationType, 'dm');
    await tick(80);
    assert.ok(!clientAdmin.messages.some((m) => m.type === 'chat_message_created'));
    assert.ok(!clientC.messages.some((m) => m.type === 'chat_message_created'));

    // A starts a DM call with B: invite (autoAccept) to B only.
    clientA.send({ type: 'call_join', conversationType: 'dm', peer: b.id });
    const joinedA = await clientA.waitFor((m) => m.type === 'call_joined', 'A joined dm');
    assert.equal(joinedA.roomType, 'dm');
    assert.ok(joinedA.sessionId);
    const inviteB = await clientB.waitFor((m) => m.type === 'call_invite', 'invite B');
    assert.equal(inviteB.autoAccept, true);
    assert.equal(inviteB.roomType, 'dm');
    assert.equal(inviteB.sessionId, joinedA.sessionId);
    assert.equal(inviteB.caller.deviceId, a.id);
    assert.equal(inviteB.conversationId, joinedA.conversationId);
    await tick(80);
    assert.ok(!clientAdmin.messages.some((m) => m.type === 'call_invite'));
    assert.ok(!clientC.messages.some((m) => m.type === 'call_invite'));

    // B auto-joins (simulated client auto-accept), signals A, leaves.
    clientB.send({
      type: 'call_join', conversationType: 'dm',
      conversationId: inviteB.conversationId,
    });
    const joinedB = await clientB.waitFor((m) => m.type === 'call_joined', 'B joined');
    assert.equal(joinedB.participants.length, 2);
    assert.equal(joinedB.sessionId, joinedA.sessionId);
    clientB.send({ type: 'call_leave', conversationType: 'dm', conversationId: inviteB.conversationId });
    await clientA.waitFor((m) => m.type === 'call_participant_left', 'B left at A');
    clientA.send({ type: 'call_leave', conversationType: 'dm', conversationId: inviteB.conversationId });
    await clientB.waitFor((m) => m.type === 'call_ended', 'dm call ended');

    // Public call: invite to all other active devices + Admin.
    clientAdmin.send({ type: 'call_join', conversationType: 'public' });
    const joinedAdmin = await clientAdmin.waitFor(
      (m) => m.type === 'call_joined' && m.roomType === 'public', 'admin public');
    assert.equal(joinedAdmin.name, 'Public');
    for (const client of [clientA, clientB, clientC]) {
      const invite = await client.waitFor(
        (m) => m.type === 'call_invite' && m.roomType === 'public', 'public invite');
      assert.equal(invite.autoAccept, true);
      assert.equal(invite.caller.kind, 'admin');
      assert.equal(invite.sessionId, joinedAdmin.sessionId);
    }
    assert.equal(hub.getCallStateForRoom({ type: 'public' }).active, true);
    clientAdmin.send({ type: 'call_leave', conversationType: 'public' });
    await clientA.waitFor(
      (m) => m.type === 'call_ended' && m.roomType === 'public', 'public ended');
  } finally {
    for (const client of clients) client.close();
    hub.closeAll();
    await new Promise((r) => server.close(r));
  }
});
