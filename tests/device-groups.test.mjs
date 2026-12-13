// Device groups + voice messages + group call signaling tests
// (offline, fake Mongo collections, raw net WebSocket client).
import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import net from 'node:net';
import crypto from 'node:crypto';
import {
  createDeviceGroupService, GROUP_LIMITS, decodeVoiceAudioBase64,
  sanitizeVoiceMimeType,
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
const AUDIO = Buffer.from('fake-opus-audio-bytes-for-tests');
const AUDIO_B64 = AUDIO.toString('base64');

function makeWorld(extra = {}) {
  const collections = {
    device_groups: new FakeCollection(),
    device_voice_messages: new FakeCollection(),
    bookmarklet_devices: new FakeCollection(),
  };
  let nowMs = Date.parse('2026-12-14T00:00:00.000Z');
  const events = [];
  const service = createDeviceGroupService({
    collections,
    env: { SESSION_SECRET: 'group-test-secret' },
    now: () => nowMs,
    onEvent: (evt) => events.push(evt),
    ...extra,
  });
  const seedDevice = async (id, name, patch = {}) => {
    await collections.bookmarklet_devices.insertOne({
      _id: id, name, status: 'active', expiresAt: null,
      lastSeenAt: new Date(nowMs).toISOString(), ...patch,
    });
  };
  return {
    collections, service, events, seedDevice,
    advance(ms) { nowMs += ms; },
  };
}

test('voice input sanitizers enforce mime, base64 and size', () => {
  assert.equal(sanitizeVoiceMimeType('audio/webm;codecs=opus'), 'audio/webm');
  assert.equal(sanitizeVoiceMimeType('audio/mp4'), 'audio/mp4');
  assert.equal(sanitizeVoiceMimeType('video/mp4'), null);
  assert.equal(sanitizeVoiceMimeType('text/html'), null);
  assert.deepEqual(decodeVoiceAudioBase64(AUDIO_B64), AUDIO);
  assert.equal(decodeVoiceAudioBase64('not base64!!'), null);
  assert.equal(decodeVoiceAudioBase64(''), null);
  const tooBig = Buffer.alloc(GROUP_LIMITS.voiceMaxBytes + 1, 1).toString('base64');
  assert.equal(decodeVoiceAudioBase64(tooBig), null);
});

test('admin group CRUD, membership and device visibility', async () => {
  const { service, seedDevice, events } = makeWorld();
  await seedDevice('dev-a', 'Rahim tablet');
  await seedDevice('dev-b', 'Karim phone');
  await seedDevice('dev-c', 'Outsider');

  const bad = await service.adminCreateGroup({ name: 'Team', memberDeviceIds: ['nope'] });
  assert.equal(bad.status, 400);
  assert.equal(bad.payload.code, 'unknown_device');

  const created = await service.adminCreateGroup({
    name: '  Field   Team ', memberDeviceIds: ['dev-a', 'dev-a'],
  });
  assert.equal(created.status, 200);
  const group = created.payload.group;
  assert.equal(group.name, 'Field Team');
  assert.deepEqual(group.memberDeviceIds, ['dev-a']);
  assert.equal(group.members[0].name, 'Rahim tablet');
  assert.equal(group.members[0].online, true);

  const added = await service.adminAddMember(group.id, { deviceId: 'dev-b' });
  assert.deepEqual(added.payload.group.memberDeviceIds, ['dev-a', 'dev-b']);

  // Device sees only its own groups; outsider gets a plain 404.
  const mine = await service.deviceListGroups({ id: 'dev-a', name: 'Rahim tablet' });
  assert.equal(mine.payload.groups.length, 1);
  assert.equal(mine.payload.groups[0].isMember, true);
  const none = await service.deviceListGroups({ id: 'dev-c', name: 'Outsider' });
  assert.equal(none.payload.groups.length, 0);
  const denied = await service.getGroup(group.id, { kind: 'device', deviceId: 'dev-c' });
  assert.equal(denied.status, 404);
  const authDenied = await service.authorizeCall(
    group.id, { kind: 'device', deviceId: 'dev-c' });
  assert.equal(authDenied.ok, false);
  const authOk = await service.authorizeCall(
    group.id, { kind: 'device', deviceId: 'dev-b' });
  assert.equal(authOk.ok, true);
  assert.deepEqual(authOk.memberDeviceIds, ['dev-a', 'dev-b']);
  assert.equal((await service.authorizeCall(group.id, { kind: 'admin' })).ok, true);

  const renamed = await service.adminPatchGroup(group.id, { name: 'Team One' });
  assert.equal(renamed.payload.group.name, 'Team One');

  const removed = await service.adminRemoveMember(group.id, 'dev-b');
  assert.deepEqual(removed.payload.group.memberDeviceIds, ['dev-a']);
  const removedEvent = events.filter((e) => e.kind === 'group_updated').at(-1);
  assert.deepEqual(removedEvent.removedDeviceIds, ['dev-b']);

  const deleted = await service.adminDeleteGroup(group.id);
  assert.equal(deleted.status, 200);
  assert.equal((await service.adminListGroups()).payload.groups.length, 0);
  assert.equal(events.at(-1).kind, 'group_deleted');
});

test('voice messages: encrypted at rest, member-only, reply, delete rules', async () => {
  const { service, seedDevice, collections, events } = makeWorld();
  await seedDevice('dev-a', 'Rahim tablet');
  await seedDevice('dev-b', 'Karim phone');
  await seedDevice('dev-c', 'Outsider');
  const { payload } = await service.adminCreateGroup({
    name: 'Team', memberDeviceIds: ['dev-a', 'dev-b'],
  });
  const groupId = payload.group.id;
  const asA = { kind: 'device', deviceId: 'dev-a', deviceName: 'Rahim tablet' };
  const asB = { kind: 'device', deviceId: 'dev-b', deviceName: 'Karim phone' };
  const asC = { kind: 'device', deviceId: 'dev-c', deviceName: 'Outsider' };
  const body = { mimeType: 'audio/webm;codecs=opus', durationMs: 4200, audioBase64: AUDIO_B64 };

  // Validation + non-member rejection (404, no existence leak).
  assert.equal((await service.createVoiceMessage(groupId, asA,
    { ...body, durationMs: GROUP_LIMITS.voiceMaxDurationMs + 1 })).status, 400);
  assert.equal((await service.createVoiceMessage(groupId, asA,
    { ...body, mimeType: 'video/mp4' })).status, 400);
  assert.equal((await service.createVoiceMessage(groupId, asC, body)).status, 404);
  assert.equal((await service.listVoiceMessages(groupId, asC)).status, 404);

  const sent = await service.createVoiceMessage(groupId, asA, body);
  assert.equal(sent.status, 200);
  const message = sent.payload.message;
  assert.equal(message.senderName, 'Rahim tablet');
  assert.equal(message.mimeType, 'audio/webm');
  assert.ok(!('audioBase64' in message) && !('audioBlob' in message));

  // Background persistence: flush drains the Mongo write queue.
  assert.equal(await service.flushPersistence(), true);
  // Stored audio is encrypted: neither plaintext nor its base64 form.
  const stored = [...collections.device_voice_messages.docs.values()][0];
  assert.ok(!stored.audioBlob.includes(AUDIO_B64));
  assert.ok(!Buffer.from(stored.audioBlob, 'base64').includes(AUDIO));

  // Offline member later lists + plays; outsider cannot fetch audio.
  const list = await service.listVoiceMessages(groupId, asB);
  assert.equal(list.payload.messages.length, 1);
  const audio = await service.getVoiceAudio(groupId, message.id, asB);
  assert.equal(audio.status, 200);
  assert.deepEqual(audio.audio, AUDIO);
  assert.equal(audio.mimeType, 'audio/webm');
  assert.equal((await service.getVoiceAudio(groupId, message.id, asC)).status, 404);

  // Recorded reply by another member; reply to foreign message fails.
  const reply = await service.createVoiceMessage(groupId, asB,
    { ...body, replyToId: message.id });
  assert.equal(reply.status, 200);
  assert.equal(reply.payload.message.replyToId, message.id);
  assert.equal((await service.createVoiceMessage(groupId, asB,
    { ...body, replyToId: 'missing' })).status, 400);

  // Admin can send too; socket event carries metadata only.
  const adminMsg = await service.createVoiceMessage(
    groupId, { kind: 'admin' }, body);
  assert.equal(adminMsg.payload.message.senderName, 'Admin');
  const evt = events.filter((e) => e.kind === 'voice_message_created').at(-1);
  assert.deepEqual(evt.memberDeviceIds, ['dev-a', 'dev-b']);
  assert.ok(!JSON.stringify(evt).includes(AUDIO_B64));
  // Broadcast view is actor-neutral: sender-relative mine:true sent
  // to recipients made clients suppress new-message popups.
  assert.equal(adminMsg.payload.message.mine, true);
  assert.equal(evt.message.mine, undefined);
  const chatEvt = events.filter((e) => e.kind === 'chat_message_created').at(-1);
  assert.equal(chatEvt.message.mine, undefined);

  // Only sender or Admin deletes.
  assert.equal((await service.deleteVoiceMessage(groupId, message.id, asB)).status, 403);
  assert.equal((await service.deleteVoiceMessage(groupId, message.id, asA)).status, 200);
  assert.equal((await service.deleteVoiceMessage(
    groupId, reply.payload.message.id, { kind: 'admin' })).status, 200);
});

test('voice retention and per-group cap prune oldest', async () => {
  const { service, seedDevice, advance } = makeWorld();
  await seedDevice('dev-a', 'Rahim tablet');
  const { payload } = await service.adminCreateGroup({
    name: 'Team', memberDeviceIds: ['dev-a'],
  });
  const groupId = payload.group.id;
  const asA = { kind: 'device', deviceId: 'dev-a' };
  const body = { mimeType: 'audio/ogg', durationMs: 1000, audioBase64: AUDIO_B64 };

  const first = await service.createVoiceMessage(groupId, asA, body);
  advance((GROUP_LIMITS.voiceRetentionDays + 1) * 24 * 60 * 60_000);
  const afterExpiry = await service.listVoiceMessages(groupId, asA);
  assert.equal(afterExpiry.payload.messages.length, 0);
  assert.equal((await service.getVoiceAudio(
    groupId, first.payload.message.id, asA)).status, 404);

  let lastId = null;
  for (let i = 0; i < GROUP_LIMITS.voiceMaxPerGroup + 3; i += 1) {
    advance(1000);
    const sent = await service.createVoiceMessage(groupId, asA, body);
    assert.equal(sent.status, 200);
    lastId = sent.payload.message.id;
  }
  const list = await service.listVoiceMessages(groupId, asA, { limit: 100 });
  assert.equal(list.payload.hasMore, true);
  assert.equal(list.payload.messages.at(-1).id, lastId);
  const all = await service.listVoiceMessages(groupId, asA, { limit: 100 });
  assert.ok(all.payload.messages.length <= 100);
});

test('voice storage refuses plaintext when no server secret exists', async () => {
  const { service, seedDevice } = makeWorld({ env: {} });
  await seedDevice('dev-a', 'Rahim tablet');
  const { payload } = await service.adminCreateGroup({
    name: 'Team', memberDeviceIds: ['dev-a'],
  });
  const sent = await service.createVoiceMessage(
    payload.group.id,
    { kind: 'device', deviceId: 'dev-a' },
    { mimeType: 'audio/webm', durationMs: 1000, audioBase64: AUDIO_B64 },
  );
  assert.equal(sent.status, 503);
  assert.equal(sent.payload.code, 'encryption_unavailable');
});

// ---- Live call signaling over the device socket --------------------------

function wsClient(port) {
  return new Promise((resolve, reject) => {
    const key = crypto.randomBytes(16).toString('base64');
    const socket = net.connect(port, '127.0.0.1');
    const parser = new WsFrameParser({ requireMask: false, maxPayload: 1 << 20 });
    const client = {
      socket,
      messages: [],
      closed: false,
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
        'GET /api/device/socket HTTP/1.1',
        'Host: 127.0.0.1',
        'Upgrade: websocket',
        'Connection: Upgrade',
        `Sec-WebSocket-Key: ${key}`,
        'Sec-WebSocket-Version: 13',
        'Origin: https://atikhasan169.github.io',
        '', '',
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
        } else if (ev.type === 'close') client.closed = true;
      }
    });
    socket.on('close', () => { client.closed = true; });
    socket.on('error', reject);
  });
}

test('group call: join, mesh signaling, mute/speaking, leave, eviction', async () => {
  const deviceCollection = new FakeCollection();
  let hub;
  const devices = createDeviceService({
    collection: deviceCollection,
    env: { SESSION_SECRET: 'group-test-secret' },
    secret: 'group-test-secret',
    onDeviceChange: (evt) => { if (hub) hub.handleDeviceChange(evt); },
    isDeviceSocketOnline: (id, lastSeenAt) => (hub ? hub.isOnline(id, lastSeenAt) : null),
  });
  const groupService = createDeviceGroupService({
    collections: {
      device_groups: new FakeCollection(),
      device_voice_messages: new FakeCollection(),
      bookmarklet_devices: deviceCollection,
    },
    env: { SESSION_SECRET: 'group-test-secret' },
    onEvent: (evt) => { if (hub) hub.handleGroupEvent(evt); },
    isDeviceOnline: (id, lastSeenAt) => (hub ? hub.isOnline(id, lastSeenAt) : null),
  });
  hub = createDeviceSocketHub({
    validateDeviceToken: (token) => devices.validateTokenForSocket(token),
    validateAdminToken: (token) => token === 'admin-session-token',
    authorizeGroupCall: (groupId, actor) => groupService.authorizeCall(groupId, actor),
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
        { ip: '10.0.0.1' },
      );
      return { id: created.payload.device.id, token: activated.payload.token, name };
    }
    const a = await makeDevice('Rahim tablet');
    const b = await makeDevice('Karim phone');
    const outsider = await makeDevice('Outsider');
    const created = await groupService.adminCreateGroup({
      name: 'Field Team', memberDeviceIds: [a.id, b.id],
    });
    const groupId = created.payload.group.id;

    async function connect(auth) {
      const client = await wsClient(port);
      clients.push(client);
      client.send({ type: 'auth', ...auth });
      await client.waitFor((m) => m.type === 'auth_ok', 'auth_ok');
      return client;
    }
    const clientA = await connect({ role: 'device', token: a.token });
    const clientB = await connect({ role: 'device', token: b.token });
    const clientOut = await connect({ role: 'device', token: outsider.token });
    const clientAdmin = await connect({ role: 'admin', token: 'admin-session-token' });

    // Non-member cannot join; member join returns roster + ICE.
    clientOut.send({ type: 'call_join', groupId });
    const denied = await clientOut.waitFor((m) => m.type === 'call_error', 'call_error');
    assert.equal(denied.code, 'not_member');

    clientA.send({ type: 'call_join', groupId, muted: false });
    const joinedA = await clientA.waitFor((m) => m.type === 'call_joined', 'joined A');
    assert.equal(joinedA.selfId, `device:${a.id}`);
    assert.equal(joinedA.participants.length, 1);
    assert.equal(joinedA.iceServers[0].urls, 'stun:stun.example.test:19302');
    // Member B (not yet in call) and Admin see the live call state.
    const stateB = await clientB.waitFor(
      (m) => m.type === 'call_state' && m.active, 'call_state B');
    assert.equal(stateB.participants[0].name, 'Rahim tablet');
    await clientAdmin.waitFor((m) => m.type === 'call_state' && m.active, 'call_state admin');
    // Outsider sees nothing about the call.
    assert.ok(!clientOut.messages.some((m) => m.type === 'call_state'));

    clientB.send({ type: 'call_join', groupId });
    const joinedB = await clientB.waitFor((m) => m.type === 'call_joined', 'joined B');
    assert.equal(joinedB.participants.length, 2);
    await clientA.waitFor((m) => m.type === 'call_participant_joined', 'A sees B');

    // Offer/answer/ICE relay only between participants.
    clientB.send({
      type: 'call_signal', groupId, to: `device:${a.id}`,
      signal: { kind: 'offer', sdp: 'v=0 fake-offer' },
    });
    const offer = await clientA.waitFor((m) => m.type === 'call_signal', 'offer at A');
    assert.equal(offer.from, `device:${b.id}`);
    assert.equal(offer.signal.sdp, 'v=0 fake-offer');
    clientA.send({
      type: 'call_signal', groupId, to: `device:${b.id}`,
      signal: { kind: 'ice', candidate: { candidate: 'candidate:1 udp', sdpMid: '0' } },
    });
    const ice = await clientB.waitFor(
      (m) => m.type === 'call_signal' && m.signal.kind === 'ice', 'ice at B');
    assert.equal(ice.from, `device:${a.id}`);
    // Bad signal shape is rejected, not relayed.
    clientB.send({
      type: 'call_signal', groupId, to: `device:${a.id}`,
      signal: { kind: 'offer', sdp: 'x'.repeat(40_000) },
    });
    await clientB.waitFor(
      (m) => m.type === 'call_error' && m.code === 'bad_signal', 'bad_signal');

    // Mute + speaking state fan out to participants and Admin.
    clientA.send({ type: 'call_speaking', groupId, speaking: true });
    const speaking = await clientB.waitFor(
      (m) => m.type === 'call_participant_state' && m.speaking, 'speaking at B');
    assert.equal(speaking.participantId, `device:${a.id}`);
    clientA.send({ type: 'call_mute', groupId, muted: true });
    const mutedMsg = await clientAdmin.waitFor(
      (m) => m.type === 'call_state'
        && m.participants.some((p) => p.id === `device:${a.id}` && p.muted && !p.speaking),
      'muted state at admin',
    );
    assert.ok(mutedMsg);

    // Admin joins the same call.
    clientAdmin.send({ type: 'call_join', groupId });
    const joinedAdmin = await clientAdmin.waitFor(
      (m) => m.type === 'call_joined', 'joined admin');
    assert.match(joinedAdmin.selfId, /^admin:/);
    assert.equal(joinedAdmin.participants.length, 3);
    assert.equal(hub.getCallState(groupId).participants.length, 3);

    // Voice message event reaches members + Admin, not outsider.
    const sent = await groupService.createVoiceMessage(
      groupId,
      { kind: 'device', deviceId: a.id, deviceName: a.name },
      { mimeType: 'audio/webm', durationMs: 2000, audioBase64: AUDIO_B64 },
    );
    assert.equal(sent.status, 200);
    await clientB.waitFor((m) => m.type === 'voice_message_created', 'voice at B');
    await clientAdmin.waitFor((m) => m.type === 'voice_message_created', 'voice at admin');
    await tick(60);
    assert.ok(!clientOut.messages.some((m) => m.type === 'voice_message_created'));

    // Removing B from the group evicts B from the live call.
    await groupService.adminRemoveMember(groupId, b.id);
    const evicted = await clientB.waitFor(
      (m) => m.type === 'call_error' && m.code === 'removed_from_group', 'B evicted');
    assert.ok(evicted);
    await clientB.waitFor((m) => m.type === 'group_removed', 'group_removed at B');
    await clientA.waitFor(
      (m) => m.type === 'call_participant_left'
        && m.participantId === `device:${b.id}`,
      'A sees B leave',
    );
    assert.equal(hub.getCallState(groupId).participants.length, 2);

    // Turning a device off also removes it from the call.
    await devices.adminPatch(a.id, { status: 'off' });
    await clientAdmin.waitFor(
      (m) => m.type === 'call_state'
        && !m.participants.some((p) => p.id === `device:${a.id}`),
      'A removed after off',
    );

    // Last participant leaving ends the call for everyone.
    clientAdmin.send({ type: 'call_leave', groupId });
    await tick(60);
    assert.equal(hub.getCallState(groupId).active, false);
  } finally {
    for (const client of clients) client.close();
    hub.closeAll();
    await new Promise((r) => server.close(r));
  }
});

test('HTTP routes: group endpoints require Admin or device auth', async () => {
  const { spawn } = await import('node:child_process');
  const fs = await import('node:fs');
  const os = await import('node:os');
  const path = await import('node:path');
  const { fileURLToPath } = await import('node:url');
  const root = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
  const port = 19700 + Math.floor(Math.random() * 200);
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'geminiweb-groups-'));
  const env = { ...process.env };
  for (const key of Object.keys(env)) {
    if (/MONGO/.test(key)) delete env[key];
  }
  const child = spawn(process.execPath, ['server.mjs'], {
    cwd: root,
    env: {
      ...env,
      PORT: String(port),
      APP_PASSWORD: 'panel-key-test',
      ADMIN_PASSWORD: 'admin-pass-test',
      GEMINIWEB_DATA_DIR: dataDir,
      GEMINIWEB_BACKEND_PORT: String(port + 1000),
      GEMINIWEB_DIST_DIR: path.join(dataDir, 'no-dist'),
    },
    stdio: 'ignore',
  });
  const base = `http://127.0.0.1:${port}`;
  try {
    let up = false;
    for (let i = 0; i < 50 && !up; i += 1) {
      try {
        const res = await fetch(`${base}/api/health`);
        up = res.ok;
      } catch { /* not up yet */ }
      if (!up) await tick(100);
    }
    assert.ok(up, 'server came up');
    const call = async (method, pathname, { headers = {}, body } = {}) => {
      const res = await fetch(`${base}${pathname}`, {
        method,
        headers: body !== undefined
          ? { 'Content-Type': 'application/json', ...headers } : headers,
        body: body !== undefined ? JSON.stringify(body) : undefined,
      });
      return res.status;
    };
    // Anonymous and panel API key cannot open Admin group routes.
    assert.equal(await call('GET', '/api/admin/device-groups'), 401);
    assert.equal(await call('GET', '/api/admin/device-groups', {
      headers: { Authorization: 'Bearer panel-key-test' },
    }), 401);
    assert.equal(await call('POST', '/api/admin/device-groups', { body: { name: 'X' } }), 401);
    assert.equal(await call('GET', '/api/admin/device-groups/abc/voice-messages'), 401);
    assert.equal(await call('DELETE', '/api/admin/device-groups/abc/members/dev-1'), 401);
    // Panel routes need a device token.
    assert.equal(await call('GET', '/api/device/groups'), 401);
    assert.equal(await call('GET', '/api/device/groups/abc'), 401);
    assert.equal(await call('POST', '/api/device/groups/abc/voice-messages', { body: {} }), 401);
    assert.equal(await call('GET', '/api/device/groups/abc/voice-messages/msg-1'), 401);
    // Chat routes: Public / DM / unread need Admin or device auth too.
    for (const pathname of [
      '/api/admin/public', '/api/admin/public/messages', '/api/admin/dm',
      '/api/admin/dm/dev-1/messages', '/api/admin/chat/unread',
      '/api/admin/device-groups/abc/messages',
    ]) {
      assert.equal(await call('GET', pathname), 401, pathname);
    }
    for (const pathname of [
      '/api/device/public', '/api/device/public/messages', '/api/device/dm',
      '/api/device/dm/admin/messages', '/api/device/dm/dev-1/messages',
      '/api/device/chat/unread', '/api/device/groups/abc/messages',
    ]) {
      assert.equal(await call('GET', pathname), 401, pathname);
    }
    assert.equal(await call('POST', '/api/device/public/messages', { body: {} }), 401);
    assert.equal(await call('POST', '/api/device/dm/admin/messages/read', { body: {} }), 401);
    // Admin login reaches the service (503: no MongoDB in this test).
    const login = await fetch(`${base}/api/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ password: 'admin-pass-test' }),
    });
    assert.equal(login.status, 200);
    const { adminToken } = await login.json();
    assert.equal(await call('GET', '/api/admin/device-groups', {
      headers: { Authorization: `Bearer ${adminToken}` },
    }), 503);
    // Known path, wrong method -> 405.
    assert.equal(await call('PUT', '/api/admin/device-groups', {
      headers: { Authorization: `Bearer ${adminToken}` },
    }), 405);
    assert.equal(await call('PUT', '/api/admin/public/messages', {
      headers: { Authorization: `Bearer ${adminToken}` },
    }), 405);
  } finally {
    child.kill('SIGKILL');
    fs.rmSync(dataDir, { recursive: true, force: true });
  }
});

test('RAM cache: warm load, background persist, restart reload', async () => {
  const { service, seedDevice, collections, events } = makeWorld();
  await seedDevice('dev-a', 'Rahim tablet');
  await seedDevice('dev-b', 'Karim phone');
  const warm = await service.warmCache();
  assert.equal(warm.ok, true);
  assert.equal(warm.counts.bookmarklet_devices, 2);
  const { payload } = await service.adminCreateGroup({
    name: 'Cache Team', memberDeviceIds: ['dev-a', 'dev-b'],
  });
  const asA = { kind: 'device', deviceId: 'dev-a', deviceName: 'Rahim tablet' };
  const sent = await service.createMessage(
    { type: 'group', id: payload.group.id }, asA,
    { kind: 'text', text: 'ram first' });
  assert.equal(sent.status, 200);
  assert.equal(sent.payload.message.mine, true);
  // Broadcast is actor-neutral (popup suppression root cause).
  const evt = events.filter((e) => e.kind === 'chat_message_created').at(-1);
  assert.equal(evt.message.mine, undefined);
  // Readable from RAM immediately; Mongo after background flush.
  const list = await service.listMessages(
    { type: 'group', id: payload.group.id },
    { kind: 'device', deviceId: 'dev-b' }, {});
  assert.equal(list.payload.messages.at(-1).text, 'ram first');
  assert.equal(await service.flushPersistence(), true);
  assert.equal(service.cacheStats().pendingWrites, 0);
  assert.equal(collections.device_voice_messages.docs.size, 1);
  // Simulated redeploy: fresh service over same Mongo collections
  // warms RAM from Mongo and serves the message.
  const restarted = createDeviceGroupService({
    collections, env: { SESSION_SECRET: 'group-test-secret' },
  });
  const warm2 = await restarted.warmCache();
  assert.equal(warm2.ok, true);
  assert.equal(warm2.counts.device_voice_messages, 1);
  const list2 = await restarted.listMessages(
    { type: 'group', id: payload.group.id },
    { kind: 'device', deviceId: 'dev-b' }, {});
  assert.equal(list2.payload.messages.at(-1).text, 'ram first');
});
