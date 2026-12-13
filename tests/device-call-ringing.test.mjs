// Group/Public call ringing over real sockets (Atik correction):
// a call rings its invitees and persists while the caller is
// present and invitees are pending — even when everyone else
// leaves and the caller is alone. It ends only when the caller
// leaves/ends/disconnects, every invitee explicitly declines
// (call_decline), or the ring timeout expires; decline/timeout
// with other participants present only stops the ringing.
import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import net from 'node:net';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  createDeviceSocketHub, encodeWsFrame, WsFrameParser,
} from '../src/device-socket.mjs';

const tick = (ms = 40) => new Promise((r) => setTimeout(r, ms));

function wsClient(port) {
  return new Promise((resolve, reject) => {
    const key = crypto.randomBytes(16).toString('base64');
    const socket = net.connect(port, '127.0.0.1');
    const parser = new WsFrameParser({ requireMask: false, maxPayload: 1 << 20 });
    const client = {
      socket,
      messages: [],
      send(obj) {
        socket.write(encodeWsFrame(JSON.stringify(obj), { opcode: 1, mask: true }));
      },
      close() { try { socket.destroy(); } catch { /* ignore */ } },
      mark() { return client.messages.length; },
      since(mark) { return client.messages.slice(mark); },
      async waitFor(pred, label = 'message', mark = 0, timeoutMs = 3000) {
        const started = Date.now();
        for (;;) {
          const found = client.messages.slice(mark).find(pred);
          if (found) return found;
          if (Date.now() - started > timeoutMs) {
            throw new Error(
              `timeout waiting for ${label}; got ${JSON.stringify(client.messages.slice(mark))}`);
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
        }
      }
    });
    socket.on('error', reject);
  });
}

async function makeWorld({ callRingTimeoutMs = 60_000 } = {}) {
  const devices = {
    a: { id: 'a', name: 'A tablet' },
    b: { id: 'b', name: 'B phone' },
    c: { id: 'c', name: 'C phone' },
    d: { id: 'd', name: 'Outsider' },
  };
  const groupMembers = ['a', 'b', 'c'];
  const hub = createDeviceSocketHub({
    validateDeviceToken: (token) => {
      const device = devices[token];
      return device
        ? { ok: true, device, code: '' }
        : { ok: false, code: 'token_invalid' };
    },
    validateAdminToken: (token) => token === 'admin-session-token',
    authorizeCallRoom: async (ref, actor) => {
      if (ref.type === 'public') {
        return {
          ok: true, roomType: 'public', roomId: 'public',
          conversationId: 'public', name: 'Public',
          memberDeviceIds: [], notifyAdmin: true,
        };
      }
      if (actor.kind === 'device' && !groupMembers.includes(actor.deviceId)) {
        return { ok: false, code: 'not_member' };
      }
      return {
        ok: true, roomType: 'group', roomId: 'g1',
        conversationId: 'g1', name: 'Team',
        memberDeviceIds: [...groupMembers], notifyAdmin: true,
      };
    },
    authTimeoutMs: 2000,
    pingIntervalMs: 60_000,
    callRingTimeoutMs,
  });
  const server = http.createServer((req, res) => { res.writeHead(404); res.end(); });
  server.on('upgrade', (req, socket, head) => hub.handleUpgrade(req, socket, head));
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const port = server.address().port;
  const clients = [];
  async function connect(auth) {
    const client = await wsClient(port);
    clients.push(client);
    client.send({ type: 'auth', ...auth });
    await client.waitFor((m) => m.type === 'auth_ok', 'auth_ok');
    return client;
  }
  return {
    hub,
    device: (id) => connect({ role: 'device', token: id }),
    admin: () => connect({ role: 'admin', token: 'admin-session-token' }),
    async join(client, fields, label = 'call_joined') {
      const mark = client.mark();
      client.send({ type: 'call_join', ...fields });
      return client.waitFor((m) => m.type === 'call_joined', label, mark);
    },
    async expectEnded(client, sessionId, reason, label, mark = 0) {
      const ended = await client.waitFor(
        (m) => m.type === 'call_ended' && m.sessionId === sessionId,
        `${label} call_ended`, mark);
      if (reason) assert.equal(ended.reason, reason, `${label} end reason`);
      assert.equal(ended.ringing, false);
      await client.waitFor(
        (m) => m.type === 'call_state' && m.active === false
          && m.ringing === false && m.sessionId === sessionId
          && m.participants.length === 0,
        `${label} inactive call_state`, mark);
      return ended;
    },
    async close() {
      for (const client of clients) client.close();
      hub.closeAll();
      await new Promise((r) => server.close(r));
    },
  };
}

const GROUP = { conversationType: 'group', conversationId: 'g1', groupId: 'g1' };
const PUBLIC = { conversationType: 'public' };

test('group: caller alone rings, peer joins/leaves still ringing, all decline ends, fresh call, caller leave ends', async () => {
  const world = await makeWorld();
  try {
    const { hub, join, expectEnded } = world;
    const clientA = await world.device('a');
    const clientB = await world.device('b');
    const clientC = await world.device('c');
    const clientD = await world.device('d');
    const clientAdmin = await world.admin();

    // Caller alone: session active + ringing b, c and Admin.
    const joinedA = await join(clientA, GROUP, 'A starts');
    const sessionId = joinedA.sessionId;
    assert.equal(joinedA.ringing, true);
    assert.equal(joinedA.callerId, 'device:a');
    assert.deepEqual(
      [...joinedA.invitees].sort(), ['admin', 'device:b', 'device:c']);
    assert.ok(joinedA.ringExpiresAt);
    for (const [client, label] of [
      [clientB, 'B'], [clientC, 'C'], [clientAdmin, 'Admin'],
    ]) {
      const invite = await client.waitFor(
        (m) => m.type === 'call_invite' && m.sessionId === sessionId,
        `${label} invite`);
      assert.equal(invite.ringing, true);
      assert.equal(invite.autoAccept, true);
    }
    await tick(60);
    assert.ok(!clientD.messages.some((m) => m.type.startsWith('call_')));
    assert.equal(hub.getCallState('g1').ringing, true);
    assert.equal(hub.getCallState('g1').participants.length, 1);

    // Peer joins: still ringing the remaining invitees.
    const joinedB = await join(clientB, GROUP, 'B joins');
    assert.equal(joinedB.ringing, true);
    assert.deepEqual([...joinedB.invitees].sort(), ['admin', 'device:c']);

    // Peer leaves: caller alone again, call does NOT end — it
    // keeps ringing (leaver back to pending, leave != decline).
    let markA = clientA.mark();
    const markC = clientC.mark();
    clientB.send({ type: 'call_leave', ...GROUP });
    const alone = await clientC.waitFor(
      (m) => m.type === 'call_state' && m.active && m.ringing
        && m.participants.length === 1,
      'caller alone still ringing', markC);
    assert.equal(alone.sessionId, sessionId);
    assert.deepEqual(
      [...alone.invitees].sort(), ['admin', 'device:b', 'device:c']);
    await tick(60);
    assert.ok(!clientA.since(markA).some((m) => m.type === 'call_ended'));
    assert.equal(hub.getCallState('g1').active, true);

    // One decline does not end it while others are pending.
    markA = clientA.mark();
    clientB.send({ type: 'call_decline', ...GROUP, sessionId });
    const afterDecline = await clientA.waitFor(
      (m) => m.type === 'call_state' && m.active && m.ringing
        && (m.declined || []).includes('device:b'),
      'state after B declines', markA);
    assert.deepEqual(
      [...afterDecline.invitees].sort(), ['admin', 'device:c']);
    assert.ok(!clientA.since(markA).some((m) => m.type === 'call_ended'));

    // All remaining invitees decline: lone-caller session ends
    // for the whole audience + Admin.
    const marks = new Map(
      [clientA, clientB, clientC, clientAdmin].map((c) => [c, c.mark()]));
    clientC.send({ type: 'call_decline', ...GROUP, sessionId });
    clientAdmin.send({ type: 'call_decline', ...GROUP, sessionId });
    await expectEnded(clientA, sessionId, 'all_declined', 'A', marks.get(clientA));
    await expectEnded(clientB, sessionId, 'all_declined', 'B', marks.get(clientB));
    await expectEnded(clientC, sessionId, 'all_declined', 'C', marks.get(clientC));
    await expectEnded(
      clientAdmin, sessionId, 'all_declined', 'Admin', marks.get(clientAdmin));
    assert.equal(hub.getCallState('g1').active, false);
    assert.equal(hub.getCallState('g1').ringing, false);

    // New call is a fresh ringing session; caller leaving ends it.
    const inviteMark = clientB.mark();
    const joinedAgain = await join(clientA, GROUP, 'A fresh call');
    assert.notEqual(joinedAgain.sessionId, sessionId);
    assert.equal(joinedAgain.ringing, true);
    await clientB.waitFor(
      (m) => m.type === 'call_invite'
        && m.sessionId === joinedAgain.sessionId,
      'B fresh invite', inviteMark);
    const endMarks = new Map(
      [clientA, clientB, clientAdmin].map((c) => [c, c.mark()]));
    clientA.send({ type: 'call_leave', ...GROUP });
    await expectEnded(
      clientA, joinedAgain.sessionId, 'left', 'A fresh', endMarks.get(clientA));
    await expectEnded(
      clientB, joinedAgain.sessionId, 'left', 'B fresh', endMarks.get(clientB));
    await expectEnded(
      clientAdmin, joinedAgain.sessionId, 'left', 'Admin fresh',
      endMarks.get(clientAdmin));
    assert.equal(hub.getCallState('g1').active, false);
  } finally {
    await world.close();
  }
});

test('group: ring timeout ends lone caller; fresh call; caller disconnect ends', async () => {
  const world = await makeWorld({ callRingTimeoutMs: 250 });
  try {
    const { hub, join, expectEnded } = world;
    const clientA = await world.device('a');
    const clientB = await world.device('b');
    const clientAdmin = await world.admin();

    const joinedA = await join(clientA, GROUP, 'A starts');
    assert.equal(joinedA.ringing, true);
    assert.equal(joinedA.ringTimeoutMs, 250);
    const marks = new Map(
      [clientA, clientB, clientAdmin].map((c) => [c, c.mark()]));
    await expectEnded(
      clientA, joinedA.sessionId, 'ring_timeout', 'A', marks.get(clientA));
    await expectEnded(
      clientB, joinedA.sessionId, 'ring_timeout', 'B', marks.get(clientB));
    await expectEnded(
      clientAdmin, joinedA.sessionId, 'ring_timeout', 'Admin',
      marks.get(clientAdmin));
    assert.equal(hub.getCallState('g1').active, false);

    // Fresh session after timeout; caller disconnect ends it
    // before the next timeout.
    const joinedB = await join(clientB, GROUP, 'B fresh call');
    assert.notEqual(joinedB.sessionId, joinedA.sessionId);
    assert.equal(joinedB.ringing, true);
    const endMarks = new Map(
      [clientA, clientAdmin].map((c) => [c, c.mark()]));
    clientB.close();
    await expectEnded(
      clientA, joinedB.sessionId, 'disconnected', 'A fresh',
      endMarks.get(clientA));
    await expectEnded(
      clientAdmin, joinedB.sessionId, 'disconnected', 'Admin fresh',
      endMarks.get(clientAdmin));
    assert.equal(hub.getCallState('g1').active, false);
  } finally {
    await world.close();
  }
});

test('group: timeout/all-decline with peer present only stops ringing; peer leave re-rings then timeout ends', async () => {
  const world = await makeWorld({ callRingTimeoutMs: 300 });
  try {
    const { hub, join, expectEnded } = world;
    const clientA = await world.device('a');
    const clientB = await world.device('b');
    const clientC = await world.device('c');
    const clientAdmin = await world.admin();

    const joinedA = await join(clientA, GROUP, 'A starts');
    await join(clientB, GROUP, 'B joins');
    // Remaining invitees decline while A+B are in call: ringing
    // stops, the established call continues past the timeout.
    clientC.send(
      { type: 'call_decline', ...GROUP, sessionId: joinedA.sessionId });
    clientAdmin.send(
      { type: 'call_decline', ...GROUP, sessionId: joinedA.sessionId });
    const markA = clientA.mark();
    const settled = await clientA.waitFor(
      (m) => m.type === 'call_state' && m.active && m.ringing === false
        && m.participants.length === 2,
      'ringing stopped, call continues', markA);
    assert.equal(settled.sessionId, joinedA.sessionId);
    await tick(400);
    assert.equal(hub.getCallState('g1').active, true);
    assert.equal(hub.getCallState('g1').participants.length, 2);
    assert.ok(!clientA.since(markA).some((m) => m.type === 'call_ended'));

    // Peer leaves: caller alone rings again with a fresh timeout,
    // which then ends the lone-caller session.
    const leaveMark = clientA.mark();
    clientB.send({ type: 'call_leave', ...GROUP });
    const ringingAgain = await clientA.waitFor(
      (m) => m.type === 'call_state' && m.active && m.ringing
        && m.participants.length === 1,
      'caller alone ringing again', leaveMark);
    assert.deepEqual(ringingAgain.invitees, ['device:b']);
    await expectEnded(
      clientA, joinedA.sessionId, 'ring_timeout', 'A re-ring', leaveMark);
    assert.equal(hub.getCallState('g1').active, false);
  } finally {
    await world.close();
  }
});

test('public: Admin caller alone rings, peer joins/leaves still ringing, caller end ends for all', async () => {
  const world = await makeWorld();
  try {
    const { hub, join, expectEnded } = world;
    const clientA = await world.device('a');
    const clientB = await world.device('b');
    const clientAdmin = await world.admin();

    const joinedAdmin = await join(clientAdmin, PUBLIC, 'Admin starts Public');
    assert.equal(joinedAdmin.ringing, true);
    assert.deepEqual(
      [...joinedAdmin.invitees].sort(), ['device:a', 'device:b']);
    await clientA.waitFor(
      (m) => m.type === 'call_invite' && m.ringing
        && m.sessionId === joinedAdmin.sessionId,
      'A public invite');

    await join(clientA, PUBLIC, 'A joins Public');
    const markB = clientB.mark();
    clientA.send({ type: 'call_leave', ...PUBLIC });
    const alone = await clientB.waitFor(
      (m) => m.type === 'call_state' && m.active && m.ringing
        && m.participants.length === 1,
      'Admin alone still ringing Public', markB);
    assert.equal(alone.sessionId, joinedAdmin.sessionId);
    assert.ok(!clientB.since(markB).some((m) => m.type === 'call_ended'));
    assert.equal(
      hub.getCallStateForRoom({ type: 'public' }).ringing, true);

    const marks = new Map(
      [clientA, clientB, clientAdmin].map((c) => [c, c.mark()]));
    clientAdmin.send({ type: 'call_end', ...PUBLIC });
    await expectEnded(
      clientA, joinedAdmin.sessionId, 'ended_by_caller', 'A',
      marks.get(clientA));
    await expectEnded(
      clientB, joinedAdmin.sessionId, 'ended_by_caller', 'B',
      marks.get(clientB));
    await expectEnded(
      clientAdmin, joinedAdmin.sessionId, 'ended_by_caller', 'Admin',
      marks.get(clientAdmin));
    assert.equal(hub.getCallStateForRoom({ type: 'public' }).active, false);
  } finally {
    await world.close();
  }
});

test('Admin UI: ringing waiting state, End/Start labels, decline message', () => {
  const root = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
  const card = fs.readFileSync(
    path.join(root, 'ui/src/components/DeviceGroupsAdminCard.tsx'), 'utf8');
  for (const label of [
    'Ringing — calling',
    'waiting for',
    "'End call'",
    "callActive ? 'Join call' : 'Start call'",
    "type: 'call_decline'",
    'aloneRinging',
    // Active-alone state must not clear invite/ringing.
    'Active state never clears the invite/ringing',
    "(call.invitees || []).includes('admin')",
  ]) assert.ok(card.includes(label), label);
});
