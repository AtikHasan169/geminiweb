// Call-end cleanup over real sockets: when the last participant
// leaves / disconnects / is removed, the room is deleted and the
// whole audience (+ Admin, except device-device DMs) gets
// call_ended + an inactive call_state, so every client clears
// call/invite/ringing and a new call starts a fresh session.
// A same-device tab replace is NOT everyone leaving: the session
// continues with no call_ended in between.
import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import net from 'node:net';
import crypto from 'node:crypto';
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

// Stub world: devices a/b/c in group g1, d outsider; Public for
// everyone; DM a<->b private from Admin. groupMembers is mutable
// so the removed-member path can shrink the audience first,
// exactly like device-groups.mjs does before eviction.
async function makeWorld() {
  const devices = {
    a: { id: 'a', name: 'A tablet' },
    b: { id: 'b', name: 'B phone' },
    c: { id: 'c', name: 'C phone' },
    d: { id: 'd', name: 'Outsider' },
  };
  let groupMembers = ['a', 'b', 'c'];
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
      if (ref.type === 'dm') {
        const parties = ['a', 'b'];
        if (actor.kind !== 'device' || !parties.includes(actor.deviceId)) {
          return { ok: false, code: 'not_member' };
        }
        return {
          ok: true, roomType: 'dm', roomId: 'dm:a|b',
          conversationId: 'dm:a|b', name: 'DM',
          memberDeviceIds: parties, notifyAdmin: false,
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
  const device = (id) => connect({ role: 'device', token: id });
  const admin = () => connect({ role: 'admin', token: 'admin-session-token' });
  async function join(client, fields, label = 'call_joined') {
    const mark = client.mark();
    client.send({ type: 'call_join', ...fields });
    return client.waitFor((m) => m.type === 'call_joined', label, mark);
  }
  async function expectEnded(client, sessionId, label, mark = 0) {
    const ended = await client.waitFor(
      (m) => m.type === 'call_ended' && m.sessionId === sessionId,
      `${label} call_ended`, mark);
    const state = await client.waitFor(
      (m) => m.type === 'call_state' && m.active === false
        && m.sessionId === sessionId && m.participants.length === 0,
      `${label} inactive call_state`, mark);
    return { ended, state };
  }
  return {
    hub,
    device,
    admin,
    join,
    expectEnded,
    setGroupMembers(next) { groupMembers = next; },
    async close() {
      for (const client of clients) client.close();
      hub.closeAll();
      await new Promise((r) => server.close(r));
    },
  };
}

const GROUP = { conversationType: 'group', conversationId: 'g1', groupId: 'g1' };
const PUBLIC = { conversationType: 'public' };
const DM = { conversationType: 'dm', conversationId: 'dm:a|b' };

test('group call: leave + disconnect + Admin last ends for audience+Admin, new call fresh', async () => {
  const world = await makeWorld();
  try {
    const { hub, join, expectEnded } = world;
    const clientA = await world.device('a');
    const clientB = await world.device('b');
    const clientC = await world.device('c'); // audience, never joins first call
    const clientD = await world.device('d'); // outsider
    const clientAdmin = await world.admin();

    const joinedA = await join(clientA, GROUP, 'A joined');
    const sessionId = joinedA.sessionId;
    await join(clientB, GROUP, 'B joined');
    const joinedAdmin = await join(clientAdmin, GROUP, 'Admin joined');
    assert.equal(joinedAdmin.sessionId, sessionId);
    assert.equal(hub.getCallState('g1').participants.length, 3);

    // A leaves: call stays live for B + Admin, audience sees active.
    let markC = clientC.mark();
    clientA.send({ type: 'call_leave', ...GROUP });
    const afterA = await clientC.waitFor(
      (m) => m.type === 'call_state' && m.active && m.participants.length === 2,
      'active state after A leaves', markC);
    assert.equal(afterA.sessionId, sessionId);
    assert.ok(!clientC.since(markC).some((m) => m.type === 'call_ended'));

    // B disconnects (socket drop, no call_leave): Admin alone, still live.
    markC = clientC.mark();
    clientB.close();
    await clientC.waitFor(
      (m) => m.type === 'call_state' && m.active && m.participants.length === 1
        && m.participants[0].kind === 'admin',
      'active state after B disconnects', markC);
    assert.equal(hub.getCallState('g1').active, true);
    assert.ok(!clientC.since(markC).some((m) => m.type === 'call_ended'));

    // Admin (last participant) leaves: call ends automatically for
    // every audience client and Admin; outsider hears nothing.
    const marks = new Map(
      [clientA, clientC, clientD, clientAdmin].map((c) => [c, c.mark()]));
    clientAdmin.send({ type: 'call_leave', ...GROUP });
    await expectEnded(clientA, sessionId, 'A', marks.get(clientA));
    await expectEnded(clientC, sessionId, 'C', marks.get(clientC));
    await expectEnded(clientAdmin, sessionId, 'Admin', marks.get(clientAdmin));
    await tick(80);
    assert.ok(!clientD.since(marks.get(clientD)).some(
      (m) => m.type === 'call_ended' || m.type === 'call_state'));
    assert.deepEqual(
      { active: hub.getCallState('g1').active, n: hub.getCallState('g1').participants.length },
      { active: false, n: 0 });

    // A new call starts a fresh session and invites the audience
    // + Admin again (starter excepted).
    const inviteMarks = new Map(
      [clientA, clientC, clientAdmin].map((c) => [c, c.mark()]));
    const joinedC = await join(clientC, GROUP, 'C starts new call');
    assert.ok(joinedC.sessionId);
    assert.notEqual(joinedC.sessionId, sessionId);
    assert.equal(joinedC.participants.length, 1);
    for (const [client, label] of [[clientA, 'A'], [clientAdmin, 'Admin']]) {
      const invite = await client.waitFor(
        (m) => m.type === 'call_invite' && m.sessionId === joinedC.sessionId,
        `${label} fresh invite`, inviteMarks.get(client));
      assert.equal(invite.autoAccept, true);
      await client.waitFor(
        (m) => m.type === 'call_state' && m.active
          && m.sessionId === joinedC.sessionId,
        `${label} fresh active state`, inviteMarks.get(client));
    }
    assert.ok(!clientC.since(inviteMarks.get(clientC)).some(
      (m) => m.type === 'call_invite'));

    // Sole participant leaving ends the fresh call the same way.
    const endMarks = new Map(
      [clientA, clientC, clientAdmin].map((c) => [c, c.mark()]));
    clientC.send({ type: 'call_leave', ...GROUP });
    await expectEnded(clientA, joinedC.sessionId, 'A fresh', endMarks.get(clientA));
    await expectEnded(clientC, joinedC.sessionId, 'C fresh', endMarks.get(clientC));
    await expectEnded(clientAdmin, joinedC.sessionId, 'Admin fresh', endMarks.get(clientAdmin));
    assert.equal(hub.getCallState('g1').active, false);
  } finally {
    await world.close();
  }
});

test('replaced sole participant: session continues, no call_ended, then leave ends + fresh', async () => {
  const world = await makeWorld();
  try {
    const { hub, join, expectEnded } = world;
    const tab1 = await world.device('a');
    const clientB = await world.device('b');
    const clientAdmin = await world.admin();

    const joined1 = await join(tab1, GROUP, 'tab1 joined');
    const sessionId = joined1.sessionId;

    // Same device joins from another tab while sole participant:
    // old tab is replaced, but the call itself never ended, so
    // audience/Admin must not see call_ended or an inactive state
    // (that would clear their invite/ringing for a live call and
    // resurrect the same sessionId after an "end").
    const tab2 = await world.device('a');
    const marks = new Map(
      [tab1, tab2, clientB, clientAdmin].map((c) => [c, c.mark()]));
    const joined2 = await join(tab2, GROUP, 'tab2 joined');
    assert.equal(joined2.sessionId, sessionId);
    assert.equal(joined2.participants.length, 1);
    const replaced = await tab1.waitFor(
      (m) => m.type === 'call_error' && m.code === 'replaced',
      'tab1 replaced', marks.get(tab1));
    assert.equal(replaced.sessionId, sessionId);
    await tick(80);
    for (const [client, label] of [
      [tab2, 'tab2'], [clientB, 'B'], [clientAdmin, 'Admin'],
    ]) {
      assert.ok(!client.since(marks.get(client)).some(
        (m) => m.type === 'call_ended'
          || (m.type === 'call_state' && m.active === false)),
      `${label} must not see the live call end on replace`);
    }
    assert.equal(hub.getCallState('g1').active, true);
    assert.equal(hub.getCallState('g1').sessionId, sessionId);
    assert.equal(hub.getCallState('g1').participants.length, 1);

    // The replaced tab disconnecting must not end the call either.
    const markB = clientB.mark();
    tab1.close();
    await tick(80);
    assert.equal(hub.getCallState('g1').active, true);
    assert.ok(!clientB.since(markB).some((m) => m.type === 'call_ended'));

    // Now the real last leave ends it for audience + Admin.
    const endMarks = new Map(
      [tab2, clientB, clientAdmin].map((c) => [c, c.mark()]));
    tab2.send({ type: 'call_leave', ...GROUP });
    await expectEnded(tab2, sessionId, 'tab2', endMarks.get(tab2));
    await expectEnded(clientB, sessionId, 'B', endMarks.get(clientB));
    await expectEnded(clientAdmin, sessionId, 'Admin', endMarks.get(clientAdmin));
    assert.equal(hub.getCallState('g1').active, false);

    // Fresh session after that end, with a new invite.
    const inviteMark = clientAdmin.mark();
    const joinedB = await join(clientB, GROUP, 'B fresh call');
    assert.notEqual(joinedB.sessionId, sessionId);
    await clientAdmin.waitFor(
      (m) => m.type === 'call_invite' && m.sessionId === joinedB.sessionId,
      'Admin fresh invite', inviteMark);
    clientB.send({ type: 'call_leave', ...GROUP });
    await expectEnded(clientAdmin, joinedB.sessionId, 'Admin fresh', inviteMark);
  } finally {
    await world.close();
  }
});

test('removed sole participant ends call for remaining audience+Admin; disconnect sole too', async () => {
  const world = await makeWorld();
  try {
    const { hub, join, expectEnded } = world;
    const clientA = await world.device('a');
    const clientB = await world.device('b');
    const clientC = await world.device('c');
    const clientAdmin = await world.admin();

    const joinedA = await join(clientA, GROUP, 'A joined');
    const sessionId = joinedA.sessionId;

    // A is removed from the group while sole participant (audience
    // shrinks first, as in device-groups.mjs): A is evicted and
    // the remaining audience + Admin get the end + inactive state.
    world.setGroupMembers(['b', 'c']);
    const marks = new Map(
      [clientA, clientB, clientC, clientAdmin].map((c) => [c, c.mark()]));
    hub.handleGroupEvent({
      kind: 'group_updated',
      group: { id: 'g1', name: 'Team', memberDeviceIds: ['b', 'c'] },
      removedDeviceIds: ['a'],
    });
    await clientA.waitFor(
      (m) => m.type === 'call_error' && m.code === 'removed_from_group',
      'A evicted', marks.get(clientA));
    await expectEnded(clientB, sessionId, 'B', marks.get(clientB));
    await expectEnded(clientC, sessionId, 'C', marks.get(clientC));
    await expectEnded(clientAdmin, sessionId, 'Admin', marks.get(clientAdmin));
    assert.equal(hub.getCallState('g1').active, false);
    assert.equal(hub.getCallState('g1').participants.length, 0);

    // Removed device cannot start the next call; B can, fresh
    // session, invite to C + Admin only.
    const deniedMark = clientA.mark();
    clientA.send({ type: 'call_join', ...GROUP });
    await clientA.waitFor(
      (m) => m.type === 'call_error' && m.code === 'not_member',
      'A denied after removal', deniedMark);
    const inviteMarks = new Map(
      [clientA, clientC, clientAdmin].map((c) => [c, c.mark()]));
    const joinedB = await join(clientB, GROUP, 'B fresh call');
    assert.notEqual(joinedB.sessionId, sessionId);
    await clientC.waitFor(
      (m) => m.type === 'call_invite' && m.sessionId === joinedB.sessionId,
      'C fresh invite', inviteMarks.get(clientC));
    await clientAdmin.waitFor(
      (m) => m.type === 'call_invite' && m.sessionId === joinedB.sessionId,
      'Admin fresh invite', inviteMarks.get(clientAdmin));
    await tick(80);
    assert.ok(!clientA.since(inviteMarks.get(clientA)).some(
      (m) => m.type === 'call_invite' || m.type === 'call_state'));

    // Sole participant disconnecting ends that fresh call too.
    const endMarks = new Map(
      [clientC, clientAdmin].map((c) => [c, c.mark()]));
    clientB.close();
    await expectEnded(clientC, joinedB.sessionId, 'C disconnect end', endMarks.get(clientC));
    await expectEnded(clientAdmin, joinedB.sessionId, 'Admin disconnect end', endMarks.get(clientAdmin));
    assert.equal(hub.getCallState('g1').active, false);
  } finally {
    await world.close();
  }
});

test('DM leave-all ends for both parties only (Admin never notified), new DM call fresh', async () => {
  const world = await makeWorld();
  try {
    const { hub, join, expectEnded } = world;
    const clientA = await world.device('a');
    const clientB = await world.device('b');
    const clientC = await world.device('c');
    const clientAdmin = await world.admin();

    const joinedA = await join(clientA, DM, 'A joined DM');
    const sessionId = joinedA.sessionId;
    await clientB.waitFor(
      (m) => m.type === 'call_invite' && m.sessionId === sessionId, 'B DM invite');
    await join(clientB, DM, 'B joined DM');

    const marks = new Map(
      [clientA, clientB, clientC, clientAdmin].map((c) => [c, c.mark()]));
    clientA.send({ type: 'call_leave', ...DM });
    await clientB.waitFor(
      (m) => m.type === 'call_state' && m.active && m.participants.length === 1,
      'B sees DM call still live', marks.get(clientB));
    clientB.send({ type: 'call_leave', ...DM });
    await expectEnded(clientA, sessionId, 'A DM', marks.get(clientA));
    await expectEnded(clientB, sessionId, 'B DM', marks.get(clientB));
    await tick(80);
    for (const [client, label] of [[clientC, 'C'], [clientAdmin, 'Admin']]) {
      assert.ok(!client.since(marks.get(client)).some(
        (m) => m.type.startsWith('call_')),
      `${label} must not see device-device DM call events`);
    }
    assert.equal(
      hub.getCallStateForRoom({ type: 'dm', conversationId: 'dm:a|b' }).active,
      false);

    const inviteMark = clientB.mark();
    const joinedAgain = await join(clientA, DM, 'A fresh DM call');
    assert.notEqual(joinedAgain.sessionId, sessionId);
    await clientB.waitFor(
      (m) => m.type === 'call_invite' && m.sessionId === joinedAgain.sessionId,
      'B fresh DM invite', inviteMark);
    clientA.send({ type: 'call_leave', ...DM });
    await expectEnded(clientB, joinedAgain.sessionId, 'B fresh DM', inviteMark);
  } finally {
    await world.close();
  }
});

test('Public call: Admin disconnect + last device leave ends for all + Admin, new call fresh', async () => {
  const world = await makeWorld();
  try {
    const { hub, join, expectEnded } = world;
    const clientA = await world.device('a');
    const clientB = await world.device('b');
    const clientC = await world.device('c');
    const admin1 = await world.admin();
    const admin2 = await world.admin(); // second Admin tab, audience only

    const joinedAdmin = await join(admin1, PUBLIC, 'Admin joined Public');
    const sessionId = joinedAdmin.sessionId;
    await join(clientA, PUBLIC, 'A joined Public');
    assert.equal(hub.getCallStateForRoom({ type: 'public' }).participants.length, 2);

    // Admin tab disconnects: A alone keeps the Public call live.
    const markB = clientB.mark();
    admin1.close();
    await clientB.waitFor(
      (m) => m.type === 'call_state' && m.active && m.participants.length === 1,
      'Public still live after Admin disconnect', markB);
    assert.ok(!clientB.since(markB).some((m) => m.type === 'call_ended'));

    // Last participant leaves: every device + remaining Admin end.
    const marks = new Map(
      [clientA, clientB, clientC, admin2].map((c) => [c, c.mark()]));
    clientA.send({ type: 'call_leave', ...PUBLIC });
    await expectEnded(clientA, sessionId, 'A Public', marks.get(clientA));
    await expectEnded(clientB, sessionId, 'B Public', marks.get(clientB));
    await expectEnded(clientC, sessionId, 'C Public', marks.get(clientC));
    await expectEnded(admin2, sessionId, 'Admin2 Public', marks.get(admin2));
    assert.equal(hub.getCallStateForRoom({ type: 'public' }).active, false);

    // Fresh Public call: new session, invite to others + Admin.
    const inviteMarks = new Map(
      [clientA, clientC, admin2].map((c) => [c, c.mark()]));
    const joinedB = await join(clientB, PUBLIC, 'B fresh Public call');
    assert.notEqual(joinedB.sessionId, sessionId);
    for (const [client, label] of [
      [clientA, 'A'], [clientC, 'C'], [admin2, 'Admin2'],
    ]) {
      await client.waitFor(
        (m) => m.type === 'call_invite' && m.sessionId === joinedB.sessionId,
        `${label} fresh Public invite`, inviteMarks.get(client));
    }
    const endMark = admin2.mark();
    clientB.send({ type: 'call_leave', ...PUBLIC });
    await expectEnded(admin2, joinedB.sessionId, 'Admin2 fresh Public', endMark);
    assert.equal(hub.getCallStateForRoom({ type: 'public' }).active, false);
  } finally {
    await world.close();
  }
});
