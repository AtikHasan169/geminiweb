// WebSocket live Admin Devices tests (offline, fake Mongo collection,
// raw net WebSocket client — no new dependencies).
import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import net from 'node:net';
import crypto from 'node:crypto';
import {
  createDeviceSocketHub, encodeWsFrame, WsFrameParser, wsAcceptKey,
} from '../src/device-socket.mjs';
import { createDeviceService } from '../src/devices.mjs';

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
      if (this.matches(doc, q)) { this.docs.delete(doc._id); return { deletedCount: 1 }; }
    }
    return { deletedCount: 0 };
  }
}

const tick = (ms = 30) => new Promise((r) => setTimeout(r, ms));

async function makeWorld() {
  const collection = new FakeCollection();
  let hub;
  const service = createDeviceService({
    collection,
    env: { SESSION_SECRET: 'location-test-secret' },
    secret: 'test-secret',
    onDeviceChange: (evt) => { if (hub) hub.handleDeviceChange(evt); },
    isDeviceSocketOnline: (id, lastSeenAt) => (hub ? hub.isOnline(id, lastSeenAt) : null),
  });
  hub = createDeviceSocketHub({
    validateDeviceToken: (token) => service.validateTokenForSocket(token),
    validateAdminToken: (token) => token === 'admin-session-token',
    onDeviceLocation: (id, location) => service.updateLocation(id, location),
    onPresence: async (deviceId) => {
      const view = await service.touchDeviceSeen(deviceId);
      if (view) hub.broadcastAdmin({ type: 'device_updated', device: view });
    },
    authTimeoutMs: 400,
    pingIntervalMs: 60_000,
  });
  const server = http.createServer((req, res) => { res.writeHead(404); res.end(); });
  server.on('upgrade', (req, socket, head) => {
    const url = new URL(req.url, 'http://localhost');
    if (url.pathname === '/api/device/socket') hub.handleUpgrade(req, socket, head);
    else socket.destroy();
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const port = server.address().port;
  return {
    collection, service, hub, server, port,
    async close() {
      hub.closeAll();
      await new Promise((r) => server.close(r));
    },
  };
}

// Minimal raw WebSocket client: HTTP upgrade + masked frames.
function wsClient(port, { origin = 'https://atikhasan169.github.io' } = {}) {
  return new Promise((resolve, reject) => {
    const key = crypto.randomBytes(16).toString('base64');
    const socket = net.connect(port, '127.0.0.1');
    const parser = new WsFrameParser({ requireMask: false, maxPayload: 1 << 20 });
    const client = {
      socket,
      messages: [],
      closed: false,
      statusLine: '',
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
      async waitClosed(timeoutMs = 3000) {
        const started = Date.now();
        while (!client.closed) {
          if (Date.now() - started > timeoutMs) throw new Error('timeout waiting for close');
          await tick(10);
        }
      },
    };
    let buffer = Buffer.alloc(0);
    let upgraded = false;
    socket.on('connect', () => {
      socket.write([
        'GET /api/device/socket HTTP/1.1',
        `Host: 127.0.0.1:${port}`,
        'Upgrade: websocket',
        'Connection: Upgrade',
        `Sec-WebSocket-Key: ${key}`,
        'Sec-WebSocket-Version: 13',
        ...(origin ? [`Origin: ${origin}`] : []),
        '',
        '',
      ].join('\r\n'));
    });
    socket.on('data', (chunk) => {
      if (!upgraded) {
        buffer = Buffer.concat([buffer, chunk]);
        const split = buffer.indexOf('\r\n\r\n');
        if (split < 0) return;
        client.statusLine = buffer.slice(0, split).toString('utf8').split('\r\n')[0];
        upgraded = true;
        const rest = buffer.slice(split + 4);
        buffer = Buffer.alloc(0);
        resolve(client);
        if (rest.length) socket.emit('data', rest);
        return;
      }
      let events;
      try { events = parser.push(chunk); } catch { return; }
      for (const ev of events) {
        if (ev.type === 'message') {
          try { client.messages.push(JSON.parse(ev.data)); } catch { /* ignore */ }
        } else if (ev.type === 'ping') {
          socket.write(encodeWsFrame(ev.data, { opcode: 10, mask: true }));
        } else if (ev.type === 'close') {
          client.closed = true;
        }
      }
    });
    socket.on('close', () => { client.closed = true; });
    socket.on('error', (err) => { if (!upgraded) reject(err); client.closed = true; });
  });
}

async function createAndActivate(service, name = 'Rahim tablet') {
  const created = await service.adminCreate({ name, expiresAt: null });
  assert.equal(created.status, 200, JSON.stringify(created.payload));
  const activated = await service.activate(
    { key: created.payload.key, installationId: 'install-1' }, { ip: '10.0.0.1' });
  assert.equal(activated.status, 200, JSON.stringify(activated.payload));
  return {
    key: created.payload.key,
    token: activated.payload.token,
    device: activated.payload.device,
  };
}

test('ws codec: accept key, masked text, fragmentation, ping, rejects', () => {
  assert.equal(wsAcceptKey('dGhlIHNhbXBsZSBub25jZQ=='), 's3pPLMBiTxaQ9kYGzzhZRbK+xOo=');
  const parser = new WsFrameParser({ requireMask: true, maxPayload: 1024 });
  const events = parser.push(encodeWsFrame('hello', { opcode: 1, mask: true }));
  assert.deepEqual(events, [{ type: 'message', data: 'hello' }]);
  // Fragmented text message reassembles.
  const p2 = new WsFrameParser({ requireMask: true, maxPayload: 1024 });
  assert.deepEqual(p2.push(encodeWsFrame('hel', { opcode: 1, fin: false, mask: true })), []);
  assert.deepEqual(
    p2.push(encodeWsFrame('lo', { opcode: 0, fin: true, mask: true })),
    [{ type: 'message', data: 'hello' }]);
  // Ping surfaces for pong reply.
  const p3 = new WsFrameParser({ requireMask: true, maxPayload: 1024 });
  const pingEvents = p3.push(encodeWsFrame('x', { opcode: 9, mask: true }));
  assert.equal(pingEvents[0].type, 'ping');
  // Unmasked client frame is a protocol error.
  const p4 = new WsFrameParser({ requireMask: true, maxPayload: 1024 });
  assert.throws(() => p4.push(encodeWsFrame('hello', { opcode: 1, mask: false })));
  // Oversized message rejected.
  const p5 = new WsFrameParser({ requireMask: true, maxPayload: 4 });
  assert.throws(() => p5.push(encodeWsFrame('hello world', { opcode: 1, mask: true })));
  // Extended lengths round-trip.
  const big = 'a'.repeat(300);
  const p6 = new WsFrameParser({ requireMask: true, maxPayload: 4096 });
  assert.deepEqual(p6.push(encodeWsFrame(big, { opcode: 1, mask: true })),
    [{ type: 'message', data: big }]);
});

test('admin auth: session token ok, API key rejected; bad origin rejected', async () => {
  const world = await makeWorld();
  try {
    const badOrigin = await wsClient(world.port, { origin: 'https://evil.example.com' });
    assert.match(badOrigin.statusLine, /403/);
    badOrigin.close();

    const apiKeyClient = await wsClient(world.port, { origin: `http://127.0.0.1:${world.port}` });
    assert.match(apiKeyClient.statusLine, /101/);
    apiKeyClient.send({ type: 'auth', role: 'admin', token: 'the-api-key' });
    const err = await apiKeyClient.waitFor((m) => m.type === 'auth_error', 'auth_error');
    assert.equal(err.code, 'unauthorized');
    await apiKeyClient.waitClosed();

    const admin = await wsClient(world.port, { origin: `http://127.0.0.1:${world.port}` });
    admin.send({ type: 'auth', role: 'admin', token: 'admin-session-token' });
    const ok = await admin.waitFor((m) => m.type === 'auth_ok', 'admin auth_ok');
    assert.equal(ok.role, 'admin');
    admin.close();
  } finally { await world.close(); }
});

test('presence: device connect online in Admin, multi-socket, last close offline', async () => {
  const world = await makeWorld();
  try {
    const { token, device } = await createAndActivate(world.service);
    const admin = await wsClient(world.port, { origin: `http://127.0.0.1:${world.port}` });
    admin.send({ type: 'auth', role: 'admin', token: 'admin-session-token' });
    await admin.waitFor((m) => m.type === 'auth_ok', 'admin auth_ok');

    const panel1 = await wsClient(world.port);
    panel1.send({ type: 'auth', role: 'device', token });
    const authOk = await panel1.waitFor((m) => m.type === 'auth_ok', 'device auth_ok');
    assert.equal(authOk.device.id, device.id);
    const onlineMsg = await admin.waitFor(
      (m) => m.type === 'device_updated' && m.device.id === device.id && m.device.online === true,
      'admin online update');
    assert.ok(onlineMsg.device.lastSeenAt);
    panel1.send({ type: 'location', location: {
      status: 'granted', latitude: 23.8103, longitude: 90.4125,
      accuracy: 20, timestamp: Date.now(),
    } });
    const locationMsg = await admin.waitFor(
      (m) => m.type === 'device_updated' && m.device.id === device.id
        && m.device.lastLocation?.status === 'granted',
      'admin location update');
    assert.equal(locationMsg.device.lastLocation.latitude, 23.8103);

    const panel2 = await wsClient(world.port);
    panel2.send({ type: 'auth', role: 'device', token });
    await panel2.waitFor((m) => m.type === 'auth_ok', 'second device auth_ok');
    panel1.close();
    await tick(120);
    let list = await world.service.adminList();
    assert.equal(list.payload.devices[0].online, true, 'still online with one socket left');

    admin.messages.length = 0;
    panel2.close();
    const offlineMsg = await admin.waitFor(
      (m) => m.type === 'device_updated' && m.device.id === device.id && m.device.online === false,
      'admin offline update');
    assert.ok(offlineMsg.device.lastSeenAt, 'last_seen persisted on close');
    list = await world.service.adminList();
    assert.equal(list.payload.devices[0].online, false);
    admin.close();
  } finally { await world.close(); }
});

test('work event and account heartbeat reach Admin socket without refresh', async () => {
  const world = await makeWorld();
  try {
    const { token, device } = await createAndActivate(world.service);
    const admin = await wsClient(world.port, { origin: `http://127.0.0.1:${world.port}` });
    admin.send({ type: 'auth', role: 'admin', token: 'admin-session-token' });
    await admin.waitFor((m) => m.type === 'auth_ok', 'admin auth_ok');
    admin.messages.length = 0;

    const ev = await world.service.event(token, { type: 'autofill', eventId: 'evt-1' });
    assert.equal(ev.status, 200);
    const msg = await admin.waitFor(
      (m) => m.type === 'device_updated' && m.device.id === device.id
        && m.device.counts.work === 1,
      'admin work update');
    assert.equal(msg.device.counts.work, 1);
    admin.close();
  } finally { await world.close(); }
});

test('instant control: off blocks panel socket, on unblocks, regenerate replaces', async () => {
  const world = await makeWorld();
  try {
    const { token, device } = await createAndActivate(world.service);
    const panel = await wsClient(world.port);
    panel.send({ type: 'auth', role: 'device', token });
    await panel.waitFor((m) => m.type === 'auth_ok', 'device auth_ok');
    panel.messages.length = 0;

    await world.service.adminPatch(device.id, { status: 'off' });
    const offMsg = await panel.waitFor(
      (m) => m.type === 'device_status' && m.code === 'device_off', 'off push');
    assert.equal(offMsg.ok, false);

    await world.service.adminPatch(device.id, { status: 'active' });
    const onMsg = await panel.waitFor(
      (m) => m.type === 'device_status' && m.ok === true, 'on push');
    assert.equal(onMsg.device.status, 'active');

    const regen = await world.service.adminRegenerate(device.id);
    assert.equal(regen.status, 200);
    const replaced = await panel.waitFor(
      (m) => m.type === 'device_status' && m.code === 'device_replaced', 'replaced push');
    assert.equal(replaced.ok, false);
    await panel.waitClosed();
  } finally { await world.close(); }
});

test('off device socket auth is accepted blocked, then unblocked live', async () => {
  const world = await makeWorld();
  try {
    const { token, device } = await createAndActivate(world.service);
    await world.service.adminPatch(device.id, { status: 'off' });
    const panel = await wsClient(world.port);
    panel.send({ type: 'auth', role: 'device', token });
    const status = await panel.waitFor(
      (m) => m.type === 'device_status' && m.code === 'device_off', 'blocked status on auth');
    assert.equal(status.ok, false);
    assert.equal(panel.closed, false, 'socket stays open for unblock push');
    await world.service.adminPatch(device.id, { status: 'active' });
    await panel.waitFor((m) => m.type === 'device_status' && m.ok === true, 'unblock push');
    panel.close();
  } finally { await world.close(); }
});

test('bad device token rejected; no-auth socket times out', async () => {
  const world = await makeWorld();
  try {
    const bad = await wsClient(world.port);
    bad.send({ type: 'auth', role: 'device', token: 'not-a-token' });
    const err = await bad.waitFor((m) => m.type === 'auth_error', 'auth_error');
    assert.equal(err.code, 'token_invalid');
    await bad.waitClosed();

    const silent = await wsClient(world.port);
    await silent.waitClosed(3000);
  } finally { await world.close(); }
});

test('re-activation replaces old panel socket', async () => {
  const world = await makeWorld();
  try {
    const { key, token } = await createAndActivate(world.service);
    const panel = await wsClient(world.port);
    panel.send({ type: 'auth', role: 'device', token });
    await panel.waitFor((m) => m.type === 'auth_ok', 'device auth_ok');
    const again = await world.service.activate(
      { key, installationId: 'install-2' }, { ip: '10.0.0.2' });
    assert.equal(again.status, 200);
    await panel.waitFor(
      (m) => m.type === 'device_status' && m.code === 'device_replaced', 'replaced push');
    await panel.waitClosed();
  } finally { await world.close(); }
});
