// AI socket tests (offline, injected fake generate handlers, raw net
// WebSocket client — no new dependencies). The fakes stand in for
// handleGenerate/handleGenerateStream: they call opts.onReserved()
// where the real handlers call usage.checkAndReserve, and
// opts.onStage('generating') where the real backend queue slot is
// acquired, so accepted/progress ordering is exercised end to end.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { encodeWsFrame, WsFrameParser } from '../src/device-socket.mjs';

process.env.GEMINIWEB_DATA_DIR = fs.mkdtempSync(
  path.join(os.tmpdir(), 'geminiweb-ai-socket-'));
const { createAiSocketHub } = await import('../src/ai-socket.mjs');

const PNG_1X1_B64 =
  'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==';
const tick = (ms = 30) => new Promise((r) => setTimeout(r, ms));

function sseResponse(blocks) {
  return new Response(blocks.map((b) => `data: ${b}\n\n`).join(''), {
    headers: { 'Content-Type': 'text/event-stream' },
  });
}

async function makeWorld(overrides = {}) {
  const calls = {
    generate: [],
    generateStream: [],
    recordStreamUsage: [],
    reserve: 0,
  };
  const hub = createAiSocketHub({
    validateToken: (token) => token === 'good-token',
    validateDeviceToken: async (deviceToken) => (deviceToken === 'good-device'
      ? { ok: true, device: { id: 'dev-1' } }
      : {
        ok: false,
        status: 403,
        payload: { ok: false, code: 'device_off', error: 'This device is turned off.' },
      }),
    requireBackend: async () => {},
    getLiveModels: async () => ['gemini-3.6-flash'],
    scheduleBackendStateBackup: () => {},
    recordStreamUsage: (info, text, thoughts) => {
      calls.recordStreamUsage.push({ info, text, thoughts });
    },
    handleGenerate: async (parsed, opts) => {
      calls.generate.push({ parsed, opts });
      calls.reserve += 1;
      opts.onReserved?.();
      opts.onStage?.('generating');
      return {
        payload: {
          success: true,
          mode: opts.fast ? 'fast_binary' : 'standard',
          model: 'gemini-3.6-flash',
          thinking_mode: 'off',
          thinking_enabled: false,
          temporary: true,
          thoughts: 'thinking bits',
          images_processed: parsed.images.length,
          duration_ms: 5,
          text: `echo: ${parsed.prompt}`,
        },
        headers: {},
      };
    },
    handleGenerateStream: async (parsed, opts) => {
      calls.generateStream.push({ parsed, opts });
      calls.reserve += 1;
      opts.onReserved?.();
      opts.onStage?.('generating');
      return {
        response: sseResponse([
          JSON.stringify({ choices: [{ delta: { reasoning_content: 'tho' }, finish_reason: null }] }),
          JSON.stringify({ choices: [{ delta: { content: 'hel' }, finish_reason: null }] }),
          JSON.stringify({ choices: [{ delta: { content: 'lo', reasoning_content: 'ught' }, finish_reason: 'stop' }] }),
          '[DONE]',
        ]),
        headers: {},
        activeModel: 'gemini-3.6-flash',
        promptTokens: 7,
        thinking_mode: 'off',
        thinking_enabled: false,
        temporary: true,
      };
    },
    authTimeoutMs: 2000,
    pingIntervalMs: 60_000,
    ...overrides,
  });
  const server = http.createServer((req, res) => { res.writeHead(404); res.end(); });
  server.on('upgrade', (req, socket, head) => {
    const url = new URL(req.url, 'http://localhost');
    if (url.pathname === '/api/ai/socket') hub.handleUpgrade(req, socket, head);
    else socket.destroy();
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const port = server.address().port;
  return {
    hub, server, port, calls,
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
      closeCode: null,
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
        'GET /api/ai/socket HTTP/1.1',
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
          client.closeCode = ev.code;
        }
      }
    });
    socket.on('close', () => { client.closed = true; });
    socket.on('error', (err) => { if (!upgraded) reject(err); client.closed = true; });
  });
}

async function authedClient(world, auth = { type: 'auth', token: 'good-token', deviceToken: '' }) {
  const client = await wsClient(world.port);
  assert.match(client.statusLine, /101/);
  client.send(auth);
  await client.waitFor((m) => m.type === 'auth_ok', 'auth_ok');
  return client;
}

test('auth ok + ping/pong; bad origin rejected at upgrade', async () => {
  const world = await makeWorld();
  try {
    const badOrigin = await wsClient(world.port, { origin: 'https://evil.example.com' });
    assert.match(badOrigin.statusLine, /403/);
    badOrigin.close();

    const client = await authedClient(world);
    client.send({ type: 'ping' });
    await client.waitFor((m) => m.type === 'pong', 'pong');
    client.close();
  } finally { await world.close(); }
});

test('auth bad token and generate-before-auth: auth_error + close 1008', async () => {
  const world = await makeWorld();
  try {
    const bad = await wsClient(world.port);
    bad.send({ type: 'auth', token: 'wrong', deviceToken: '' });
    const err = await bad.waitFor((m) => m.type === 'auth_error', 'auth_error');
    assert.equal(err.code, 'unauthorized');
    await bad.waitClosed();
    assert.equal(bad.closeCode, 1008);

    const early = await wsClient(world.port);
    early.send({ type: 'generate', id: 'x1', prompt: 'hi' });
    const err2 = await early.waitFor((m) => m.type === 'auth_error', 'auth_error');
    assert.equal(err2.code, 'unauthorized');
    await early.waitClosed();
    assert.equal(early.closeCode, 1008);
    assert.equal(world.calls.generate.length, 0);
  } finally { await world.close(); }
});

test('device token: invalid rejected with device code, valid accepted', async () => {
  const world = await makeWorld();
  try {
    const bad = await wsClient(world.port);
    bad.send({ type: 'auth', token: 'good-token', deviceToken: 'bad-device' });
    const err = await bad.waitFor((m) => m.type === 'auth_error', 'auth_error');
    assert.equal(err.code, 'device_off');
    await bad.waitClosed();
    assert.equal(bad.closeCode, 1008);

    const good = await authedClient(world, {
      type: 'auth', token: 'good-token', deviceToken: 'good-device',
    });
    good.close();
  } finally { await world.close(); }
});

test('stream generate: accepted/progress/chunk deltas/done, usage recorded', async () => {
  const world = await makeWorld();
  try {
    const client = await authedClient(world);
    client.messages.length = 0;
    client.send({
      type: 'generate', id: 's1', fast: true, model: 'gemini-auto',
      prompt: 'hello', thinking_mode: 'off', thinking: false,
      json_mode: false, temporary: true, stream: true, images: [],
    });
    const done = await client.waitFor((m) => m.type === 'done' && m.id === 's1', 'done');
    const types = client.messages.map((m) => (m.type === 'progress' ? `progress:${m.stage}` : m.type));
    assert.deepEqual(types, [
      'accepted', 'progress:queued', 'progress:generating',
      'chunk', 'chunk', 'chunk', 'done',
    ]);
    const chunks = client.messages.filter((m) => m.type === 'chunk');
    assert.deepEqual(chunks.map((c) => [c.text, c.thoughts]), [
      ['', 'tho'], ['hel', ''], ['lo', 'ught'],
    ]);
    assert.equal(done.text, 'hello');
    assert.equal(done.thoughts, 'thought');
    assert.equal(done.model, 'gemini-3.6-flash');
    assert.equal(done.thinking_mode, 'off');
    assert.equal(done.thinking_enabled, false);
    assert.equal(done.temporary, true);
    assert.equal(done.images_processed, 0);
    assert.ok(done.duration_ms >= 1);
    // Queue/rate-limit reuse: the stream handler ran once with the
    // reserve callback, live models, fast flag and an abort signal.
    assert.equal(world.calls.generateStream.length, 1);
    assert.equal(world.calls.reserve, 1);
    const { opts } = world.calls.generateStream[0];
    assert.equal(opts.fast, true);
    assert.deepEqual(opts.liveModels, ['gemini-3.6-flash']);
    assert.equal(typeof opts.onReserved, 'function');
    assert.ok(opts.signal instanceof AbortSignal);
    assert.equal(world.calls.recordStreamUsage.length, 1);
    assert.equal(world.calls.recordStreamUsage[0].text, 'hello');
    assert.equal(world.calls.recordStreamUsage[0].thoughts, 'thought');
    assert.equal(world.calls.recordStreamUsage[0].info.activeModel, 'gemini-3.6-flash');
    client.close();
  } finally { await world.close(); }
});

test('non-stream generate: messages flatten + images staged, done fields', async () => {
  const world = await makeWorld();
  try {
    const client = await authedClient(world);
    client.send({
      type: 'generate', id: 'n1', fast: false, model: 'gemini-3.6-flash',
      messages: [
        { role: 'system', content: 'be brief' },
        {
          role: 'user',
          content: [
            { type: 'text', text: 'read this' },
            { type: 'image_url', image_url: { url: `data:image/png;base64,${PNG_1X1_B64}` } },
          ],
        },
      ],
      thinking_mode: 'off', thinking: false, json_mode: true,
      json_schema: { type: 'object' }, temporary: false, stream: false,
      images: [PNG_1X1_B64],
    });
    const done = await client.waitFor((m) => m.type === 'done' && m.id === 'n1', 'done');
    assert.equal(world.calls.generate.length, 1);
    const { parsed, opts } = world.calls.generate[0];
    assert.equal(parsed.prompt, 'SYSTEM: be brief\n\nUSER: read this');
    assert.equal(parsed.images.length, 2);
    assert.equal(parsed.jsonMode, true);
    assert.deepEqual(parsed.jsonSchema, { type: 'object' });
    assert.equal(parsed.temporary, false);
    assert.equal(opts.fast, false);
    assert.equal(done.images_processed, 2);
    assert.match(done.text, /echo: SYSTEM: be brief/);
    assert.equal(done.thoughts, 'thinking bits');
    // No chunks on the non-stream path.
    assert.equal(client.messages.some((m) => m.type === 'chunk'), false);
    client.close();
  } finally { await world.close(); }
});

test('validation error: no accepted, handler not called, error terminal', async () => {
  const world = await makeWorld();
  try {
    const client = await authedClient(world);
    client.messages.length = 0;
    client.send({ type: 'generate', id: 'v1', prompt: '   ', stream: false });
    const err = await client.waitFor((m) => m.type === 'error' && m.id === 'v1', 'error');
    assert.equal(err.error.status, 400);
    assert.ok(err.error.message);
    assert.equal(client.messages.some((m) => m.type === 'accepted'), false);
    assert.equal(world.calls.generate.length, 0);
    client.close();
  } finally { await world.close(); }
});

test('rate-limit reserve failure: no accepted, 429 error terminal once', async () => {
  const world = await makeWorld({
    handleGenerateStream: async (parsed, opts) => {
      // The real handler throws from checkReserveOrThrow before any
      // onReserved call when the reserve is refused.
      throw Object.assign(new Error('Gateway RPM rate limit exceeded (60 requests/min).'), {
        status: 429, code: 'RATE_LIMIT_EXCEEDED',
      });
    },
  });
  try {
    const client = await authedClient(world);
    client.messages.length = 0;
    client.send({ type: 'generate', id: 'r1', prompt: 'hi', stream: true });
    const err = await client.waitFor((m) => m.type === 'error' && m.id === 'r1', 'error');
    assert.equal(err.error.status, 429);
    assert.equal(err.error.code, 'RATE_LIMIT_EXCEEDED');
    await tick(80);
    assert.equal(client.messages.some((m) => m.type === 'accepted'), false);
    assert.equal(client.messages.filter((m) => m.type === 'error').length, 1);
    assert.equal(client.messages.some((m) => m.type === 'done'), false);
    client.close();
  } finally { await world.close(); }
});

test('error terminal exactly once after accepted', async () => {
  const world = await makeWorld({
    handleGenerate: async (parsed, opts) => {
      opts.onReserved?.();
      throw Object.assign(new Error('upstream exploded'), {
        status: 502, code: 'GENERATION_ERROR',
      });
    },
  });
  try {
    const client = await authedClient(world);
    client.messages.length = 0;
    client.send({ type: 'generate', id: 'e1', prompt: 'hi', stream: false });
    const err = await client.waitFor((m) => m.type === 'error' && m.id === 'e1', 'error');
    assert.equal(err.error.code, 'GENERATION_ERROR');
    assert.equal(err.error.status, 502);
    await tick(80);
    assert.equal(client.messages.filter((m) => m.type === 'error' && m.id === 'e1').length, 1);
    assert.equal(client.messages.some((m) => m.type === 'done'), false);
    assert.equal(client.messages.filter((m) => m.type === 'accepted').length, 1);
    client.close();
  } finally { await world.close(); }
});

test('busy: second generate while active errors busy, first completes', async () => {
  let releaseFirst;
  const world = await makeWorld({
    handleGenerate: async (parsed, opts) => {
      opts.onReserved?.();
      opts.onStage?.('generating');
      await new Promise((r) => { releaseFirst = r; });
      return {
        payload: {
          model: 'gemini-3.6-flash', thinking_mode: 'off', thinking_enabled: false,
          temporary: true, thoughts: '', images_processed: 0, duration_ms: 5,
          text: 'first done',
        },
        headers: {},
      };
    },
  });
  try {
    const client = await authedClient(world);
    client.send({ type: 'generate', id: 'b1', prompt: 'one', stream: false });
    await client.waitFor((m) => m.type === 'accepted' && m.id === 'b1', 'accepted b1');
    client.send({ type: 'generate', id: 'b2', prompt: 'two', stream: false });
    const busy = await client.waitFor((m) => m.type === 'error' && m.id === 'b2', 'busy');
    assert.equal(busy.error.code, 'busy');
    assert.ok(busy.error.status >= 400);
    // The active request is untouched by the busy rejection.
    assert.equal(client.messages.some((m) => m.type === 'done' || (m.type === 'error' && m.id === 'b1')), false);
    releaseFirst();
    const done = await client.waitFor((m) => m.type === 'done' && m.id === 'b1', 'done b1');
    assert.equal(done.text, 'first done');
    await tick(50);
    assert.equal(client.messages.filter((m) => m.id === 'b2').length, 1);
    client.close();
  } finally { await world.close(); }
});

test('cancel: aborts upstream stream, terminal error code cancelled once', async () => {
  let upstreamCancelled = false;
  let seenSignal = null;
  const world = await makeWorld({
    handleGenerateStream: async (parsed, opts) => {
      seenSignal = opts.signal;
      opts.onReserved?.();
      opts.onStage?.('generating');
      const body = new ReadableStream({
        start(controller) {
          controller.enqueue(new TextEncoder().encode(
            `data: ${JSON.stringify({ choices: [{ delta: { content: 'par' }, finish_reason: null }] })}\n\n`));
          // Then silence: a running generation with no more deltas.
        },
        cancel() { upstreamCancelled = true; },
      });
      return {
        response: new Response(body, { headers: { 'Content-Type': 'text/event-stream' } }),
        headers: {},
        activeModel: 'gemini-3.6-flash',
        promptTokens: 3,
        thinking_mode: 'off',
        thinking_enabled: false,
        temporary: true,
      };
    },
  });
  try {
    const client = await authedClient(world);
    client.send({ type: 'generate', id: 'c1', prompt: 'hi', stream: true });
    await client.waitFor((m) => m.type === 'chunk' && m.id === 'c1', 'chunk');
    client.send({ type: 'cancel', id: 'c1' });
    const err = await client.waitFor((m) => m.type === 'error' && m.id === 'c1', 'cancelled');
    assert.equal(err.error.code, 'cancelled');
    assert.equal(seenSignal.aborted, true);
    await tick(80);
    assert.equal(upstreamCancelled, true);
    assert.equal(client.messages.filter((m) => m.type === 'error' && m.id === 'c1').length, 1);
    assert.equal(client.messages.some((m) => m.type === 'done'), false);
    client.close();
  } finally { await world.close(); }
});
