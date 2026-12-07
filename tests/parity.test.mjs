// Server-level shape tests: original geminiweb/magpie backend behavior
// (geminiwebapi is only the shell). Mock binary backend, no network.
import test, { after, before } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const BACKEND_PORT = 18086;
const SERVER_PORT = 18087;
const BASE = `http://127.0.0.1:${SERVER_PORT}`;
const PASSWORD = 'parity-test-password';
const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'geminiweb-parity-'));
const rootDir = path.dirname(path.dirname(fileURLToPath(import.meta.url)));

fs.mkdirSync(tmpDir, { recursive: true });
fs.writeFileSync(path.join(tmpDir, 'config.json'), JSON.stringify({
  host: '127.0.0.1', port: BACKEND_PORT, log_requests: false,
  multi_turn: false, temporary_chat: true,
}));
fs.writeFileSync(path.join(tmpDir, 'secrets.json'), JSON.stringify({
  apiKey: 'mock-key', adminToken: 'mock-admin',
}));
const stubBinary = path.join(tmpDir, 'stub-binary.mjs');
fs.writeFileSync(stubBinary, '// stub\n');

const mock = http.createServer((req, res) => {
  const chunks = [];
  req.on('data', (c) => chunks.push(c));
  req.on('end', () => {
    if (req.url === '/v1/models') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({
        data: [{ id: 'gemini-3.6-flash' }, { id: 'gemini-3.6-flash-thinking' }, { id: 'gemini-4-hydrogen' }],
      }));
      return;
    }
    if (req.url === '/') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ version: 'mock-1.0', capabilities: { account_proxy_binding: true } }));
      return;
    }
    if (req.url === '/v1/chat/completions') {
      const body = JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}');
      const text = (body.messages?.[0]?.content || [])
        .filter((p) => p.type === 'text').map((p) => p.text).join(' ');
      if (body.stream) {
        res.writeHead(200, { 'Content-Type': 'text/event-stream' });
        const chunk = (delta) => `data: ${JSON.stringify({
          id: 'chatcmpl-mock', object: 'chat.completion.chunk', created: 1,
          model: body.model,
          choices: [{ index: 0, delta, finish_reason: null }],
        })}\n\n`;
        res.write(chunk({ reasoning_content: 'mock thoughts' }));
        res.write(chunk({ content: `echo: ${text}` }));
        res.end('data: [DONE]\n\n');
        return;
      }
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({
        id: 'chatcmpl-mock', object: 'chat.completion', created: 1, model: body.model,
        choices: [{
          index: 0,
          message: { role: 'assistant', content: `echo: ${text}`, reasoning_content: 'mock thoughts' },
          finish_reason: 'stop',
        }],
        usage: { prompt_tokens: 99, completion_tokens: 99, total_tokens: 198 },
      }));
      return;
    }
    res.writeHead(404);
    res.end();
  });
});

let serverProc = null;
before(async () => {
  await new Promise((resolve) => mock.listen(BACKEND_PORT, '127.0.0.1', resolve));
  serverProc = spawn(process.execPath, [path.join(rootDir, 'server.mjs')], {
    env: {
      ...process.env,
      PORT: String(SERVER_PORT),
      APP_PASSWORD: PASSWORD,
      GEMINIWEB_DATA_DIR: tmpDir,
      GEMINIWEB_BACKEND_PORT: String(BACKEND_PORT),
      GEMINIWEB_BINARY_PATH: stubBinary,
      MONGODB_URI: '',
      MONGO_URL: '',
      MONGO_PUBLIC_URL: '',
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  const deadline = Date.now() + 15000;
  while (Date.now() < deadline) {
    try {
      const res = await fetch(`${BASE}/api/health`);
      if (res.ok) return;
    } catch { /* not up yet */ }
    await new Promise((r) => setTimeout(r, 200));
  }
  throw new Error('server did not start');
});
after(async () => {
  if (serverProc) serverProc.kill('SIGTERM');
  await new Promise((resolve) => mock.close(resolve));
});

const auth = { Authorization: `Bearer ${PASSWORD}` };
const jsonAuth = { ...auth, 'Content-Type': 'application/json' };

test('health is the original shape with backend version', async () => {
  const res = await fetch(`${BASE}/api/health`);
  assert.equal(res.status, 200);
  const body = await res.json();
  assert.equal(body.status, 'ok');
  assert.equal(body.maxUploadBytes, 20000000);
  assert.equal(body.maxSingleFileBytes, 20000000);
  assert.ok('backend' in body);
  assert.ok(body.backendVersion);
});

test('401 body: gateway detail shape, OpenAI error shape on protocol', async () => {
  const admin = await fetch(`${BASE}/api/admin/usage`);
  assert.equal(admin.status, 401);
  assert.deepEqual(await admin.json(), { detail: 'Invalid APP_PASSWORD.' });
  const models = await fetch(`${BASE}/v1/models`);
  assert.equal(models.status, 401);
  assert.deepEqual(await models.json(), {
    error: {
      message: 'Invalid APP_PASSWORD.', type: 'authentication_error',
      param: null, code: 'invalid_api_key',
    },
  });
  const gen = await fetch(`${BASE}/api/generate`, { method: 'POST' });
  assert.equal(gen.status, 401);
  assert.deepEqual(await gen.json(), { detail: 'Invalid APP_PASSWORD.' });
});

test('login issues original-format token; X-Admin-Token accepted', async () => {
  const bad = await fetch(`${BASE}/api/login`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ password: 'wrong' }),
  });
  assert.equal(bad.status, 401);
  assert.deepEqual(await bad.json(), { detail: 'Invalid APP_PASSWORD.' });

  const res = await fetch(`${BASE}/api/login`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ password: ` ${PASSWORD} ` }),
  });
  assert.equal(res.status, 200);
  const body = await res.json();
  assert.equal(body.ok, true);
  assert.match(body.adminToken, /^\d{13}\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/);
  assert.match(res.headers.get('set-cookie'), /gateway_session=/);
  assert.match(res.headers.get('set-cookie'), /SameSite=Lax/);

  const viaHeader = await fetch(`${BASE}/api/admin/usage`, {
    headers: { 'X-Admin-Token': body.adminToken },
  });
  assert.equal(viaHeader.status, 200);
  const viaKey = await fetch(`${BASE}/v1/models?key=${PASSWORD}`);
  assert.equal(viaKey.status, 200);
  const viaApiKey = await fetch(`${BASE}/v1/models`, { headers: { 'x-api-key': PASSWORD } });
  assert.equal(viaApiKey.status, 200);
  // ?key= is deprecated to API-key-only: it never opens Admin.
  const adminViaKey = await fetch(`${BASE}/api/admin/usage?key=${PASSWORD}`);
  assert.equal(adminViaKey.status, 401);
  const adminViaGoog = await fetch(`${BASE}/api/admin/usage`, {
    headers: { 'x-goog-api-key': PASSWORD },
  });
  assert.equal(adminViaGoog.status, 200);
});

test('models: ALL backend models shown, nothing hidden, accountSlot string, thinking catalog', async () => {
  const res = await fetch(`${BASE}/api/models`, { headers: auth });
  const body = await res.json();
  assert.deepEqual(body.models.map((m) => m.id),
    ['gemini-3.6-flash', 'gemini-3.6-flash-thinking', 'gemini-4-hydrogen']);
  assert.equal(body.liveDiscovered, true);
  assert.equal(body.accountSlot, '');
  assert.equal(body.defaultModel, 'gemini-3.6-flash');
  assert.equal(body.thinkingModes[0].label, 'Off (Direct Fast)');
  assert.ok(body.thinkingModes[0].description);
  assert.equal(body.models[0].usage.modelId, 'gemini-3.6-flash');

  const openai = await (await fetch(`${BASE}/v1/models`, { headers: auth })).json();
  assert.deepEqual(openai.data.map((m) => m.id),
    ['gemini-3.6-flash', 'gemini-3.6-flash-thinking', 'gemini-4-hydrogen']);
  assert.equal(openai.data[0].owned_by, 'google-gemini-web');

  const claude = await (await fetch(`${BASE}/claude/v1/models`, { headers: auth })).json();
  assert.equal(claude.data[0].display_name, 'gemini-3.6-flash');
  assert.match(claude.data[0].created_at, /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/);
  assert.equal(claude.first_id, 'gemini-3.6-flash');

  const gemini = await (await fetch(`${BASE}/v1beta/models`, { headers: auth })).json();
  assert.equal(gemini.models[0].name, 'models/gemini-3.6-flash');
  const single = await fetch(`${BASE}/v1beta/models/gemini-4-hydrogen`, { headers: auth });
  assert.equal(single.status, 200);
  const missing = await fetch(`${BASE}/v1beta/models/gemini-2.5-flash`, { headers: auth });
  assert.equal(missing.status, 404);
  assert.deepEqual(await missing.json(), {
    error: { code: 404, message: 'Model models/gemini-2.5-flash not found.', status: 'NOT_FOUND' },
  });
});

test('generate: shape, payload_bytes, rate-limit headers', async () => {
  const res = await fetch(`${BASE}/api/generate`, {
    method: 'POST', headers: jsonAuth,
    body: JSON.stringify({ prompt: 'say hi' }),
  });
  assert.equal(res.status, 200);
  assert.equal(res.headers.get('x-ratelimit-model'), 'gemini-3.6-flash');
  assert.ok(res.headers.get('x-ratelimit-limit-requests'));
  const body = await res.json();
  assert.deepEqual(Object.keys(body), [
    'success', 'mode', 'model', 'thinking_mode', 'thinking_enabled',
    'temporary', 'thoughts', 'images_processed', 'payload_bytes',
    'duration_ms', 'text',
  ]);
  assert.equal(body.model, 'gemini-3.6-flash');
  assert.equal(body.thinking_mode, 'off');
  assert.equal(body.payload_bytes, Buffer.byteLength(JSON.stringify({ prompt: 'say hi' })));
  assert.equal(body.text, 'echo: say hi');

  const empty = await fetch(`${BASE}/api/generate`, {
    method: 'POST', headers: jsonAuth, body: JSON.stringify({ prompt: '  ' }),
  });
  assert.equal(empty.status, 400);
  assert.deepEqual(await empty.json(), { detail: "prompt is required and must be non-empty." });
});

test('openai: validation, flattening, usage estimates, stream chunks', async () => {
  const noMessages = await fetch(`${BASE}/v1/chat/completions`, {
    method: 'POST', headers: jsonAuth, body: JSON.stringify({}),
  });
  assert.equal(noMessages.status, 400);
  assert.match((await noMessages.json()).error.message, /messages/);

  const empty = await fetch(`${BASE}/v1/chat/completions`, {
    method: 'POST', headers: jsonAuth, body: JSON.stringify({ messages: [] }),
  });
  assert.equal(empty.status, 400);
  assert.equal((await empty.json()).error.message, "Field 'messages' cannot be empty.");

  const res = await fetch(`${BASE}/v1/chat/completions`, {
    method: 'POST', headers: jsonAuth,
    body: JSON.stringify({ messages: [{ role: 'user', content: 'hello there' }] }),
  });
  const body = await res.json();
  assert.equal(body.model, 'gemini-2.5-flash');
  assert.equal(body.choices[0].finish_reason, 'stop');
  assert.equal(body.choices[0].message.reasoning_content, 'mock thoughts');
  assert.equal(body.usage.prompt_tokens, 3); // estimate, not upstream 99

  const stream = await fetch(`${BASE}/v1/chat/completions`, {
    method: 'POST', headers: jsonAuth,
    body: JSON.stringify({ stream: true, messages: [{ role: 'user', content: 'hi' }] }),
  });
  const text = await stream.text();
  const events = text.trim().split('\n\n').filter((e) => e.startsWith('data:'));
  assert.equal(events.length, 5);
  assert.equal(events[4], 'data: [DONE]');
  const c1 = JSON.parse(events[0].slice(6));
  assert.equal(c1.choices[0].delta.role, 'assistant');
  assert.equal(c1.choices[0].finish_reason, null);
  const cReason = JSON.parse(events[1].slice(6));
  assert.equal(cReason.choices[0].delta.reasoning_content, 'mock thoughts');
  const cText = JSON.parse(events[2].slice(6));
  assert.match(cText.choices[0].delta.content, /echo:/);
  const c2 = JSON.parse(events[3].slice(6));
  assert.equal(c2.choices[0].finish_reason, 'stop');
  assert.ok(c2.usage);
});

test('claude: validation shape, count_tokens, message shape', async () => {
  const bad = await fetch(`${BASE}/v1/messages`, {
    method: 'POST', headers: jsonAuth, body: JSON.stringify({ messages: [] }),
  });
  assert.equal(bad.status, 400);
  assert.deepEqual(await bad.json(), {
    type: 'error',
    error: { type: 'invalid_request_error', message: "Field 'messages' must be a non-empty array." },
  });

  const count = await fetch(`${BASE}/v1/messages/count_tokens`, {
    method: 'POST', headers: jsonAuth,
    body: JSON.stringify({ system: 'sys', messages: [{ role: 'user', content: 'hello' }] }),
  });
  assert.deepEqual(await count.json(), { input_tokens: 6 });

  const res = await fetch(`${BASE}/v1/messages`, {
    method: 'POST', headers: jsonAuth,
    body: JSON.stringify({ messages: [{ role: 'user', content: 'hi' }] }),
  });
  const body = await res.json();
  assert.match(body.id, /^msg_[0-9a-f]{24}$/);
  assert.equal(body.stop_reason, 'end_turn');
  assert.equal(body.content[0].type, 'thinking');
  assert.equal(body.usage.input_tokens, 1);
});

test('gemini native: validation, payload, stream single event', async () => {
  const bad = await fetch(`${BASE}/v1beta/models/gemini-3.6-flash:generateContent`, {
    method: 'POST', headers: jsonAuth, body: JSON.stringify({ contents: [] }),
  });
  assert.equal(bad.status, 400);
  assert.deepEqual(await bad.json(), {
    error: { code: 400, message: "Field 'contents' must be a non-empty array.", status: 'INVALID_ARGUMENT' },
  });

  const unsupported = await fetch(`${BASE}/v1beta/models/gemini-3.6-flash:countTokens`, {
    method: 'POST', headers: jsonAuth, body: JSON.stringify({ contents: [{ parts: [{ text: 'x' }] }] }),
  });
  assert.equal(unsupported.status, 404);
  assert.deepEqual(await unsupported.json(), {
    error: { code: 404, message: 'Unsupported action :countTokens.', status: 'NOT_FOUND' },
  });

  const res = await fetch(`${BASE}/v1beta/models/gemini-3.6-flash:generateContent`, {
    method: 'POST', headers: jsonAuth,
    body: JSON.stringify({ contents: [{ role: 'user', parts: [{ text: 'hello' }] }] }),
  });
  const body = await res.json();
  assert.equal(body.candidates[0].content.role, 'model');
  assert.equal(body.candidates[0].finishReason, 'STOP');
  assert.equal(body.modelVersion, 'gemini-3.6-flash');
  assert.ok(body.usageMetadata.thoughtsTokenCount > 0);
  assert.equal(
    body.usageMetadata.totalTokenCount,
    body.usageMetadata.promptTokenCount + body.usageMetadata.candidatesTokenCount +
      body.usageMetadata.thoughtsTokenCount,
  );

  const stream = await fetch(`${BASE}/v1beta/models/gemini-3.6-flash:streamGenerateContent`, {
    method: 'POST', headers: jsonAuth,
    body: JSON.stringify({ contents: [{ role: 'user', parts: [{ text: 'hello' }] }] }),
  });
  const text = await stream.text();
  assert.ok(text.includes('data: {'));
  assert.ok(!text.includes('[DONE]'));
  const geminiEvents = text.trim().split('\n\n')
    .filter((e) => e.startsWith('data:')).map((e) => JSON.parse(e.slice(6)));
  assert.ok(geminiEvents.some((e) => e.candidates?.[0]?.content?.parts?.some((part) => part.thought)));
  assert.equal(geminiEvents.at(-1).candidates[0].finishReason, 'STOP');
});

test('no python-bundle route; identity error shapes + 404/405', async () => {
  const bundle = await fetch(`${BASE}/api/python-bundle`, { headers: auth });
  assert.equal(bundle.status, 404);

  const unauthIdentity = await fetch(`${BASE}/api/nid/guess`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{bad',
  });
  assert.equal(unauthIdentity.status, 401);
  const apiKeyIdentity = await fetch(`${BASE}/api/nid/guess`, {
    method: 'POST', headers: jsonAuth, body: '{bad',
  });
  assert.equal(apiKeyIdentity.status, 401, 'API key alone does not unlock identity');

  const loginRes = await fetch(`${BASE}/api/login`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ password: PASSWORD }),
  });
  assert.equal(loginRes.status, 200);
  const { adminToken } = await loginRes.json();
  const sessionAuth = {
    Authorization: `Bearer ${adminToken}`,
    'Content-Type': 'application/json',
  };

  const badJson = await fetch(`${BASE}/api/nid/guess`, {
    method: 'POST', headers: sessionAuth, body: '{bad',
  });
  assert.equal(badJson.status, 400);
  assert.deepEqual(await badJson.json(),
    { ok: false, error: 'Invalid JSON body.', code: 'bad_request' });

  const noSession = await fetch(`${BASE}/api/nid/validate`, {
    method: 'POST', headers: sessionAuth,
    body: JSON.stringify({ nid: '1234567890' }),
  });
  assert.deepEqual(await noSession.json(),
    { ok: false, error: 'session expired', code: 'bad_session' });

  const notFound = await fetch(`${BASE}/api/nope`, { headers: auth });
  assert.equal(notFound.status, 404);
  assert.deepEqual(await notFound.json(), { detail: 'Not Found' });
  const wrongMethod = await fetch(`${BASE}/api/health`, { method: 'POST', headers: auth });
  assert.equal(wrongMethod.status, 405);
  assert.deepEqual(await wrongMethod.json(), { detail: 'Method Not Allowed' });
});

test('cors narrowed to known origins, allow-headers, exposes rate limits', async () => {
  const unknown = await fetch(`${BASE}/api/health`, {
    method: 'OPTIONS', headers: { Origin: 'https://example.com' },
  });
  assert.equal(unknown.headers.get('access-control-allow-origin'), null);
  const res = await fetch(`${BASE}/api/health`, {
    method: 'OPTIONS',
    headers: {
      Origin: 'https://fc.bhata.gov.bd',
      'Access-Control-Request-Headers': 'x-stream, content-type',
    },
  });
  assert.equal(res.status, 204);
  assert.equal(res.headers.get('access-control-allow-origin'), 'https://fc.bhata.gov.bd');
  assert.match(res.headers.get('access-control-allow-headers'), /X-Epassport-Key/);
  assert.match(res.headers.get('access-control-expose-headers'), /X-RateLimit-Model-Remaining-RPM/);
});
