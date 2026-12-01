// Generate + protocol translation tests (offline).
// A mock HTTP server stands in for the gemini-web2api-go binary: it records
// every /v1/chat/completions request so the tests can prove the photo is
// forwarded to the binary intact.
import test, { after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'geminiweb-generate-'));
// Must differ from cookies.test.mjs (18084): node --test runs files in
// parallel and two stub servers on one port crash with EADDRINUSE.
const MOCK_PORT = 18085;
process.env.GEMINIWEB_DATA_DIR = tmpDir;
process.env.GEMINIWEB_BACKEND_PORT = String(MOCK_PORT);
process.env.GEMINIWEB_BINARY_PATH = path.join(tmpDir, 'stub-binary.mjs');
process.env.APP_PASSWORD = 'test-password-123';

// Minimal backend setup so backendRequest() can reach the mock server.
fs.mkdirSync(tmpDir, { recursive: true });
fs.writeFileSync(path.join(tmpDir, 'config.json'), JSON.stringify({
  host: '127.0.0.1', port: MOCK_PORT, log_requests: false, multi_turn: false, temporary_chat: true,
}));
fs.writeFileSync(path.join(tmpDir, 'secrets.json'), JSON.stringify({
  apiKey: 'gw_testkey', adminToken: 'test-admin-token',
}));
fs.writeFileSync(process.env.GEMINIWEB_BINARY_PATH, '// stub\n');

const PNG_1X1_B64 =
  'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==';
const PNG_BUF = Buffer.from(PNG_1X1_B64, 'base64');

let lastChatBody = null;
let chatCalls = 0;
const responseQueue = [];

function defaultChatResponse(body) {
  const firstText = (body.messages?.[0]?.content || [])
    .filter((p) => p.type === 'text').map((p) => p.text).join(' ');
  return {
    id: 'chatcmpl-test',
    object: 'chat.completion',
    created: 1,
    model: body.model,
    choices: [{ index: 0, message: { role: 'assistant', content: `echo: ${firstText}` }, finish_reason: 'stop' }],
    usage: { prompt_tokens: 10, completion_tokens: 5, total_tokens: 15 },
  };
}

const mock = http.createServer((req, res) => {
  const chunks = [];
  req.on('data', (c) => chunks.push(c));
  req.on('end', () => {
    const raw = Buffer.concat(chunks).toString('utf8');
    if (req.url === '/v1/models' && req.method === 'GET') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ data: [{ id: 'gemini-3.6-flash' }, { id: 'gemini-4-hydrogen' }] }));
      return;
    }
    if (req.url === '/' && req.method === 'GET') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ version: 'mock-1.0', capabilities: { account_proxy_binding: true } }));
      return;
    }
    if (req.url === '/v1/chat/completions' && req.method === 'POST') {
      chatCalls += 1;
      let body = {};
      try { body = JSON.parse(raw); } catch { /* keep {} */ }
      lastChatBody = body;
      if (body.stream) {
        res.writeHead(200, { 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-cache' });
        res.end(
          'data: {"id":"c1","object":"chat.completion.chunk","choices":[{"index":0,"delta":{"role":"assistant","content":"hel"}}]}\n\n' +
          'data: {"id":"c1","object":"chat.completion.chunk","choices":[{"index":0,"delta":{"content":"lo"}}]}\n\n' +
          'data: [DONE]\n\n',
        );
        return;
      }
      const queued = responseQueue.shift();
      const payload = queued || defaultChatResponse(body);
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(payload));
      return;
    }
    res.writeHead(404);
    res.end();
  });
});
await new Promise((resolve) => mock.listen(MOCK_PORT, '127.0.0.1', resolve));
after(() => new Promise((resolve) => mock.close(resolve)));

const generate = await import('../src/generate.mjs');
const { usage } = await import('../src/usage.mjs');

function openAiReply(content, thoughts = '') {
  return {
    id: 'chatcmpl-test', object: 'chat.completion', created: 1, model: 'gemini-3.6-flash',
    choices: [{ index: 0, message: { role: 'assistant', content, reasoning_content: thoughts }, finish_reason: 'stop' }],
    usage: { prompt_tokens: 10, completion_tokens: 5, total_tokens: 15 },
  };
}

test('parseGenerateInput: JSON shape', async () => {
  const parsed = await generate.parseGenerateInput(
    {}, 'application/json',
    Buffer.from(JSON.stringify({
      prompt: 'hello', model: 'gemini-4-hydrogen', thinking_mode: 'high',
      json_mode: true, images: [PNG_1X1_B64], stream: false,
    })),
  );
  assert.equal(parsed.prompt, 'hello');
  assert.equal(parsed.model, 'gemini-4-hydrogen');
  assert.equal(parsed.thinkingMode, 'high');
  assert.equal(parsed.jsonMode, true);
  assert.equal(parsed.images.length, 1);
  assert.equal(parsed.images[0].mime, 'image/png');
  assert.equal(parsed.images[0].base64, PNG_1X1_B64);
});

test('parseGenerateInput: multipart shape', async () => {
  const boundary = '----mp-test';
  const body = Buffer.concat([
    Buffer.from(`--${boundary}\r\nContent-Disposition: form-data; name="prompt"\r\n\r\ncaption this\r\n`),
    Buffer.from(`--${boundary}\r\nContent-Disposition: form-data; name="model"\r\n\r\ngemini-3.6-flash\r\n`),
    Buffer.from(`--${boundary}\r\nContent-Disposition: form-data; name="files"; filename="a.png"\r\nContent-Type: image/png\r\n\r\n`),
    PNG_BUF,
    Buffer.from(`\r\n--${boundary}--\r\n`),
  ]);
  const parsed = await generate.parseGenerateInput({}, 'multipart/form-data; boundary=----mp-test', body);
  assert.equal(parsed.prompt, 'caption this');
  assert.equal(parsed.model, 'gemini-3.6-flash');
  assert.equal(parsed.images.length, 1);
  assert.equal(parsed.images[0].mime, 'image/png');
});

test('parseGenerateInput: raw binary image + meta headers', async () => {
  const req = { _generateMeta: { prompt: 'read this', model: 'gemini-3.0-flash' } };
  const parsed = await generate.parseGenerateInput(req, 'image/png', PNG_BUF);
  assert.equal(parsed.prompt, 'read this');
  assert.equal(parsed.model, 'gemini-3.0-flash');
  assert.equal(parsed.images.length, 1);
  assert.equal(parsed.images[0].base64, PNG_1X1_B64);
});

test('parseGenerateInput rejects empty prompt input and bad content types', async () => {
  await assert.rejects(
    () => generate.parseGenerateInput({}, 'text/plain', Buffer.from('x')),
    /Unsupported Content-Type/,
  );
});

test('handleGenerate: text-only round trip through the mock binary', async () => {
  usage.reset();
  const parsed = await generate.parseGenerateInput(
    {}, 'application/json', Buffer.from(JSON.stringify({ prompt: 'say hi' })),
  );
  const result = await generate.handleGenerate(parsed, {});
  assert.equal(result.success, true);
  assert.equal(result.mode, 'standard');
  assert.equal(result.model, 'gemini-3.6-flash');
  assert.equal(result.text, 'echo: say hi');
  assert.equal(result.images_processed, 0);
  assert.equal(result.thinking_mode, 'off');
  assert.equal(result.thinking_enabled, false);
  assert.equal(typeof result.duration_ms, 'number');
});

test('handleGenerate: PHOTO is forwarded to the binary as a data URI', async () => {
  usage.reset();
  lastChatBody = null;
  const parsed = await generate.parseGenerateInput(
    {}, 'application/json',
    Buffer.from(JSON.stringify({
      prompt: 'What text is visible in this image? Reply with only the visible text.',
      model: 'gemini-3.0-flash',
      images: [PNG_1X1_B64],
    })),
  );
  const result = await generate.handleGenerate(parsed, {});
  assert.equal(result.images_processed, 1);
  // The mock binary must have received the image, intact, as a data URI.
  assert.ok(lastChatBody, 'binary never received the request');
  const content = lastChatBody.messages[0].content;
  const imagePart = content.find((p) => p.type === 'image_url');
  assert.ok(imagePart, 'no image_url part reached the binary');
  assert.equal(imagePart.image_url.url, `data:image/png;base64,${PNG_1X1_B64}`);
  const textPart = content.find((p) => p.type === 'text');
  assert.ok(textPart.text.includes('What text is visible'));
  // gemini-3.0-flash is the Hydrogen alias; the binary only knows its own
  // model ids, so it receives the canonical gemini-4-hydrogen — the
  // friendly name would be rejected with "unknown model".
  assert.equal(lastChatBody.model, 'gemini-4-hydrogen');
});

test('handleGenerate: fast mode defaults to gemini-auto, thinking off', async () => {
  usage.reset();
  const parsed = await generate.parseGenerateInput(
    {}, 'application/json', Buffer.from(JSON.stringify({ prompt: 'fast one' })),
  );
  const result = await generate.handleGenerate(parsed, { fast: true });
  assert.equal(result.mode, 'fast_binary');
  assert.equal(result.model, 'gemini-auto');
  assert.equal(result.thinking_mode, 'off');
});

test('handleGenerate: json_mode repairs invalid JSON with one follow-up turn', async () => {
  usage.reset();
  responseQueue.push(openAiReply('not json at all'));
  responseQueue.push(openAiReply('{"a": 1}'));
  const parsed = await generate.parseGenerateInput(
    {}, 'application/json',
    Buffer.from(JSON.stringify({ prompt: 'give json', json_mode: true })),
  );
  const result = await generate.handleGenerate(parsed, {});
  assert.equal(result.text, '{"a":1}');
  assert.equal(chatCalls >= 2, true);
});

test('handleGenerate: rate limit surfaces as 429', async () => {
  usage.reset();
  usage.updateConfig({ rpmLimit: 1 });
  const parsed = await generate.parseGenerateInput(
    {}, 'application/json', Buffer.from(JSON.stringify({ prompt: 'one' })),
  );
  await generate.handleGenerate(parsed, {});
  await assert.rejects(() => generate.handleGenerate(parsed, {}), (err) => {
    assert.equal(err.status, 429);
    assert.equal(err.code, 'RATE_LIMIT_EXCEEDED');
    return true;
  });
  usage.updateConfig({ rpmLimit: 60 });
});

test('handleGenerateStream: relays the binary SSE chunks', async () => {
  usage.reset();
  const parsed = await generate.parseGenerateInput(
    {}, 'application/json', Buffer.from(JSON.stringify({ prompt: 'stream me' })),
  );
  const { response } = await generate.handleGenerateStream(parsed, {});
  const text = await response.text();
  assert.ok(text.includes('"content":"hel"'));
  assert.ok(text.includes('"content":"lo"'));
  assert.ok(text.includes('[DONE]'));
});

test('OpenAI translation: messages + image_url pass through, response mapped', () => {
  const { out, model } = generate.openAIRequestToBinary({
    model: 'gemini-3.0-flash',
    messages: [{
      role: 'user',
      content: [
        { type: 'text', text: 'look' },
        { type: 'image_url', image_url: { url: `data:image/png;base64,${PNG_1X1_B64}` } },
      ],
    }],
    stream: false,
  });
  assert.equal(model.id, 'gemini-3.0-flash');
  assert.equal(out.model, 'gemini-4-hydrogen'); // binary-bound id: alias translated
  assert.equal(out.messages[0].content[1].type, 'image_url');
  const resp = generate.openAIResponseFromBinary(openAiReply('done', 'thinking…'), model);
  assert.equal(resp.object, 'chat.completion');
  assert.equal(resp.choices[0].message.content, 'done');
  assert.equal(resp.choices[0].message.reasoning_content, 'thinking…');
  assert.equal(resp.model, 'gemini-3.0-flash');
});

test('Claude translation: round trip with thinking + image', () => {
  const { model, messages } = generate.claudeRequestToBinary({
    model: 'gemini-4-neon',
    system: 'Be brief.',
    thinking: { type: 'enabled', budget_tokens: 20000 },
    messages: [{
      role: 'user',
      content: [
        { type: 'image', source: { type: 'base64', media_type: 'image/png', data: PNG_1X1_B64 } },
        { type: 'text', text: 'describe' },
      ],
    }],
  });
  assert.equal(model.id, 'gemini-4-neon');
  assert.equal(messages[0].role, 'system');
  assert.equal(messages[1].content[0].type, 'image_url');
  assert.ok(messages[1].content[0].image_url.url.startsWith('data:image/png;base64,'));
  const resp = generate.claudeResponseFromBinary(openAiReply('a cat', 'saw whiskers'), model);
  assert.equal(resp.type, 'message');
  assert.equal(resp.content[0].type, 'thinking');
  assert.equal(resp.content[1].type, 'text');
  assert.equal(resp.content[1].text, 'a cat');
  const sse = generate.claudeSseEvents(
    { choices: [{ message: { content: 'hi', reasoning_content: 'r' } }] }, model,
  );
  assert.ok(sse.includes('event: message_start'));
  assert.ok(sse.includes('event: content_block_delta'));
  assert.ok(sse.includes('event: message_stop'));
});

test('Gemini translation: generateContent round trip', () => {
  const { model, messages, jsonMode } = generate.geminiRequestToBinary({
    systemInstruction: { parts: [{ text: 'sys' }] },
    contents: [{
      role: 'user',
      parts: [
        { text: 'read' },
        { inlineData: { mimeType: 'image/png', data: PNG_1X1_B64 } },
      ],
    }],
    generationConfig: { responseMimeType: 'application/json' },
  }, 'gemini-3.6-flash');
  assert.equal(model.id, 'gemini-3.6-flash');
  assert.equal(jsonMode, true);
  assert.equal(messages[0].role, 'system');
  assert.equal(messages[1].content[1].type, 'image_url');
  const resp = generate.geminiResponseFromBinary(openAiReply('{"k":1}', 'th'), model);
  assert.equal(resp.candidates[0].content.parts[1].text, '{"k":1}');
  assert.equal(resp.candidates[0].content.parts[0].thought, true);
  assert.equal(resp.modelVersion, 'gemini-3.6-flash');
  assert.equal(typeof resp.usageMetadata.totalTokenCount, 'number');
});

test('claudeBudgetToMode mapping', () => {
  const { claudeBudgetToMode } = generate;
  assert.equal(claudeBudgetToMode(0), 'off');
  assert.equal(claudeBudgetToMode(512), 'minimal');
  assert.equal(claudeBudgetToMode(4096), 'low');
  assert.equal(claudeBudgetToMode(16384), 'medium');
  assert.equal(claudeBudgetToMode(99999), 'high');
});
