// Tests for relaySse (src/http.mjs): the SSE relay must forward the
// upstream body byte-identical and emit exactly one `data: [DONE]`.
//
// Regression: the first version decoded stream chunks with
// chunk.toString('utf8') — on a Uint8Array that returns a comma-joined
// list of byte values, so '[DONE]' was never detected and the relay
// appended a second [DONE]. The fix decodes via Buffer.from(chunk).
import test from 'node:test';
import assert from 'node:assert/strict';
import { relaySse } from '../src/http.mjs';

function mockReq() {
  return { on() { /* close never fires in these tests */ } };
}

function mockRes() {
  const out = {
    status: null,
    headers: null,
    chunks: [],
    ended: false,
    writableEnded: false,
    writeHead(status, headers) { out.status = status; out.headers = headers; },
    write(chunk) { out.chunks.push(Buffer.from(chunk)); },
    end(chunk) {
      if (chunk !== undefined) out.chunks.push(Buffer.from(chunk));
      out.ended = true;
      out.writableEnded = true;
    },
  };
  return out;
}

const SSE_BODY = 'data: {"choices":[{"delta":{"role":"assistant","content":"smoke "}}]}\n\n'
  + 'data: {"choices":[{"delta":{"content":"ok"}}]}\n\n'
  + 'data: [DONE]\n\n';

test('relay forwards an upstream SSE body with exactly one [DONE]', async () => {
  const res = mockRes();
  await relaySse(new Response(SSE_BODY), mockReq(), res, {});
  assert.equal(res.status, 200);
  assert.equal(res.headers['Content-Type'], 'text/event-stream');
  assert.equal(res.ended, true);
  const text = Buffer.concat(res.chunks).toString('utf8');
  assert.equal(text, `: connected\n\n${SSE_BODY}`);
  assert.equal(text.split('[DONE]').length - 1, 1);
});

test('relay still sees [DONE] when it is split across tiny chunks', async () => {
  const bytes = Buffer.from(SSE_BODY, 'utf8');
  const stream = new ReadableStream({
    start(controller) {
      for (let i = 0; i < bytes.length; i += 3) controller.enqueue(bytes.subarray(i, i + 3));
      controller.close();
    },
  });
  const res = mockRes();
  await relaySse(new Response(stream), mockReq(), res, {});
  const text = Buffer.concat(res.chunks).toString('utf8');
  assert.equal(text, `: connected\n\n${SSE_BODY}`);
  assert.equal(text.split('[DONE]').length - 1, 1);
});

test('relay writes coalesced upstream events as separate writes', async () => {
  // One TCP chunk carrying every event must not reach the client as one
  // block: each SSE event is written on its own.
  const res = mockRes();
  await relaySse(new Response(SSE_BODY), mockReq(), res, {});
  const writes = res.chunks.map((c) => c.toString('utf8'));
  assert.ok(writes.some((w) => w.includes('"smoke "') && !w.includes('"ok"')));
  assert.ok(writes.some((w) => w.includes('"ok"') && !w.includes('"smoke "')));
});

test('relay splits one oversized delta into paced incremental deltas', async () => {
  const full = 'x'.repeat(1200);
  const body = 'data: {"choices":[{"delta":{"role":"assistant","content":"{"}}]}\n\n'
    + `data: ${JSON.stringify({ choices: [{ delta: { content: full }, finish_reason: 'stop' }] })}\n\n`
    + 'data: [DONE]\n\n';
  const res = mockRes();
  const stamps = [];
  const origWrite = res.write;
  res.write = (chunk) => { stamps.push(Date.now()); origWrite(chunk); };
  let completed = null;
  await relaySse(new Response(body), mockReq(), res, {}, (text) => { completed = text; });
  const text = Buffer.concat(res.chunks).toString('utf8');
  const deltas = [...text.matchAll(/"content":"(x+)"/g)].map((m) => m[1]);
  assert.ok(deltas.length >= 10, `expected many pieces, got ${deltas.length}`);
  assert.equal(deltas.join(''), full);
  assert.equal(completed, `{${full}`);
  // Pieces are paced, not dumped in one instant.
  assert.ok(stamps[stamps.length - 1] - stamps[0] >= 100);
  assert.equal(text.split('[DONE]').length - 1, 1);
  assert.equal(text.split('"finish_reason":"stop"').length - 1, 1);
});

test('relay appends one [DONE] when the upstream never sends one', async () => {
  const partial = 'data: {"choices":[{"delta":{"content":"hi"}}]}\n\n';
  const res = mockRes();
  await relaySse(new Response(partial), mockReq(), res, {});
  const text = Buffer.concat(res.chunks).toString('utf8');
  assert.equal(text, `: connected\n\n${partial}data: [DONE]\n\n`);
  assert.equal(text.split('[DONE]').length - 1, 1);
});

test('relay ends after [DONE] even if the upstream body never closes', async () => {
  let cancelled = false;
  const stream = new ReadableStream({
    start(controller) {
      controller.enqueue(new TextEncoder().encode(SSE_BODY));
    },
    cancel() { cancelled = true; },
  });
  const res = mockRes();
  const finished = await Promise.race([
    relaySse(new Response(stream), mockReq(), res, {}).then(() => true),
    new Promise((resolve) => setTimeout(() => resolve(false), 600)),
  ]);
  assert.equal(finished, true, '[DONE] is terminal; do not wait for body close');
  assert.equal(res.ended, true);
  assert.equal(cancelled, true);
  const text = Buffer.concat(res.chunks).toString('utf8');
  assert.equal(text.split('[DONE]').length - 1, 1);
});

test('relay ends on finish_reason even if upstream never sends [DONE] or closes', async () => {
  let cancelled = false;
  const body = 'data: {"choices":[{"delta":{"content":"hi"},"finish_reason":"stop"}]}\n\n';
  const stream = new ReadableStream({
    start(controller) { controller.enqueue(new TextEncoder().encode(body)); },
    cancel() { cancelled = true; },
  });
  const res = mockRes();
  let completed = null;
  const finished = await Promise.race([
    relaySse(new Response(stream), mockReq(), res, {}, (text) => { completed = text; }).then(() => true),
    new Promise((resolve) => setTimeout(() => resolve(false), 600)),
  ]);
  assert.equal(finished, true);
  assert.equal(res.ended, true);
  assert.equal(cancelled, true, 'terminal event must cancel upstream so its slot is released');
  assert.equal(completed, 'hi');
  const text = Buffer.concat(res.chunks).toString('utf8');
  assert.equal(text.split('[DONE]').length - 1, 1);
});

test('relay ends on an SSE error event even if upstream body stays open', async () => {
  let cancelled = false;
  const body = 'data: {"error":{"message":"backend exploded","code":"GENERATION_ERROR"}}\n\n';
  const stream = new ReadableStream({
    start(controller) { controller.enqueue(new TextEncoder().encode(body)); },
    cancel() { cancelled = true; },
  });
  const res = mockRes();
  const finished = await Promise.race([
    relaySse(new Response(stream), mockReq(), res, {}).then(() => true),
    new Promise((resolve) => setTimeout(() => resolve(false), 600)),
  ]);
  assert.equal(finished, true);
  assert.equal(res.ended, true);
  assert.equal(cancelled, true);
  const text = Buffer.concat(res.chunks).toString('utf8');
  assert.match(text, /backend exploded/);
  assert.equal(text.split('[DONE]').length - 1, 1);
});
