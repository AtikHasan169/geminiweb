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

test('relay appends one [DONE] when the upstream never sends one', async () => {
  const partial = 'data: {"choices":[{"delta":{"content":"hi"}}]}\n\n';
  const res = mockRes();
  await relaySse(new Response(partial), mockReq(), res, {});
  const text = Buffer.concat(res.chunks).toString('utf8');
  assert.equal(text, `: connected\n\n${partial}data: [DONE]\n\n`);
  assert.equal(text.split('[DONE]').length - 1, 1);
});
