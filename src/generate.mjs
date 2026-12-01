// Generation for geminiweb: gateway /api/generate (+/fast) and the
// OpenAI / Claude / Gemini-native protocol endpoints. Everything funnels
// through the gemini-web2api-go binary's OpenAI-compatible /v1 API — the
// Gemini Web protocol itself is never reimplemented here.
//
// Gateway response shape mirrors geminiwebapi:
// {success, mode, model, thinking_mode, thinking_enabled, temporary,
//  thoughts, images_processed, payload_bytes, duration_ms, text}
// Unlike geminiwebapi, "stream": true on /api/generate IS honoured here:
// the binary's SSE chunks are relayed as OpenAI-style `data:` events.
import { randomUUID } from 'node:crypto';
import { backendRequest } from './binary.mjs';
import { BACKEND_REQUEST_TIMEOUT_MS } from './config.mjs';
import { binaryModelFor, resolveThinking, selectModel } from './models.mjs';
import { estimateTokens, usage } from './usage.mjs';
import { dataUriFor, extractValidJson, isValidJson, normalizeImages, parseMultipart } from './images.mjs';
import { DEFAULT_TEMPORARY, MAX_TOTAL_BYTES } from './config.mjs';
import { sseHeaders } from './http.mjs';

const IMAGE_FIELD_NAMES = new Set(['files', 'images', 'images_base64', 'files_base64']);

function truthy(v) {
  if (v === true) return true;
  if (typeof v === 'string') return ['1', 'true', 'yes', 'on'].includes(v.toLowerCase());
  return false;
}

function readBodyText(body) {
  if (typeof body === 'string') return body;
  if (Buffer.isBuffer(body)) return body.toString('utf8');
  return '';
}

// ---------------------------------------------------------------------------
// Input parsing: JSON / multipart / raw-binary image on one endpoint.
// Returns { prompt, model, thinkingMode, thinking, jsonMode, jsonSchema,
//           temporary, images: [{mime, base64, bytes}], payloadBytes, stream }
// ---------------------------------------------------------------------------
export async function parseGenerateInput(req, contentType, rawBody) {
  const out = {
    prompt: '',
    model: undefined,
    thinkingMode: undefined,
    thinking: undefined,
    jsonMode: false,
    jsonSchema: undefined,
    temporary: undefined,
    images: [],
    payloadBytes: rawBody ? rawBody.length : 0,
    stream: false,
  };
  const ct = (contentType || '').toLowerCase();

  if (ct.includes('application/json')) {
    const body = JSON.parse(readBodyText(rawBody) || '{}');
    out.prompt = typeof body.prompt === 'string' ? body.prompt : '';
    out.model = body.model;
    out.thinkingMode = body.thinking_mode ?? body.thinkingMode;
    out.thinking = body.thinking;
    out.jsonMode = truthy(body.json_mode ?? body.jsonMode);
    out.jsonSchema = body.json_schema ?? body.jsonSchema;
    out.temporary = body.temporary;
    out.stream = truthy(body.stream);
    const rawImages = body.images ?? body.files ?? body.images_base64 ?? [];
    if (rawImages !== undefined && rawImages !== null && rawImages !== '') {
      out.images = await normalizeImages(rawImages);
    }
    return out;
  }

  if (ct.includes('multipart/form-data')) {
    const { fields, files } = parseMultipart(rawBody, contentType);
    const first = (name) => {
      const v = fields[name];
      return Array.isArray(v) ? v[0] : v;
    };
    out.prompt = first('prompt') || '';
    out.model = first('model');
    out.thinkingMode = first('thinking_mode');
    out.thinking = first('thinking');
    out.jsonMode = truthy(first('json_mode'));
    out.temporary = first('temporary');
    out.stream = truthy(first('stream'));
    const imgs = [];
    for (const f of files) {
      if (IMAGE_FIELD_NAMES.has(f.name)) imgs.push(f.buffer);
    }
    for (const name of ['images_base64', 'files_base64']) {
      const v = fields[name];
      if (v) imgs.push(...(Array.isArray(v) ? v : [v]));
    }
    if (imgs.length) out.images = await normalizeImages(imgs);
    return out;
  }

  if (ct.startsWith('image/') || ct === 'application/octet-stream') {
    // Raw binary: the body is one image. Prompt/model/etc. come from the
    // query string or X-* headers (set by the caller in server.mjs).
    const meta = req._generateMeta || {};
    out.prompt = meta.prompt || 'Extract all visible text and structured fields into clean JSON.';
    out.model = meta.model;
    out.thinkingMode = meta.thinkingMode;
    out.thinking = meta.thinking;
    out.jsonMode = truthy(meta.jsonMode);
    out.temporary = meta.temporary;
    out.stream = truthy(meta.stream);
    if (rawBody.length > MAX_TOTAL_BYTES) {
      throw Object.assign(new Error('Upload exceeds the size limit.'), { status: 413 });
    }
    out.images = await normalizeImages([Buffer.from(rawBody)]);
    return out;
  }

  throw Object.assign(new Error('Unsupported Content-Type for /api/generate (use application/json, multipart/form-data, or a raw image body).'), { status: 400 });
}

// ---------------------------------------------------------------------------
// Binary call
// ---------------------------------------------------------------------------
function openAIMessages({ system, prompt, images }) {
  const content = [];
  if (prompt) content.push({ type: 'text', text: prompt });
  for (const img of images || []) {
    content.push({ type: 'image_url', image_url: { url: dataUriFor(img.mime, img.base64) } });
  }
  const messages = [];
  if (system) messages.push({ role: 'system', content: system });
  messages.push({ role: 'user', content });
  return messages;
}

// One chat turn against the binary. Returns the parsed OpenAI response.
export async function binaryChat({ modelId, reasoningEffort, messages, jsonMode, jsonSchema, timeoutMs }) {
  const body = { model: modelId, messages, stream: false };
  if (reasoningEffort && reasoningEffort !== 'none') body.reasoning_effort = reasoningEffort;
  if (jsonMode) {
    body.response_format = jsonSchema
      ? { type: 'json_schema', json_schema: { schema: jsonSchema } }
      : { type: 'json_object' };
  }
  const res = await backendRequest('/chat/completions', {
    method: 'POST',
    body,
    timeoutMs: timeoutMs || BACKEND_REQUEST_TIMEOUT_MS,
  });
  if (!res.ok) {
    const text = await res.text().catch(() => '');
    const err = new Error(`Upstream generate failed: HTTP ${res.status} ${text.slice(0, 300)}`);
    err.status = res.status >= 400 && res.status < 600 ? res.status : 502;
    err.upstreamBody = text;
    throw err;
  }
  return res.json();
}

// Stream a chat turn: returns the raw fetch Response (SSE body) from the binary.
export async function binaryChatStream({ modelId, reasoningEffort, messages, jsonMode, jsonSchema }) {
  const body = { model: modelId, messages, stream: true };
  if (reasoningEffort && reasoningEffort !== 'none') body.reasoning_effort = reasoningEffort;
  if (jsonMode) {
    body.response_format = jsonSchema
      ? { type: 'json_schema', json_schema: { schema: jsonSchema } }
      : { type: 'json_object' };
  }
  const res = await backendRequest('/chat/completions', {
    method: 'POST',
    body,
    timeoutMs: BACKEND_REQUEST_TIMEOUT_MS,
    stream: true,
  });
  if (!res.ok) {
    const text = await res.text().catch(() => '');
    const err = new Error(`Upstream generate failed: HTTP ${res.status} ${text.slice(0, 300)}`);
    err.status = res.status >= 400 && res.status < 600 ? res.status : 502;
    throw err;
  }
  return res;
}

function messageTextAndThoughts(openAiResponse) {
  const choice = openAiResponse?.choices?.[0];
  const message = choice?.message || {};
  return {
    text: typeof message.content === 'string' ? message.content : '',
    thoughts: typeof message.reasoning_content === 'string' ? message.reasoning_content : '',
    finishReason: choice?.finish_reason || 'stop',
    usage: openAiResponse?.usage || null,
  };
}

// ---------------------------------------------------------------------------
// Gateway /api/generate and /api/generate/fast
// ---------------------------------------------------------------------------
export async function handleGenerate(parsed, { fast = false, liveModels = [] } = {}) {
  const startedAt = Date.now();
  const prompt = (parsed.prompt || '').trim();
  if (!prompt) {
    throw Object.assign(new Error('prompt is required and must be non-empty.'), { status: 400 });
  }
  const requestedModel = parsed.model || (fast ? 'gemini-auto' : 'gemini-3.6-flash');
  const model = selectModel(requestedModel, liveModels);
  let thinkingMode = parsed.thinkingMode;
  if (parsed.thinking === true) thinkingMode = thinkingMode || 'high';
  if (parsed.thinking === false) thinkingMode = 'off';
  if (fast && parsed.thinking !== true && !thinkingMode) thinkingMode = 'off';
  const { mode: resolvedMode, thinkingEnabled } = resolveThinking(model, thinkingMode);
  const temporary = parsed.temporary === undefined
    ? DEFAULT_TEMPORARY
    : truthy(parsed.temporary);
  const jsonMode = !!parsed.jsonMode;

  const promptTokens = estimateTokens(prompt + (parsed.jsonSchema ? JSON.stringify(parsed.jsonSchema) : ''));
  const limited = usage.checkAndReserve(model.id, promptTokens);
  if (limited) {
    const err = new Error(limited.detail);
    err.status = 429;
    err.code = 'RATE_LIMIT_EXCEEDED';
    err.scope = limited.scope;
    err.retryAfter = limited.retryAfter;
    throw err;
  }

  const { id: binaryModelId, reasoningEffort } = binaryModelFor(model, resolvedMode);
  const messages = openAIMessages({ prompt, images: parsed.images });

  // JSON mode: prefix the prompt so the model answers with JSON only.
  if (jsonMode) {
    const schemaNote = parsed.jsonSchema
      ? `\nMatch this JSON Schema strictly:\n${JSON.stringify(parsed.jsonSchema)}`
      : '';
    messages[messages.length - 1].content[0].text =
      `Respond with valid JSON ONLY, no markdown fences, no extra text.${schemaNote}\n\n${prompt}`;
  }

  let openAi = await binaryChat({
    modelId: binaryModelId,
    reasoningEffort,
    messages,
    jsonMode,
    jsonSchema: parsed.jsonSchema,
  });
  let { text, thoughts, usage: upUsage } = messageTextAndThoughts(openAi);

  // One repair turn when json_mode produced invalid JSON.
  if (jsonMode && text && !isValidJson(text)) {
    const repaired = extractValidJson(text);
    if (!repaired) {
      const repairMessages = [
        ...messages,
        { role: 'assistant', content: text },
        { role: 'user', content: 'That was not valid JSON. Reply with the corrected valid JSON only.' },
      ];
      openAi = await binaryChat({
        modelId: binaryModelId,
        reasoningEffort,
        messages: repairMessages,
        jsonMode,
        jsonSchema: parsed.jsonSchema,
      });
      const second = messageTextAndThoughts(openAi);
      text = second.text;
      thoughts = second.thoughts || thoughts;
      const fixed = extractValidJson(text);
      if (fixed) text = JSON.stringify(fixed);
    } else {
      text = JSON.stringify(repaired);
    }
  }

  const completionTokens = estimateTokens(text) + estimateTokens(thoughts);
  usage.recordCompleted(model.id, completionTokens, estimateTokens(thoughts));

  return {
    success: true,
    mode: fast ? 'fast_binary' : 'standard',
    model: model.id,
    thinking_mode: resolvedMode,
    thinking_enabled: thinkingEnabled,
    temporary,
    thoughts,
    images_processed: parsed.images.length,
    payload_bytes: parsed.payloadBytes,
    duration_ms: Date.now() - startedAt,
    text,
  };
}

// Streaming variant: relays the binary's OpenAI SSE chunks to the client.
export async function handleGenerateStream(parsed, { fast = false, liveModels = [] } = {}) {
  const prompt = (parsed.prompt || '').trim();
  if (!prompt) {
    throw Object.assign(new Error('prompt is required and must be non-empty.'), { status: 400 });
  }
  const requestedModel = parsed.model || (fast ? 'gemini-auto' : 'gemini-3.6-flash');
  const model = selectModel(requestedModel, liveModels);
  let thinkingMode = parsed.thinkingMode;
  if (parsed.thinking === true) thinkingMode = thinkingMode || 'high';
  if (parsed.thinking === false) thinkingMode = 'off';
  if (fast && parsed.thinking !== true && !thinkingMode) thinkingMode = 'off';
  const { mode: resolvedMode } = resolveThinking(model, thinkingMode);
  const promptTokens = estimateTokens(prompt);
  const limited = usage.checkAndReserve(model.id, promptTokens);
  if (limited) {
    const err = new Error(limited.detail);
    err.status = 429;
    err.code = 'RATE_LIMIT_EXCEEDED';
    err.scope = limited.scope;
    err.retryAfter = limited.retryAfter;
    throw err;
  }
  const { id: binaryModelId, reasoningEffort } = binaryModelFor(model, resolvedMode);
  const messages = openAIMessages({ prompt, images: parsed.images });
  if (parsed.jsonMode) {
    messages[messages.length - 1].content[0].text =
      `Respond with valid JSON ONLY, no markdown fences, no extra text.\n\n${prompt}`;
  }
  const res = await binaryChatStream({
    modelId: binaryModelId,
    reasoningEffort,
    messages,
    jsonMode: !!parsed.jsonMode,
    jsonSchema: parsed.jsonSchema,
  });
  return { response: res, model };
}

// ---------------------------------------------------------------------------
// OpenAI protocol: POST /v1/chat/completions
// ---------------------------------------------------------------------------
export function openAIRequestToBinary(body, liveModels = []) {
  const requestedModel = body.model || 'gemini-2.5-flash';
  const model = selectModel(requestedModel, liveModels);
  const thinkingMode = body.thinking_mode ?? body.thinkingMode ??
    (body.reasoning_effort === 'none' ? 'off' : body.reasoning_effort);
  const { mode: resolvedMode } = resolveThinking(model, thinkingMode);
  const { id: binaryModelId, reasoningEffort } = binaryModelFor(model, resolvedMode);

  const messages = [];
  for (const m of body.messages || []) {
    if (typeof m.content === 'string') {
      messages.push({ role: m.role, content: m.content });
      continue;
    }
    const parts = [];
    for (const part of m.content || []) {
      if (part.type === 'text') parts.push({ type: 'text', text: part.text || '' });
      else if (part.type === 'image_url') {
        const url = typeof part.image_url === 'string' ? part.image_url : part.image_url?.url;
        if (url) parts.push({ type: 'image_url', image_url: { url } });
      }
    }
    messages.push({ role: m.role, content: parts });
  }
  const out = { model: binaryModelId, messages, stream: !!body.stream };
  if (reasoningEffort !== 'none') out.reasoning_effort = reasoningEffort;
  if (body.response_format) out.response_format = body.response_format;
  return { out, model, resolvedMode };
}

export function openAIResponseFromBinary(openAi, model) {
  const { text, thoughts, finishReason, usage: upUsage } = messageTextAndThoughts(openAi);
  const promptTokens = upUsage?.prompt_tokens ?? estimateTokens(text);
  const completionTokens = upUsage?.completion_tokens ?? estimateTokens(text) + estimateTokens(thoughts);
  return {
    id: `chatcmpl-${randomUUID().replace(/-/g, '').slice(0, 24)}`,
    object: 'chat.completion',
    created: Math.floor(Date.now() / 1000),
    model: model.id,
    choices: [{
      index: 0,
      message: {
        role: 'assistant',
        content: text,
        ...(thoughts ? { reasoning_content: thoughts } : {}),
      },
      finish_reason: finishReason,
    }],
    usage: {
      prompt_tokens: promptTokens,
      completion_tokens: completionTokens,
      total_tokens: promptTokens + completionTokens,
    },
  };
}

// ---------------------------------------------------------------------------
// Claude protocol: POST /v1/messages
// ---------------------------------------------------------------------------
export function claudeBudgetToMode(budget) {
  if (budget === undefined || budget === null) return 'auto';
  if (budget <= 0) return 'off';
  if (budget <= 1024) return 'minimal';
  if (budget <= 4096) return 'low';
  if (budget <= 16384) return 'medium';
  return 'high';
}

export function claudeRequestToBinary(body, liveModels = []) {
  const model = selectModel(body.model || 'gemini-2.5-flash', liveModels);
  let thinkingMode = body.thinking_mode ?? body.thinkingMode;
  if (body.thinking?.type === 'enabled') {
    thinkingMode = claudeBudgetToMode(body.thinking.budget_tokens);
  } else if (body.thinking?.type === 'disabled') {
    thinkingMode = 'off';
  }
  const { mode: resolvedMode } = resolveThinking(model, thinkingMode);
  const { id: binaryModelId, reasoningEffort } = binaryModelFor(model, resolvedMode);

  const messages = [];
  if (body.system) {
    const sys = typeof body.system === 'string'
      ? body.system
      : (body.system || []).filter((p) => p.type === 'text').map((p) => p.text).join('\n');
    if (sys) messages.push({ role: 'system', content: sys });
  }
  for (const m of body.messages || []) {
    if (typeof m.content === 'string') {
      messages.push({ role: m.role, content: m.content });
      continue;
    }
    const parts = [];
    for (const part of m.content || []) {
      if (part.type === 'text') parts.push({ type: 'text', text: part.text || '' });
      else if (part.type === 'image' && part.source?.type === 'base64') {
        parts.push({
          type: 'image_url',
          image_url: { url: dataUriFor(part.source.media_type || 'image/jpeg', part.source.data) },
        });
      } else if (part.type === 'image' && part.source?.type === 'url') {
        parts.push({ type: 'image_url', image_url: { url: part.source.url } });
      } else if (part.type === 'tool_result') {
        const t = typeof part.content === 'string' ? part.content : JSON.stringify(part.content ?? '');
        parts.push({ type: 'text', text: t });
      }
    }
    messages.push({ role: m.role, content: parts });
  }
  return { model, resolvedMode, binaryModelId, reasoningEffort, messages };
}

export function claudeResponseFromBinary(openAi, model) {
  const { text, thoughts } = messageTextAndThoughts(openAi);
  const content = [];
  if (thoughts) content.push({ type: 'thinking', thinking: thoughts });
  content.push({ type: 'text', text });
  const inputTokens = estimateTokens(text);
  const outputTokens = estimateTokens(text) + estimateTokens(thoughts);
  return {
    id: `msg_${randomUUID().replace(/-/g, '').slice(0, 24)}`,
    type: 'message',
    role: 'assistant',
    model: model.id,
    content,
    stop_reason: 'end_turn',
    stop_sequence: null,
    usage: { input_tokens: inputTokens, output_tokens: outputTokens },
  };
}

// Claude SSE event sequence for a completed answer (geminiwebapi shape).
export function claudeSseEvents(openAi, model) {
  const { text, thoughts } = messageTextAndThoughts(openAi);
  const msgId = `msg_${randomUUID().replace(/-/g, '').slice(0, 24)}`;
  const events = [];
  const push = (event, data) => events.push(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`);
  push('message_start', { type: 'message_start', message: { id: msgId, type: 'message', role: 'assistant', model: model.id, content: [], stop_reason: null, stop_sequence: null, usage: { input_tokens: estimateTokens(text), output_tokens: 0 } } });
  let idx = 0;
  if (thoughts) {
    push('content_block_start', { type: 'content_block_start', index: idx, content_block: { type: 'thinking', thinking: '' } });
    push('content_block_delta', { type: 'content_block_delta', index: idx, delta: { type: 'thinking_delta', thinking: thoughts } });
    push('content_block_stop', { type: 'content_block_stop', index: idx });
    idx += 1;
  }
  push('content_block_start', { type: 'content_block_start', index: idx, content_block: { type: 'text', text: '' } });
  push('content_block_delta', { type: 'content_block_delta', index: idx, delta: { type: 'text_delta', text } });
  push('content_block_stop', { type: 'content_block_stop', index: idx });
  push('message_delta', { type: 'message_delta', delta: { stop_reason: 'end_turn', stop_sequence: null }, usage: { output_tokens: estimateTokens(text) + estimateTokens(thoughts) } });
  push('message_stop', { type: 'message_stop' });
  return events.join('');
}

// ---------------------------------------------------------------------------
// Gemini-native protocol: /v1beta/models/{model}:generateContent
// ---------------------------------------------------------------------------
export function geminiRequestToBinary(body, modelId, liveModels = []) {
  const model = selectModel(modelId || body.model || 'gemini-2.5-flash', liveModels);
  const genConfig = body.generationConfig || {};
  let thinkingMode;
  const tc = genConfig.thinkingConfig || {};
  if (tc.thinkingLevel || tc.thinking_level || tc.thinkingMode) {
    thinkingMode = tc.thinkingLevel || tc.thinking_level || tc.thinkingMode;
  } else if (tc.thinkingBudget !== undefined || tc.thinking_budget !== undefined) {
    thinkingMode = claudeBudgetToMode(tc.thinkingBudget ?? tc.thinking_budget);
  }
  const { mode: resolvedMode } = resolveThinking(model, thinkingMode);
  const { id: binaryModelId, reasoningEffort } = binaryModelFor(model, resolvedMode);

  const messages = [];
  if (body.systemInstruction?.parts) {
    const sys = body.systemInstruction.parts.filter((p) => p.text).map((p) => p.text).join('\n');
    if (sys) messages.push({ role: 'system', content: sys });
  }
  for (const c of body.contents || []) {
    const role = c.role === 'model' ? 'assistant' : 'user';
    const parts = [];
    for (const p of c.parts || []) {
      if (p.text !== undefined) parts.push({ type: 'text', text: p.text });
      else if (p.inlineData) {
        parts.push({
          type: 'image_url',
          image_url: { url: dataUriFor(p.inlineData.mimeType || 'image/jpeg', p.inlineData.data) },
        });
      } else if (p.fileData?.fileUri) {
        throw Object.assign(new Error('fileData.fileUri is not supported by this gateway.'), { status: 400 });
      }
    }
    messages.push({ role, content: parts });
  }
  const jsonMode = genConfig.responseMimeType === 'application/json';
  return {
    model, resolvedMode, binaryModelId, reasoningEffort, messages,
    jsonMode, jsonSchema: genConfig.responseSchema,
  };
}

export function geminiResponseFromBinary(openAi, model) {
  const { text, thoughts } = messageTextAndThoughts(openAi);
  const parts = [];
  if (thoughts) parts.push({ text: thoughts, thought: true });
  parts.push({ text });
  const inputTokens = estimateTokens(text);
  const outputTokens = estimateTokens(text) + estimateTokens(thoughts);
  return {
    candidates: [{
      content: { role: 'model', parts },
      finishReason: 'STOP',
      index: 0,
    }],
    usageMetadata: {
      promptTokenCount: inputTokens,
      candidatesTokenCount: outputTokens,
      totalTokenCount: inputTokens + outputTokens,
      thoughtsTokenCount: estimateTokens(thoughts),
    },
    modelVersion: model.id,
  };
}

export { sseHeaders };
