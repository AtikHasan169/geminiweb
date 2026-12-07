// AI generation over WebSocket (/api/ai/socket), an addition beside
// the HTTP generate/protocol APIs — those stay exactly as they are.
//
// Auth is the FIRST message ({type:'auth', token, deviceToken}),
// never a token in the URL or logs. token is the API/panel key, the
// admin password, or an admin session token (the same credentials
// HTTP generate accepts); with no auth configured the socket is open
// like HTTP. A present deviceToken must additionally be a valid
// ACTIVE device token (deviceValidateToken: off/expired/replaced
// devices are rejected, unlike the device-presence socket which
// keeps them connected blocked for the unblock push). Panel-origin
// connections (github.io / *.bhata.gov.bd) must present one —
// omitting it there is the device-off bypass; same-origin
// Playground and non-panel API clients are not device-gated.
//
// Generate: {type:'generate', id, fast, model, prompt, messages?,
// thinking_mode, thinking, json_mode, json_schema, temporary,
// stream, images:[dataURL/base64]}. messages (OpenAI shape) flatten
// like extractOpenAIPrompt and win over prompt when both are sent;
// images from messages ride before top-level images. Input parsing
// reuses parseGenerateInput (20 MB total/single image limits), the
// rate-limit reserve + backend queue inside handleGenerate /
// handleGenerateStream, and stream usage recording like the HTTP
// relaySse caller. No automatic timeout is added.
//
// Server messages: accepted (only after validation + rate-limit
// reserve pass), progress queued|generating, chunk deltas (stream),
// then exactly one terminal done|error per generate id. One active
// request per connection: a second generate gets an immediate busy
// error for its own id and the active request is untouched. Cancel
// aborts the upstream generation; its terminal is error/cancelled.
import {
  adminPasswordMatches,
  apiKeyMatches,
  authRequired,
  verifySessionToken,
} from './auth.mjs';
import { scheduleBackendStateBackup } from './backend-state.mjs';
import { DEFAULT_TEMPORARY, MAX_TOTAL_BYTES } from './config.mjs';
import {
  encodeWsFrame,
  WsFrameParser,
  wsAcceptKey,
  wsOriginAllowed,
} from './device-socket.mjs';
import {
  asBool,
  extractOpenAIPrompt,
  handleGenerate,
  handleGenerateStream,
  parseGenerateInput,
} from './generate.mjs';
import { estimateTokens, usage } from './usage.mjs';
import { isPanelOrigin } from './http.mjs';

// Base64 inflates a 20 MB image to ~26.7 MB of JSON; leave headroom
// for the prompt/fields around it.
export const AI_SOCKET_MAX_PAYLOAD = 28 * 1024 * 1024;
const AUTH_TIMEOUT_MS = 5_000;
const PING_INTERVAL_MS = 30_000;

// Same credential rule as HTTP generate (authenticate()): API/panel
// key, admin password, or admin session token; open when no auth is
// configured.
export function validateAiSocketToken(token) {
  if (!authRequired) return true;
  const value = typeof token === 'string' ? token.trim() : '';
  if (!value) return false;
  return apiKeyMatches(value) || adminPasswordMatches(value)
    || verifySessionToken(value);
}

function httpError(status, message, code) {
  return Object.assign(new Error(message), { status, code });
}

function abortError() {
  return new DOMException('The operation was aborted.', 'AbortError');
}

function throwIfAborted(active) {
  if (active.controller.signal.aborted) throw abortError();
}

function terminalError(active, err) {
  if (active.controller.signal.aborted
    || err?.name === 'AbortError' || err?.code === 'cancelled') {
    return { message: 'Generation cancelled.', code: 'cancelled', status: 499 };
  }
  const status = Number.isInteger(err?.status) && err.status >= 400 && err.status < 600
    ? err.status : 500;
  const code = typeof err?.code === 'string' && err.code
    ? err.code
    : status === 400 ? 'bad_request'
      : status === 413 ? 'payload_too_large'
        : status === 429 ? 'rate_limit_exceeded'
          : status === 503 ? 'service_unavailable'
            : 'generation_error';
  return {
    message: err?.message ? String(err.message) : 'Generation failed.',
    code,
    status,
  };
}

export function createAiSocketHub(options = {}) {
  const validateToken = options.validateToken || validateAiSocketToken;
  // No default: server.mjs passes deviceValidateToken. Without a
  // validator a presented device token is refused, never waved in.
  const validateDeviceToken = options.validateDeviceToken || null;
  const requireBackend = options.requireBackend || (async () => {});
  const getLiveModels = options.getLiveModels || (async () => []);
  const parseInput = options.parseGenerateInput || parseGenerateInput;
  const extractMessages = options.extractOpenAIPrompt || extractOpenAIPrompt;
  const generateFn = options.handleGenerate || handleGenerate;
  const generateStreamFn = options.handleGenerateStream || handleGenerateStream;
  const recordStreamUsage = options.recordStreamUsage
    || ((info, text, thoughts) => usage.recordCompleted(
      info.activeModel,
      info.promptTokens,
      estimateTokens(text),
      estimateTokens(thoughts),
    ));
  const scheduleBackup = options.scheduleBackendStateBackup
    || scheduleBackendStateBackup;
  const authTimeoutMs = options.authTimeoutMs ?? AUTH_TIMEOUT_MS;
  const pingIntervalMs = options.pingIntervalMs ?? PING_INTERVAL_MS;

  const allConns = new Set();

  async function buildParsed(message, fast) {
    if (message.messages !== undefined && !Array.isArray(message.messages)) {
      throw httpError(400, 'messages must be an array.', 'bad_request');
    }
    let prompt = typeof message.prompt === 'string' ? message.prompt : '';
    let messageImages = [];
    if (Array.isArray(message.messages) && message.messages.length > 0) {
      const extracted = await extractMessages({ messages: message.messages });
      prompt = extracted.prompt;
      messageImages = extracted.images || [];
    }
    const body = {
      prompt,
      model: message.model,
      thinking_mode: message.thinking_mode ?? message.thinkingMode,
      thinking: message.thinking,
      json_mode: message.json_mode ?? message.jsonMode,
      json_schema: message.json_schema ?? message.jsonSchema,
      temporary: message.temporary,
      stream: message.stream,
      images: message.images,
    };
    const parsed = await parseInput(
      null, 'application/json', Buffer.from(JSON.stringify(body)), {}, fast,
    );
    if (messageImages.length > 0) {
      const messageBytes = messageImages.reduce((sum, img) => sum + img.bytes, 0);
      const totalBytes = parsed.images.reduce((sum, img) => sum + img.bytes, 0)
        + messageBytes;
      if (totalBytes > MAX_TOTAL_BYTES) {
        throw httpError(413, 'Total upload payload exceeds 20 MB limit.', 'payload_too_large');
      }
      parsed.images = [...messageImages, ...parsed.images];
      parsed.payloadBytes = (parsed.payloadBytes || 0) + messageBytes;
    }
    return parsed;
  }

  function sendProgress(conn, active, stage) {
    if (conn.closed || active.terminal) return;
    if (stage === 'queued') {
      if (active.queuedSent) return;
      active.queuedSent = true;
    } else if (stage === 'generating') {
      sendAccepted(conn, active);
      if (active.generatingSent || active.terminal) return;
      active.generatingSent = true;
    } else {
      return;
    }
    conn.send({ type: 'progress', id: active.id, stage, chars: active.chars });
  }

  function sendAccepted(conn, active) {
    if (conn.closed || active.terminal || active.accepted) return;
    active.accepted = true;
    conn.send({ type: 'accepted', id: active.id });
    sendProgress(conn, active, 'queued');
  }

  function sendChunk(conn, active, text, thoughts) {
    if (conn.closed || active.terminal) return;
    sendAccepted(conn, active);
    sendProgress(conn, active, 'generating');
    active.chars += text.length + thoughts.length;
    conn.send({ type: 'chunk', id: active.id, text, thoughts });
  }

  function sendDone(conn, active, fields) {
    if (active.terminal) return;
    sendAccepted(conn, active);
    sendProgress(conn, active, 'generating');
    active.terminal = true;
    conn.send({
      type: 'done',
      id: active.id,
      text: fields.text || '',
      thoughts: fields.thoughts || '',
      model: fields.model || '',
      thinking_mode: fields.thinking_mode || '',
      thinking_enabled: Boolean(fields.thinking_enabled),
      temporary: Boolean(fields.temporary),
      images_processed: fields.images_processed || 0,
      duration_ms: Math.max(1, Math.round(Date.now() - active.startedAt)),
    });
  }

  function sendErrorTerminal(conn, active, err) {
    if (active.terminal) return;
    active.terminal = true;
    conn.send({ type: 'error', id: active.id, error: terminalError(active, err) });
  }

  // Parse the upstream OpenAI SSE deltas (content/reasoning_content),
  // mirroring relaySse terminal rules: [DONE], an SSE error, or a
  // finish_reason ends the read and releases the upstream body (and
  // with it the backend queue slot) instead of waiting for a close
  // that may never come. EOF without a terminal event is a normal
  // end with what was collected, like the HTTP relay.
  async function consumeUpstreamSse(response, active, onDelta) {
    if (!response || !response.body) {
      throw httpError(502, 'Upstream stream had no body.', 'GENERATION_ERROR');
    }
    const reader = response.body.getReader();
    const decoder = new TextDecoder();
    const onAbort = () => { try { reader.cancel().catch(() => {}); } catch { /* ignore */ } };
    active.controller.signal.addEventListener('abort', onAbort, { once: true });
    let buffer = '';
    let terminal = false;
    const processBlock = (block) => {
      const dataLines = [];
      for (const line of block.split(/\r?\n/)) {
        if (line.startsWith('data:')) dataLines.push(line.slice(5).trim());
      }
      const data = dataLines.join('\n');
      if (!data) return false;
      if (data === '[DONE]') return true;
      let parsed = null;
      try { parsed = JSON.parse(data); } catch { return false; }
      if (parsed && parsed.error) {
        const upstream = parsed.error;
        const message = typeof upstream === 'string'
          ? upstream
          : String(upstream.message || 'Generation failed.');
        throw httpError(
          Number.isInteger(upstream.status) ? upstream.status : 502,
          message,
          typeof upstream.code === 'string' && upstream.code
            ? upstream.code : 'GENERATION_ERROR',
        );
      }
      const choice = parsed?.choices?.[0];
      const delta = choice?.delta || {};
      const text = typeof delta.content === 'string' ? delta.content : '';
      const thoughts = typeof delta.reasoning_content === 'string'
        ? delta.reasoning_content : '';
      if (text || thoughts) onDelta(text, thoughts);
      return choice?.finish_reason !== null && choice?.finish_reason !== undefined;
    };
    try {
      for (;;) {
        if (active.controller.signal.aborted) throw abortError();
        const { done, value } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });
        const blocks = buffer.split(/\r?\n\r?\n/);
        buffer = blocks.pop() || '';
        for (const block of blocks) {
          if (block.trim() && processBlock(block)) { terminal = true; break; }
        }
        if (terminal) break;
      }
      if (!terminal && !active.controller.signal.aborted) {
        buffer += decoder.decode();
        if (buffer.trim()) processBlock(buffer.trim());
      }
      throwIfAborted(active);
    } finally {
      active.controller.signal.removeEventListener('abort', onAbort);
      if (terminal || active.controller.signal.aborted) {
        try { await reader.cancel(); } catch { /* ignore */ }
      }
      try { reader.releaseLock(); } catch { /* ignore */ }
    }
  }

  async function runStreamGenerate(conn, active, parsed, opts) {
    const info = await generateStreamFn(parsed, opts);
    // Mirror the HTTP stream caller: a started generation may have
    // rotated the pooled cookie inside the backend DB.
    try { scheduleBackup('generate'); } catch { /* ignore */ }
    let text = '';
    let thoughts = '';
    let recorded = false;
    const recordUsage = () => {
      if (recorded) return;
      recorded = true;
      try { recordStreamUsage(info, text, thoughts); } catch { /* ignore */ }
    };
    try {
      throwIfAborted(active);
      await consumeUpstreamSse(info.response, active, (dText, dThoughts) => {
        text += dText;
        thoughts += dThoughts;
        sendChunk(conn, active, dText, dThoughts);
      });
      throwIfAborted(active);
    } finally {
      // Like relaySse's onComplete: usage is recorded from what was
      // collected even when the stream errors or is cancelled.
      recordUsage();
    }
    sendDone(conn, active, {
      text,
      thoughts,
      model: info.model || info.activeModel || parsed.model,
      thinking_mode: info.thinking_mode || parsed.thinkingMode,
      thinking_enabled: info.thinking_enabled ?? parsed.useThinking,
      temporary: info.temporary ?? parsed.temporary ?? DEFAULT_TEMPORARY,
      images_processed: parsed.images.length,
    });
  }

  async function runGenerate(conn, active, message) {
    try {
      const fast = asBool(message.fast);
      const parsed = await buildParsed(message, fast);
      throwIfAborted(active);
      await requireBackend();
      throwIfAborted(active);
      const live = await getLiveModels();
      const liveModels = Array.isArray(live) ? live : (live?.ids || []);
      throwIfAborted(active);
      const opts = {
        fast,
        liveModels,
        signal: active.controller.signal,
        // Accepted only once the handler's rate-limit reserve has
        // passed; generating once its backend queue slot is held.
        onReserved: () => sendAccepted(conn, active),
        onStage: (stage) => sendProgress(conn, active, stage),
      };
      if (parsed.stream) {
        await runStreamGenerate(conn, active, parsed, opts);
      } else {
        const { payload } = await generateFn(parsed, opts);
        throwIfAborted(active);
        sendDone(conn, active, {
          text: payload.text || '',
          thoughts: payload.thoughts || '',
          model: payload.model || parsed.model,
          thinking_mode: payload.thinking_mode || parsed.thinkingMode,
          thinking_enabled: payload.thinking_enabled ?? parsed.useThinking,
          temporary: payload.temporary ?? parsed.temporary ?? DEFAULT_TEMPORARY,
          images_processed: parsed.images.length,
        });
      }
    } catch (err) {
      sendErrorTerminal(conn, active, err);
    } finally {
      if (conn.active === active) conn.active = null;
    }
  }

  function startGenerate(conn, message) {
    const id = message.id;
    const validId = (typeof id === 'string' && id.length > 0)
      || (typeof id === 'number' && Number.isFinite(id));
    if (!validId) {
      conn.send({
        type: 'error',
        id: id ?? null,
        error: { message: 'generate id is required.', code: 'bad_request', status: 400 },
      });
      return;
    }
    if (conn.active) {
      conn.send({
        type: 'error',
        id,
        error: {
          message: 'Another generation is already active on this connection.',
          code: 'busy',
          status: 409,
        },
      });
      return;
    }
    const active = {
      id,
      controller: new AbortController(),
      startedAt: Date.now(),
      accepted: false,
      queuedSent: false,
      generatingSent: false,
      terminal: false,
      chars: 0,
    };
    conn.active = active;
    void runGenerate(conn, active, message);
  }

  function handleUpgrade(req, socket, head) {
    const reject = (status, text) => {
      try {
        socket.write(`HTTP/1.1 ${status} ${text}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n`);
      } catch { /* ignore */ }
      try { socket.destroy(); } catch { /* ignore */ }
    };
    const headers = req.headers || {};
    const key = headers['sec-websocket-key'];
    const upgrade = String(headers.upgrade || '').toLowerCase();
    const connection = String(headers.connection || '').toLowerCase();
    if (upgrade !== 'websocket' || !connection.includes('upgrade') || !key) {
      reject(400, 'Bad Request');
      return;
    }
    if (!wsOriginAllowed(req)) {
      reject(403, 'Forbidden');
      return;
    }
    socket.write([
      'HTTP/1.1 101 Switching Protocols',
      'Upgrade: websocket',
      'Connection: Upgrade',
      `Sec-WebSocket-Accept: ${wsAcceptKey(key)}`,
      '',
      '',
    ].join('\r\n'));
    try { socket.setNoDelay(true); } catch { /* ignore */ }

    const parser = new WsFrameParser({
      requireMask: true,
      maxPayload: AI_SOCKET_MAX_PAYLOAD,
    });
    const conn = {
      origin: headers.origin || '',
      authed: false,
      authPending: false,
      queued: [],
      active: null,
      closed: false,
      alive: true,
      send(message) {
        if (conn.closed) return;
        try {
          socket.write(encodeWsFrame(JSON.stringify(message), { opcode: 1 }));
        } catch { conn.destroy(); }
      },
      close(code = 1000, reason = '') {
        if (conn.closed) return;
        try {
          const reasonBuf = Buffer.from(String(reason).slice(0, 100), 'utf8');
          const payload = Buffer.alloc(2 + reasonBuf.length);
          payload.writeUInt16BE(code, 0);
          reasonBuf.copy(payload, 2);
          socket.write(encodeWsFrame(payload, { opcode: 8 }));
        } catch { /* ignore */ }
        conn.destroy();
      },
      destroy() {
        if (conn.closed) return;
        conn.closed = true;
        clearTimeout(authTimer);
        clearInterval(pingTimer);
        allConns.delete(conn);
        if (conn.active) conn.active.controller.abort();
        try { socket.destroy(); } catch { /* ignore */ }
      },
    };
    allConns.add(conn);

    const authTimer = setTimeout(() => {
      if (!conn.authed) conn.close(1008, 'auth timeout');
    }, authTimeoutMs);
    authTimer.unref?.();

    const pingTimer = setInterval(() => {
      if (conn.closed) return;
      if (!conn.alive) { conn.destroy(); return; }
      conn.alive = false;
      try { socket.write(encodeWsFrame('', { opcode: 9 })); } catch { conn.destroy(); }
    }, pingIntervalMs);
    pingTimer.unref?.();

    function authError(code) {
      conn.authPending = false;
      conn.queued = [];
      conn.send({ type: 'auth_error', code });
      conn.close(1008, code);
    }

    async function handleAuth(message) {
      const token = typeof message.token === 'string' ? message.token : '';
      let tokenOk = false;
      try {
        const verdict = await validateToken(token);
        tokenOk = verdict === true || verdict?.ok === true;
      } catch { tokenOk = false; }
      if (!tokenOk) { authError('unauthorized'); return; }
      const deviceToken = message.deviceToken;
      if ((deviceToken === undefined || deviceToken === null || deviceToken === '')
        && isPanelOrigin(conn.origin)) {
        authError('device_required');
        return;
      }
      if (deviceToken !== undefined && deviceToken !== null && deviceToken !== '') {
        if (typeof deviceToken !== 'string') { authError('token_invalid'); return; }
        if (!validateDeviceToken) { authError('store_unavailable'); return; }
        let verdict = null;
        try { verdict = await validateDeviceToken(deviceToken); } catch { verdict = null; }
        const deviceOk = verdict === true || verdict?.ok === true;
        if (!deviceOk) {
          authError(verdict?.code || verdict?.payload?.code || 'token_invalid');
          return;
        }
      }
      if (conn.closed) return;
      conn.authed = true;
      conn.authPending = false;
      clearTimeout(authTimer);
      conn.send({ type: 'auth_ok' });
      const queued = conn.queued;
      conn.queued = [];
      for (const queuedMessage of queued) handleAuthedMessage(queuedMessage);
    }

    function handleAuthedMessage(message) {
      if (message.type === 'ping') {
        conn.send({ type: 'pong' });
      } else if (message.type === 'generate') {
        startGenerate(conn, message);
      } else if (message.type === 'cancel') {
        if (conn.active && conn.active.id === message.id) {
          conn.active.controller.abort();
        }
      }
      // A second auth and unknown types are ignored.
    }

    function handleMessage(text) {
      let message;
      try { message = JSON.parse(text); } catch {
        conn.close(1007, 'invalid JSON');
        return;
      }
      if (!message || typeof message !== 'object' || Array.isArray(message)) {
        conn.close(1007, 'invalid message');
        return;
      }
      if (!conn.authed) {
        if (conn.authPending) {
          // Auth was first; anything pipelined behind it waits for
          // the verdict instead of racing it.
          conn.queued.push(message);
          return;
        }
        if (message.type !== 'auth') {
          conn.send({ type: 'auth_error', code: 'unauthorized' });
          conn.close(1008, 'auth required');
          return;
        }
        conn.authPending = true;
        void handleAuth(message);
        return;
      }
      handleAuthedMessage(message);
    }

    socket.on('data', (chunk) => {
      let events;
      try {
        events = parser.push(chunk);
      } catch (err) {
        conn.close(err.closeCode || 1002, 'protocol error');
        return;
      }
      for (const ev of events) {
        if (ev.type === 'message') handleMessage(ev.data);
        else if (ev.type === 'ping') {
          try { socket.write(encodeWsFrame(ev.data, { opcode: 10 })); } catch { conn.destroy(); }
        } else if (ev.type === 'pong') {
          conn.alive = true;
        } else if (ev.type === 'close') {
          conn.close(1000, '');
          return;
        }
      }
    });
    socket.on('close', () => conn.destroy());
    socket.on('end', () => conn.destroy());
    socket.on('error', () => conn.destroy());
    if (head && head.length) socket.emit('data', head);
  }

  function closeAll() {
    for (const conn of [...allConns]) conn.destroy();
  }

  return {
    handleUpgrade,
    closeAll,
    counts: () => ({
      connections: allConns.size,
      active: [...allConns].filter((conn) => conn.active).length,
    }),
  };
}
