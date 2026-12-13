// Live Admin Devices over WebSocket (RFC 6455, Node stdlib only —
// the only runtime dependency stays mongodb).
//
// One endpoint (/api/device/socket) serves both roles; auth is the
// FIRST message ({type:'auth', role:'device'|'admin', token}), never
// a token in the URL or logs. Panel devices authenticate with the
// same device token as HTTP (off/expired devices stay connected in a
// blocked state so an admin turn-on/extend unblocks them instantly;
// replaced/invalid tokens are rejected and closed). Admin sockets
// authenticate with an admin SESSION token only — the API key alone
// never opens the live feed, same rule as Identity Check.
//
// Presence: a connected panel socket means online in Admin at once;
// the last socket closing means offline + last_seen persisted (the
// onPresence callback). The 60 s HTTP heartbeat remains the fallback
// when sockets are unavailable: online = socket connected, or a
// heartbeat newer than the last socket close within 3 minutes.
//
// Payloads carry only the existing Admin device view / public device
// view — no tokens, keys, or citizen data beyond what Admin already
// shows (sensitive account fields stay masked in the UI).
import crypto from 'node:crypto';
import { isAllowedCorsOrigin } from './http.mjs';

const WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';
const MAX_PAYLOAD = 64 * 1024;
const AUTH_TIMEOUT_MS = 5_000;
const PING_INTERVAL_MS = 30_000;
const MAX_DEVICE_SOCKETS = 10;
const MAX_ADMIN_SOCKETS = 20;

export function wsAcceptKey(key) {
  return crypto.createHash('sha1').update(String(key) + WS_GUID).digest('base64');
}

export class WsProtocolError extends Error {
  constructor(message, closeCode = 1002) {
    super(message);
    this.closeCode = closeCode;
  }
}

// Encode one frame. Server frames are unmasked; mask:true is for the
// test client (browsers mask automatically).
export function encodeWsFrame(data, { opcode = 1, fin = true, mask = false, maskKey = null } = {}) {
  const payload = Buffer.isBuffer(data) ? data : Buffer.from(String(data), 'utf8');
  const len = payload.length;
  let headerLen = 2;
  if (len >= 126 && len < 65536) headerLen += 2;
  else if (len >= 65536) headerLen += 8;
  if (mask) headerLen += 4;
  const frame = Buffer.alloc(headerLen + len);
  frame[0] = (fin ? 0x80 : 0) | (opcode & 0x0f);
  let offset = 2;
  if (len < 126) {
    frame[1] = len;
  } else if (len < 65536) {
    frame[1] = 126;
    frame.writeUInt16BE(len, offset);
    offset += 2;
  } else {
    frame[1] = 127;
    frame.writeBigUInt64BE(BigInt(len), offset);
    offset += 8;
  }
  if (mask) {
    frame[1] |= 0x80;
    const key = maskKey || crypto.randomBytes(4);
    key.copy(frame, offset);
    offset += 4;
    for (let i = 0; i < len; i += 1) frame[offset + i] = payload[i] ^ key[i % 4];
  } else {
    payload.copy(frame, offset);
  }
  return frame;
}

// Incremental frame parser. push(chunk) -> events:
// {type:'message',data} | {type:'ping'|'pong',data:Buffer} |
// {type:'close',code,reason}. Text messages only; fragmentation is
// reassembled; binary, RSV bits, unmasked client frames (when
// requireMask), oversized payloads and malformed control frames are
// protocol errors carrying the close code to answer with.
export class WsFrameParser {
  constructor({ requireMask = true, maxPayload = MAX_PAYLOAD } = {}) {
    this.requireMask = requireMask;
    this.maxPayload = maxPayload;
    this.buffer = Buffer.alloc(0);
    this.fragments = null; // {chunks: Buffer[], size: number}
  }

  push(chunk) {
    this.buffer = this.buffer.length ? Buffer.concat([this.buffer, chunk]) : chunk;
    const events = [];
    for (;;) {
      const frame = this.readFrame();
      if (!frame) break;
      const { fin, opcode, payload } = frame;
      if (opcode === 9 || opcode === 10) {
        events.push({ type: opcode === 9 ? 'ping' : 'pong', data: payload });
      } else if (opcode === 8) {
        const code = payload.length >= 2 ? payload.readUInt16BE(0) : 1005;
        const reason = payload.length > 2 ? payload.slice(2).toString('utf8') : '';
        events.push({ type: 'close', code, reason });
      } else if (opcode === 1) {
        if (this.fragments) {
          throw new WsProtocolError('new message before fragmented message finished');
        }
        if (fin) {
          events.push({ type: 'message', data: payload.toString('utf8') });
        } else {
          this.fragments = { chunks: [payload], size: payload.length };
        }
      } else if (opcode === 0) {
        if (!this.fragments) throw new WsProtocolError('continuation without start frame');
        this.fragments.chunks.push(payload);
        this.fragments.size += payload.length;
        if (this.fragments.size > this.maxPayload) {
          throw new WsProtocolError('message too large', 1009);
        }
        if (fin) {
          const data = Buffer.concat(this.fragments.chunks).toString('utf8');
          this.fragments = null;
          events.push({ type: 'message', data });
        }
      } else if (opcode === 2) {
        throw new WsProtocolError('binary messages not accepted', 1003);
      } else {
        throw new WsProtocolError(`unknown opcode ${opcode}`);
      }
    }
    return events;
  }

  readFrame() {
    const buf = this.buffer;
    if (buf.length < 2) return null;
    const b0 = buf[0];
    const b1 = buf[1];
    const fin = (b0 & 0x80) !== 0;
    const rsv = b0 & 0x70;
    const opcode = b0 & 0x0f;
    const masked = (b1 & 0x80) !== 0;
    let len = b1 & 0x7f;
    let offset = 2;
    if (rsv) throw new WsProtocolError('RSV bits set');
    if (this.requireMask && !masked) {
      throw new WsProtocolError('client frames must be masked');
    }
    const isControl = opcode >= 8;
    if (isControl && !fin) throw new WsProtocolError('fragmented control frame');
    if (len === 126) {
      if (buf.length < offset + 2) return null;
      len = buf.readUInt16BE(offset);
      offset += 2;
    } else if (len === 127) {
      if (buf.length < offset + 8) return null;
      const bigLen = buf.readBigUInt64BE(offset);
      offset += 8;
      if (bigLen > BigInt(this.maxPayload)) {
        throw new WsProtocolError('message too large', 1009);
      }
      len = Number(bigLen);
    }
    if (isControl && len > 125) throw new WsProtocolError('control frame too large');
    if (len > this.maxPayload) throw new WsProtocolError('message too large', 1009);
    let maskKey = null;
    if (masked) {
      if (buf.length < offset + 4) return null;
      maskKey = buf.slice(offset, offset + 4);
      offset += 4;
    }
    if (buf.length < offset + len) return null;
    let payload = buf.slice(offset, offset + len);
    if (maskKey) {
      payload = Buffer.from(payload);
      for (let i = 0; i < payload.length; i += 1) payload[i] ^= maskKey[i % 4];
    }
    this.buffer = buf.slice(offset + len);
    return { fin, opcode, payload };
  }
}

// Origin allowlist: the panel origins (github.io + *.bhata.gov.bd),
// dummy/localhost, and same-origin Admin — the same set as
// credentialed CORS. Anything else (or no Origin) is rejected
// before the upgrade.
export function wsOriginAllowed(req) {
  const origin = req.headers && req.headers.origin;
  if (!origin) return false;
  return isAllowedCorsOrigin(String(origin), req.headers.host);
}

export function createDeviceSocketHub(options = {}) {
  const validateDeviceToken = options.validateDeviceToken;
  const validateAdminToken = options.validateAdminToken;
  const onPresence = typeof options.onPresence === 'function' ? options.onPresence : null;
  const onDeviceLocation = typeof options.onDeviceLocation === 'function'
    ? options.onDeviceLocation : null;
  const authTimeoutMs = options.authTimeoutMs ?? AUTH_TIMEOUT_MS;
  const pingIntervalMs = options.pingIntervalMs ?? PING_INTERVAL_MS;
  const now = typeof options.now === 'function' ? options.now : () => Date.now();

  const adminSockets = new Set();
  const deviceSockets = new Map(); // deviceId -> Set<conn>
  const lastCloseAt = new Map(); // deviceId -> ms of last socket close
  const allConns = new Set();

  function deviceSocketSet(deviceId) {
    let set = deviceSockets.get(deviceId);
    if (!set) { set = new Set(); deviceSockets.set(deviceId, set); }
    return set;
  }

  // Presence for the Admin view: true while any socket is connected;
  // false right after the last close (until a newer heartbeat proves
  // the panel is still alive without a socket); null = no socket
  // knowledge, fall back to the heartbeat window.
  function isOnline(deviceId, lastSeenAt) {
    const set = deviceSockets.get(deviceId);
    if (set && set.size > 0) return true;
    const closedAt = lastCloseAt.get(deviceId);
    if (closedAt) {
      const seenMs = lastSeenAt ? Date.parse(lastSeenAt) : 0;
      // The presence touch on close writes last_seen moments after
      // closedAt; only a heartbeat well after the close (panel still
      // alive without a socket) revives the heartbeat fallback.
      if (!(seenMs > closedAt + 5_000)) return false;
    }
    return null;
  }

  function broadcastAdmin(message) {
    for (const conn of [...adminSockets]) conn.send(message);
  }

  function pushDeviceStatus(deviceId, message) {
    const set = deviceSockets.get(deviceId);
    if (!set) return;
    for (const conn of [...set]) conn.send(message);
  }

  function closeDeviceSockets(deviceId, code = 1000, reason = '') {
    const set = deviceSockets.get(deviceId);
    if (!set) return;
    for (const conn of [...set]) conn.close(code, reason);
  }

  // Devices-service change events: mirror to Admin sockets and push
  // instant control state to the device's panel sockets.
  function handleDeviceChange(evt) {
    if (!evt) return;
    if (evt.deletedId) {
      broadcastAdmin({ type: 'device_deleted', id: evt.deletedId });
      pushDeviceStatus(evt.deletedId, {
        type: 'device_status', ok: false, code: 'token_invalid', device: null,
      });
      closeDeviceSockets(evt.deletedId, 1000, 'device deleted');
      return;
    }
    if (evt.device) broadcastAdmin({ type: 'device_updated', device: evt.device });
    if (evt.device && evt.publicDevice !== undefined) {
      const replaced = ['regenerate', 'unbind', 'activate'].includes(evt.kind);
      pushDeviceStatus(evt.device.id, {
        type: 'device_status',
        ok: !replaced && !evt.code,
        code: replaced ? 'device_replaced' : (evt.code || ''),
        device: evt.publicDevice || null,
      });
    }
    // Binding died (regenerate/unbind) or was replaced by a fresh
    // activation: old panel sockets get the push above, then close.
    if (evt.device && ['regenerate', 'unbind', 'activate'].includes(evt.kind)) {
      closeDeviceSockets(evt.device.id, 1000, evt.kind);
    }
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

    const parser = new WsFrameParser({ requireMask: true, maxPayload: MAX_PAYLOAD });
    const conn = {
      role: null,
      deviceId: null,
      authed: false,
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
        if (conn.role === 'admin') adminSockets.delete(conn);
        if (conn.role === 'device' && conn.deviceId) {
          const set = deviceSockets.get(conn.deviceId);
          if (set) {
            set.delete(conn);
            if (set.size === 0) {
              deviceSockets.delete(conn.deviceId);
              lastCloseAt.set(conn.deviceId, now());
              if (onPresence) {
                Promise.resolve(onPresence(conn.deviceId, false)).catch(() => {});
              }
            }
          }
        }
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

    async function handleAuth(message) {
      const role = message.role;
      const token = typeof message.token === 'string' ? message.token : '';
      if (role === 'admin') {
        let ok = false;
        try { ok = Boolean(validateAdminToken && await validateAdminToken(token)); } catch { ok = false; }
        if (!ok) {
          conn.send({ type: 'auth_error', code: 'unauthorized' });
          conn.close(1008, 'unauthorized');
          return;
        }
        if (adminSockets.size >= MAX_ADMIN_SOCKETS) {
          conn.close(1013, 'too many admin sockets');
          return;
        }
        conn.role = 'admin';
        conn.authed = true;
        adminSockets.add(conn);
        conn.send({ type: 'auth_ok', role: 'admin' });
        return;
      }
      if (role === 'device') {
        let verdict = null;
        try {
          verdict = validateDeviceToken ? await validateDeviceToken(token) : null;
        } catch { verdict = null; }
        if (!verdict || !verdict.ok) {
          const code = (verdict && verdict.code) || 'token_invalid';
          conn.send({ type: 'auth_error', code });
          conn.close(1008, code);
          return;
        }
        const deviceId = verdict.device && verdict.device.id;
        if (!deviceId) {
          conn.send({ type: 'auth_error', code: 'token_invalid' });
          conn.close(1008, 'token_invalid');
          return;
        }
        if (deviceSocketSet(deviceId).size >= MAX_DEVICE_SOCKETS) {
          conn.close(1013, 'too many device sockets');
          return;
        }
        conn.role = 'device';
        conn.deviceId = deviceId;
        conn.authed = true;
        deviceSocketSet(deviceId).add(conn);
        conn.send({ type: 'auth_ok', role: 'device', device: verdict.device });
        // Off/expired devices stay connected blocked so the admin
        // turn-on/extend push reaches them instantly.
        conn.send({
          type: 'device_status',
          ok: !verdict.code,
          code: verdict.code || '',
          device: verdict.device,
        });
        if (onPresence) {
          Promise.resolve(onPresence(deviceId, true)).catch(() => {});
        }
        return;
      }
      conn.send({ type: 'auth_error', code: 'unauthorized' });
      conn.close(1008, 'unauthorized');
    }

    function handleMessage(text) {
      let message;
      try { message = JSON.parse(text); } catch {
        conn.close(1007, 'invalid JSON');
        return;
      }
      if (!message || typeof message !== 'object') {
        conn.close(1007, 'invalid message');
        return;
      }
      if (!conn.authed) {
        if (message.type !== 'auth') {
          conn.send({ type: 'auth_error', code: 'unauthorized' });
          conn.close(1008, 'auth required');
          return;
        }
        void handleAuth(message);
        return;
      }
      if (message.type === 'ping') conn.send({ type: 'pong' });
      if (message.type === 'location' && conn.role === 'device' && conn.deviceId
          && onDeviceLocation) {
        // Authenticated device only; coordinates go to the encrypted
        // device store and Admin feed, never to logs or other panels.
        Promise.resolve(onDeviceLocation(conn.deviceId, message.location)).catch(() => {});
      }
      // Other client messages are ignored: control flows server->panel,
      // work/account data keeps riding the HTTP endpoints.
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
    // Upgraded sockets can half-close (FIN without full close) when a
    // tab/browser goes away; 'end' is the disconnect signal then.
    socket.on('end', () => conn.destroy());
    socket.on('error', () => conn.destroy());
    if (head && head.length) socket.emit('data', head);
  }

  function closeAll() {
    for (const conn of [...allConns]) conn.destroy();
  }

  return {
    handleUpgrade,
    broadcastAdmin,
    pushDeviceStatus,
    closeDeviceSockets,
    handleDeviceChange,
    isOnline,
    closeAll,
    counts: () => ({ admin: adminSockets.size, devices: deviceSockets.size }),
  };
}
