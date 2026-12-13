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
//
// Live voice calls ride the same socket: the hub owns call rooms
// (one per group, one Public room, one per DM pair) and relays
// WebRTC mesh signaling between authenticated participants.
// Membership/party status is checked through the injected
// authorizeCallRoom (legacy authorizeGroupCall for groups) on every
// join. When a call session starts, online audience members get a
// call_invite with autoAccept:true — clients auto-join when mic
// permission is already granted, else show a one-tap join prompt;
// a manual leave suppresses rejoin for that sessionId client-side.
// Audio itself is peer-to-peer (DTLS-SRTP) and never passes through
// this server. A new session RINGS its invitees (group/Public/DM
// audience except the caller) for callRingTimeoutMs (default 60 s):
// the session persists while the caller is present and invitees are
// pending, even when every other participant leaves and the caller
// is alone — a leave/disconnect is not a decline, so that peer goes
// back to pending. Ringing ends only when the caller leaves/ends/
// disconnects while alone, every pending invitee explicitly
// declines (call_decline), or the ring timeout expires; the last
// two end a lone-caller session, but only stop ringing (the call
// continues) when other participants are present. call_state /
// call_invite / call_joined carry additive ringing, callerId,
// invitees, declined and ringExpiresAt fields (older panels ignore
// them). When a session ends, the room is deleted and the whole
// audience (+ Admin, except device-device DMs) gets call_ended
// plus an inactive call_state, so every client clears
// call/invite/ringing and the next join starts a fresh session
// with a new invite. A
// same-device tab replace is not everyone leaving: the session
// continues with no call_ended in between. Chat change events
// from device-groups.mjs are fanned
// out via handleGroupEvent only to the conversation audience:
// group members + Admin, Public active devices + Admin, or the two
// DM parties (Admin only when Admin is a party).
import crypto from 'node:crypto';
import { isAllowedCorsOrigin } from './http.mjs';

const WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';
const MAX_PAYLOAD = 64 * 1024;
const AUTH_TIMEOUT_MS = 5_000;
const PING_INTERVAL_MS = 30_000;
const MAX_DEVICE_SOCKETS = 10;
const MAX_ADMIN_SOCKETS = 20;
const CALL_RING_TIMEOUT_MS = 60_000;
export const CALL_LIMITS = {
  maxParticipants: 12, // WebRTC mesh: each peer connects to every other
  maxSdpChars: 32_768,
  maxIceChars: 4_096,
  maxSignalsPerMinute: 300,
};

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
  const authorizeGroupCall = typeof options.authorizeGroupCall === 'function'
    ? options.authorizeGroupCall : null;
  const authorizeCallRoom = typeof options.authorizeCallRoom === 'function'
    ? options.authorizeCallRoom : null;
  // Public room on/off, carried in auth_ok so Admin/panel hide
  // Public without an extra status request. Updated live by
  // public_room_updated events; provider is the persisted truth.
  const getPublicEnabled = typeof options.getPublicEnabled === 'function'
    ? options.getPublicEnabled : null;
  let publicEnabled = options.publicEnabled !== false;
  async function currentPublicEnabled() {
    if (getPublicEnabled) {
      try {
        const value = await getPublicEnabled();
        if (typeof value === 'boolean') publicEnabled = value;
      } catch { /* keep last known */ }
    }
    return publicEnabled;
  }
  const iceServers = typeof options.iceServers === 'function'
    ? options.iceServers
    : () => (Array.isArray(options.iceServers) ? options.iceServers : []);
  const authTimeoutMs = options.authTimeoutMs ?? AUTH_TIMEOUT_MS;
  const pingIntervalMs = options.pingIntervalMs ?? PING_INTERVAL_MS;
  const callRingTimeoutMs = Number.isFinite(options.callRingTimeoutMs)
    && options.callRingTimeoutMs > 0
    ? options.callRingTimeoutMs : CALL_RING_TIMEOUT_MS;
  const now = typeof options.now === 'function' ? options.now : () => Date.now();

  const adminSockets = new Set();
  const deviceSockets = new Map(); // deviceId -> Set<conn>
  const lastCloseAt = new Map(); // deviceId -> ms of last socket close
  const allConns = new Set();
  // Live calls: roomKey -> {roomType, roomId, conversationId, name,
  // groupName, memberDeviceIds, notifyAdmin, sessionId, startedBy,
  // startedAt, callerId, inviteeIds: Set<inviteeId>, declinedIds:
  // Set<inviteeId>, ringTimer, ringExpiresAt,
  // participants: Map<participantId, {...}>}. Invitee ids are
  // 'device:<id>' or 'admin'. Room keys:
  // 'group:<id>', 'public', 'dm:...'. In-memory only: a redeploy
  // ends live calls (clients rejoin), messages persist in MongoDB.
  const callRooms = new Map();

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


  function sendToDevices(deviceIds, message) {
    for (const deviceId of deviceIds || []) pushDeviceStatus(deviceId, message);
  }

  function participantView(participant) {
    return {
      id: participant.id,
      kind: participant.kind,
      deviceId: participant.deviceId,
      name: participant.name,
      muted: participant.muted,
      speaking: participant.speaking,
      joinedAt: participant.joinedAt,
    };
  }

  function roomKeyFor(roomType, roomId) {
    if (roomType === 'public') return 'public';
    if (roomType === 'dm') return roomId; // already 'dm:...'
    return `group:${roomId}`;
  }

  function inviteeIdForConn(conn) {
    return conn.role === 'admin' ? 'admin' : `device:${conn.deviceId}`;
  }

  function ringingOf(room) {
    return Boolean(room && room.inviteeIds && room.inviteeIds.size > 0);
  }

  function roomFields(room) {
    return {
      roomType: room.roomType,
      roomId: room.roomId,
      conversationType: room.roomType,
      conversationId: room.conversationId,
      groupId: room.roomType === 'group' ? room.roomId : null,
      name: room.name,
      groupName: room.name,
      peer: room.peer || null,
      sessionId: room.sessionId,
      startedBy: room.startedBy,
      startedAt: room.startedAt,
      autoAccept: true,
      // Additive ringing state; older panels ignore these fields.
      ringing: ringingOf(room),
      callerId: room.callerId || null,
      caller: (room.callerId
        && room.participants.get(room.callerId)
        ? participantView(room.participants.get(room.callerId))
        : room.startedBy) || null,
      invitees: room.inviteeIds ? [...room.inviteeIds] : [],
      declined: room.declinedIds ? [...room.declinedIds] : [],
      ringExpiresAt: room.ringExpiresAt
        ? new Date(room.ringExpiresAt).toISOString() : null,
      ringTimeoutMs: callRingTimeoutMs,
    };
  }

  function callStateByKey(roomKey, fallback = {}) {
    const room = callRooms.get(roomKey);
    if (!room || room.participants.size === 0) {
      return {
        roomType: fallback.roomType || 'group',
        roomId: fallback.roomId || null,
        conversationType: fallback.roomType || 'group',
        conversationId: fallback.conversationId || fallback.roomId || null,
        groupId: (fallback.roomType || 'group') === 'group'
          ? (fallback.roomId || null) : null,
        sessionId: fallback.sessionId || null,
        autoAccept: true,
        active: false,
        participants: [],
        ringing: false,
        callerId: fallback.callerId || null,
        caller: fallback.caller || null,
        invitees: [],
        declined: fallback.declined || [],
        ringExpiresAt: null,
        ringTimeoutMs: callRingTimeoutMs,
      };
    }
    return {
      ...roomFields(room),
      active: true,
      participants: [...room.participants.values()].map(participantView),
    };
  }

  // Legacy: group call state by group id.
  function callState(groupId) {
    return callStateByKey(roomKeyFor('group', groupId),
      { roomType: 'group', roomId: groupId, conversationId: groupId });
  }

  function getCallStateForRoom(ref) {
    if (!ref || ref.type === 'group') return callState(ref ? ref.id : null);
    if (ref.type === 'public') {
      return callStateByKey('public',
        { roomType: 'public', roomId: 'public', conversationId: 'public' });
    }
    const id = ref.conversationId || ref.id || null;
    return callStateByKey(id, { roomType: 'dm', roomId: id, conversationId: id });
  }

  function sendToAllActiveDevices(message) {
    for (const [deviceId, set] of deviceSockets) {
      for (const conn of [...set]) {
        if (!conn.blockedCode) conn.send(message);
      }
      void deviceId;
    }
  }

  // Everyone who may see that a call is live / be invited: the room
  // audience (group members, DM parties, Public active devices) and
  // Admin sockets when Admin is in the audience. Device-device DM
  // calls never reach Admin.
  function sendToRoomAudience(room, message, { exceptConn = null, exceptDeviceId = null, exceptAdmin = false } = {}) {
    if (room.roomType === 'public') {
      for (const set of deviceSockets.values()) {
        for (const conn of [...set]) {
          if (!conn.blockedCode && conn !== exceptConn
            && conn.deviceId !== exceptDeviceId) conn.send(message);
        }
      }
    } else {
      for (const deviceId of room.memberDeviceIds || []) {
        const set = deviceSockets.get(deviceId);
        if (!set) continue;
        for (const conn of [...set]) {
          if (conn !== exceptConn && conn.deviceId !== exceptDeviceId) {
            conn.send(message);
          }
        }
      }
    }
    if (room.notifyAdmin && !exceptAdmin) {
      for (const conn of [...adminSockets]) {
        if (conn !== exceptConn) conn.send(message);
      }
    }
  }

  function broadcastCallState(roomKey) {
    const room = callRooms.get(roomKey);
    if (!room) return;
    sendToRoomAudience(room, { type: 'call_state', ...callStateByKey(roomKey) });
  }

  function clearRingTimer(room) {
    if (room.ringTimer) clearTimeout(room.ringTimer);
    room.ringTimer = null;
    room.ringExpiresAt = null;
  }

  // Ring timer runs while invitees are pending. It is armed when
  // ringing starts (session start, or a peer leaving an established
  // call back to a lone caller) and never extended by joins/leaves
  // while already running. On expiry a lone caller ends; with other
  // participants present only the ringing stops.
  function ensureRingTimer(roomKey, { force = false } = {}) {
    const room = callRooms.get(roomKey);
    if (!room || (!ringingOf(room) && !force) || room.ringTimer) return;
    room.ringExpiresAt = now() + callRingTimeoutMs;
    const sessionId = room.sessionId;
    room.ringTimer = setTimeout(() => {
      const current = callRooms.get(roomKey);
      if (!current || current.sessionId !== sessionId) return;
      current.ringTimer = null;
      current.ringExpiresAt = null;
      if (current.participants.size <= 1) {
        endSession(roomKey, 'ring_timeout');
      } else {
        current.inviteeIds.clear();
        broadcastCallState(roomKey);
      }
    }, callRingTimeoutMs);
    room.ringTimer.unref?.();
  }

  // End a session for the whole audience: detach any remaining
  // participants server-side (their clients clear on call_ended),
  // delete the room, broadcast call_ended + inactive call_state.
  function endSession(roomKey, reason) {
    const room = callRooms.get(roomKey);
    if (!room) return;
    clearRingTimer(room);
    const fields = {
      ...roomFields(room), ringing: false, invitees: [],
      ringExpiresAt: null,
    };
    for (const participant of room.participants.values()) {
      if (participant.conn.callRoomKey === roomKey) {
        participant.conn.callRoomKey = null;
        participant.conn.callGroupId = null;
        participant.conn.participantId = null;
      }
    }
    room.participants.clear();
    callRooms.delete(roomKey);
    sendToRoomAudience(room, { type: 'call_ended', ...fields, reason });
    sendToRoomAudience(room, {
      type: 'call_state',
      ...callStateByKey(roomKey, {
        roomType: fields.roomType, roomId: fields.roomId,
        conversationId: fields.conversationId,
        sessionId: fields.sessionId, callerId: fields.callerId,
        caller: fields.caller, declined: fields.declined,
      }),
    });
  }

  // After invitees resolve (decline / removal / device gone): if
  // nobody is left to ring, an established call just stops ringing,
  // while a lone caller ends instead of ringing nobody. A session
  // that never had invitees (caller alone in the room audience)
  // is untouched: it stays open until the caller leaves.
  function settleRinging(roomKey, reason = 'all_declined') {
    const room = callRooms.get(roomKey);
    if (!room || ringingOf(room)) return;
    if (room.participants.size > 1) {
      clearRingTimer(room);
      return;
    }
    if (room.participants.size === 1 && room.hadInvitees
      && room.startedBy
      && [...room.participants.keys()][0] === room.startedBy.id) {
      // The original caller is alone and nobody is left to ring.
      endSession(roomKey, reason);
    } else if (room.participants.size === 1) {
      // Lone remaining peer after the caller left an established
      // call: ringing stops, the open call stays until they leave.
      clearRingTimer(room);
    }
  }

  // keepRoomIfEmpty is only for a same-device tab replace: the
  // replacement join is already in flight, so the session must
  // survive the momentary empty room without broadcasting
  // call_ended / an inactive call_state that would clear every
  // client's invite/ringing and then resurrect the same
  // sessionId as if it were a new call.
  function leaveCall(conn, reason = 'left', { keepRoomIfEmpty = false } = {}) {
    const roomKey = conn.callRoomKey;
    if (!roomKey) return;
    conn.callRoomKey = null;
    conn.callGroupId = null;
    const participantId = conn.participantId;
    conn.participantId = null;
    const room = callRooms.get(roomKey);
    if (!room) return;
    const current = room.participants.get(participantId);
    const wasParticipant = Boolean(current && current.conn === conn);
    if (wasParticipant) {
      room.participants.delete(participantId);
      for (const other of room.participants.values()) {
        other.conn.send({
          type: 'call_participant_left', ...roomFields(room),
          participantId, reason,
        });
      }
    }
    if (room.participants.size === 0) {
      if (keepRoomIfEmpty) return;
      // Caller (or last participant) left/disconnected: ends even
      // while invitees are still pending.
      endSession(roomKey, reason);
      return;
    }
    const wasCaller = wasParticipant && participantId === room.callerId;
    if (wasParticipant) {
      const inviteeId = inviteeIdForConn(conn);
      if (wasCaller) {
        // Caller left an established call: the earliest remaining
        // participant becomes caller and ringing continues to the
        // pending invitees; the old caller is not re-rung.
        room.callerId = room.participants.keys().next().value;
        room.inviteeIds.delete(inviteeId);
      } else if (reason === 'left' || reason === 'disconnected') {
        // Everyone else leaving does not end a ringing call: the
        // leaver goes back to pending (a leave is not a decline;
        // clients suppress auto-rejoin for this session) and the
        // caller keeps ringing until end/timeout/all decline.
        if (!room.declinedIds.has(inviteeId)) {
          room.inviteeIds.add(inviteeId);
          room.hadInvitees = true;
        }
      } else {
        // Removed/deleted/switched away: no longer ringable.
        room.inviteeIds.delete(inviteeId);
      }
    }
    if (ringingOf(room)) {
      ensureRingTimer(roomKey);
    } else if (wasCaller) {
      // Caller left and nobody is pending: no ringing to bound;
      // remaining participants keep the established call.
      clearRingTimer(room);
    } else if (wasParticipant
      && room.participants.size === 1
      && [...room.participants.keys()][0] === room.callerId
      && reason !== 'left' && reason !== 'disconnected'
      && !room.inviteeIds.size) {
      // Last ringable invitee was removed: nobody left to ring.
      settleRinging(roomKey, 'no_invitees');
    } else if (wasParticipant
      && (reason === 'left' || reason === 'disconnected')
      && room.participants.size === 1 && room.hadInvitees) {
      // Lone caller waiting after everyone left (leaver had
      // declined before joining, so not re-pended): the ring
      // timeout still bounds the wait.
      ensureRingTimer(roomKey, { force: true });
    } else if (!ringingOf(room) && room.participants.size > 1) {
      clearRingTimer(room);
    }
    if (callRooms.get(roomKey) === room) broadcastCallState(roomKey);
  }

  function evictDeviceFromCalls(deviceId, reason = 'removed') {
    const set = deviceSockets.get(deviceId);
    if (set) {
      for (const conn of [...set]) {
        if (conn.callRoomKey) {
          const room = callRooms.get(conn.callRoomKey);
          conn.send({
            type: 'call_error',
            ...(room ? roomFields(room) : { groupId: conn.callGroupId }),
            code: reason, error: 'You were removed from this call.',
          });
          leaveCall(conn, reason);
        }
      }
    }
    for (const room of [...callRooms.values()]) {
      const participant = room.participants.get(`device:${deviceId}`);
      if (participant) leaveCall(participant.conn, reason);
    }
    // A removed/gone device is no longer a ringable invitee.
    for (const [roomKey, room] of [...callRooms]) {
      if (room.inviteeIds.delete(`device:${deviceId}`)) {
        settleRinging(roomKey, 'no_invitees');
        if (callRooms.get(roomKey) === room) broadcastCallState(roomKey);
      }
    }
  }

  function endCall(roomKey, reason = 'group_deleted') {
    const room = callRooms.get(roomKey);
    if (!room) return;
    if (room.participants.size === 0) {
      // Defensive: an empty room must never linger as a zombie
      // session; end it for the audience like a last leave does.
      endSession(roomKey, reason);
      return;
    }
    for (const participant of [...room.participants.values()]) {
      participant.conn.send({
        type: 'call_error', ...roomFields(room), code: reason,
        error: 'This call has ended.',
      });
    }
    endSession(roomKey, reason);
  }

  // Client call_join shapes:
  //   {groupId}                                  legacy group
  //   {conversationType:'group', conversationId}
  //   {conversationType:'public'}
  //   {conversationType:'dm', conversationId:'dm:...'} or {peer}
  // roomType/roomId are accepted as aliases.
  function callRefFromMessage(message) {
    const type = message.conversationType || message.roomType || null;
    const clean = (v) => (typeof v === 'string' ? v.trim().slice(0, 256) : '');
    if (type === 'public') return { type: 'public' };
    if (type === 'dm') {
      const conversationId = clean(message.conversationId || message.roomId);
      if (conversationId) return { type: 'dm', conversationId };
      const peer = clean(message.peer);
      if (peer) return { type: 'dm', peer };
      return null;
    }
    if (type === 'group' || !type) {
      const id = clean(message.conversationId || message.roomId || message.groupId);
      if (id) return { type: 'group', id };
      return null;
    }
    return null;
  }

  async function handleCallJoin(conn, message) {
    const ref = callRefFromMessage(message);
    const fail = (code, error) => conn.send({
      type: 'call_error',
      roomType: ref ? ref.type : null,
      roomId: ref ? (ref.id || ref.conversationId || 'public') : null,
      conversationType: ref ? ref.type : null,
      conversationId: ref ? (ref.conversationId || ref.id || 'public') : null,
      groupId: ref && ref.type === 'group' ? ref.id : null,
      code, error,
    });
    if (!ref) { fail('bad_request', 'groupId or conversation is required.'); return; }
    if (conn.role === 'device' && conn.blockedCode) {
      fail(conn.blockedCode, 'This device cannot join calls right now.');
      return;
    }
    const actor = conn.role === 'admin'
      ? { kind: 'admin' }
      : { kind: 'device', deviceId: conn.deviceId, deviceName: conn.deviceName };
    let verdict = null;
    try {
      if (authorizeCallRoom) verdict = await authorizeCallRoom(ref, actor);
      else if (authorizeGroupCall && ref.type === 'group') {
        verdict = await authorizeGroupCall(ref.id, actor);
        if (verdict && verdict.ok) {
          verdict = {
            ...verdict, roomType: 'group', roomId: ref.id,
            conversationId: ref.id, name: verdict.groupName,
            notifyAdmin: true,
          };
        }
      }
    } catch { verdict = null; }
    if (conn.closed) return;
    if (!verdict || !verdict.ok) {
      fail((verdict && verdict.code && verdict.code !== 'not_found'
        ? verdict.code : 'not_member'),
        'You are not a member of this conversation.');
      return;
    }
    const roomType = verdict.roomType || ref.type;
    const roomId = verdict.roomId || verdict.conversationId || ref.id || 'public';
    const roomKey = roomKeyFor(roomType, roomId);
    if (conn.callRoomKey && conn.callRoomKey !== roomKey) {
      leaveCall(conn, 'switched_room');
    }
    let room = callRooms.get(roomKey);
    const isNewSession = !room || room.participants.size === 0;
    if (!room) {
      room = {
        roomType,
        roomId,
        conversationId: verdict.conversationId || roomId,
        name: verdict.name || verdict.groupName || '',
        peer: verdict.peer || null,
        memberDeviceIds: verdict.memberDeviceIds || [],
        notifyAdmin: verdict.notifyAdmin !== false,
        sessionId: crypto.randomUUID(),
        startedBy: null,
        startedAt: new Date(now()).toISOString(),
        callerId: null,
        inviteeIds: new Set(),
        declinedIds: new Set(),
        hadInvitees: false,
        ringTimer: null,
        ringExpiresAt: null,
        participants: new Map(),
      };
      callRooms.set(roomKey, room);
    } else {
      room.name = verdict.name || verdict.groupName || room.name;
      if (verdict.peer) room.peer = verdict.peer;
      if (Array.isArray(verdict.memberDeviceIds)) {
        room.memberDeviceIds = verdict.memberDeviceIds;
      }
      if (typeof verdict.notifyAdmin === 'boolean') {
        room.notifyAdmin = verdict.notifyAdmin;
      }
      if (isNewSession) {
        clearRingTimer(room);
        room.sessionId = crypto.randomUUID();
        room.startedAt = new Date(now()).toISOString();
        room.startedBy = null;
        room.callerId = null;
        room.inviteeIds = new Set();
        room.declinedIds = new Set();
        room.hadInvitees = false;
      }
    }
    const participantId = conn.role === 'admin'
      ? `admin:${conn.id}` : `device:${conn.deviceId}`;
    const existing = room.participants.get(participantId);
    if (existing && existing.conn !== conn) {
      existing.conn.send({
        type: 'call_error', ...roomFields(room), code: 'replaced',
        error: 'This device joined the call from another tab.',
      });
      // Tab replace, not everyone leaving: keep the room/session
      // even when this was the sole participant (see leaveCall).
      leaveCall(existing.conn, 'replaced', { keepRoomIfEmpty: true });
    }
    if (!room.participants.has(participantId)
      && room.participants.size >= CALL_LIMITS.maxParticipants) {
      fail('call_full',
        `This call already has ${CALL_LIMITS.maxParticipants} participants.`);
      if (room.participants.size === 0) {
        clearRingTimer(room);
        callRooms.delete(roomKey);
      }
      return;
    }
    const participant = {
      conn,
      id: participantId,
      kind: conn.role,
      deviceId: conn.role === 'device' ? conn.deviceId : null,
      name: conn.role === 'admin' ? 'Admin' : (conn.deviceName || 'Device'),
      muted: Boolean(message.muted),
      speaking: false,
      joinedAt: new Date(now()).toISOString(),
    };
    const alreadyIn = room.participants.has(participantId);
    room.participants.set(participantId, participant);
    if (!room.startedBy) room.startedBy = participantView(participant);
    if (isNewSession) {
      // Ring the whole audience except the caller: group/DM
      // members (online or not — they ring on reconnect within
      // the timeout), Public devices online now, plus Admin when
      // Admin is in the audience.
      room.callerId = participantId;
      room.inviteeIds = new Set();
      if (roomType === 'public') {
        for (const [deviceId, set] of deviceSockets) {
          if ([...set].some((c) => !c.blockedCode)) {
            room.inviteeIds.add(`device:${deviceId}`);
          }
        }
      } else {
        for (const deviceId of room.memberDeviceIds || []) {
          room.inviteeIds.add(`device:${deviceId}`);
        }
      }
      if (room.notifyAdmin) room.inviteeIds.add('admin');
      room.inviteeIds.delete(inviteeIdForConn(conn));
      room.declinedIds = new Set();
      room.hadInvitees = room.inviteeIds.size > 0;
    } else {
      // Joining answers the ring for this invitee.
      room.inviteeIds.delete(inviteeIdForConn(conn));
      room.declinedIds.delete(inviteeIdForConn(conn));
      if (roomType === 'group' && Array.isArray(room.memberDeviceIds)) {
        for (const inviteeId of [...room.inviteeIds]) {
          if (inviteeId.startsWith('device:')
            && !room.memberDeviceIds.includes(inviteeId.slice(7))) {
            room.inviteeIds.delete(inviteeId);
          }
        }
      }
    }
    if (ringingOf(room)) ensureRingTimer(roomKey);
    else if (room.participants.size > 1) clearRingTimer(room);
    conn.callRoomKey = roomKey;
    conn.callGroupId = roomType === 'group' ? roomId : null;
    conn.participantId = participantId;
    conn.send({
      type: 'call_joined',
      ...roomFields(room),
      selfId: participantId,
      participants: [...room.participants.values()].map(participantView),
      iceServers: iceServers(),
      limits: { maxParticipants: CALL_LIMITS.maxParticipants },
    });
    if (!alreadyIn) {
      for (const other of room.participants.values()) {
        if (other.conn !== conn) {
          other.conn.send({
            type: 'call_participant_joined',
            ...roomFields(room),
            participant: participantView(participant),
          });
        }
      }
    }
    // Auto-accept invite: only when this join STARTS a session, so
    // online audience members auto-join (mic already granted) or get
    // a one-tap prompt. Later joins just update call_state.
    if (isNewSession && !alreadyIn) {
      sendToRoomAudience(room, {
        type: 'call_invite',
        ...roomFields(room),
        caller: participantView(participant),
        participants: [...room.participants.values()].map(participantView),
      }, {
        exceptConn: conn,
        exceptDeviceId: conn.role === 'device' ? conn.deviceId : null,
        exceptAdmin: conn.role === 'admin',
      });
    }
    broadcastCallState(roomKey);
  }

  // Explicit decline of a ringing invite. Older panels decline
  // locally only (no message): their invite stays pending until
  // the ring timeout, which is the compatible fallback. Admin and
  // newer clients send call_decline so all-decline can end a
  // lone-caller session at once.
  async function handleCallDecline(conn, message) {
    const ref = callRefFromMessage(message);
    if (!ref) return;
    if (conn.role === 'device' && conn.blockedCode) return;
    const actor = conn.role === 'admin'
      ? { kind: 'admin' }
      : { kind: 'device', deviceId: conn.deviceId, deviceName: conn.deviceName };
    let verdict = null;
    try {
      if (authorizeCallRoom) verdict = await authorizeCallRoom(ref, actor);
      else if (authorizeGroupCall && ref.type === 'group') {
        verdict = await authorizeGroupCall(ref.id, actor);
        if (verdict && verdict.ok) {
          verdict = { ...verdict, roomType: 'group', roomId: ref.id };
        }
      }
    } catch { verdict = null; }
    if (conn.closed || !verdict || !verdict.ok) return;
    const roomType = verdict.roomType || ref.type;
    const roomId = verdict.roomId || verdict.conversationId || ref.id || 'public';
    const roomKey = roomKeyFor(roomType, roomId);
    const room = callRooms.get(roomKey);
    if (!room || room.participants.size === 0) return;
    if (typeof message.sessionId === 'string' && message.sessionId
      && message.sessionId !== room.sessionId) return;
    const inviteeId = inviteeIdForConn(conn);
    // A participant leaves instead of declining; the caller ends
    // by leaving. Neither is a decline.
    if ([...room.participants.values()].some(
      (participant) => inviteeIdForConn(participant.conn) === inviteeId)) return;
    const wasPending = room.inviteeIds.delete(inviteeId);
    room.declinedIds.add(inviteeId);
    if (wasPending && !ringingOf(room)) {
      settleRinging(roomKey, 'all_declined');
    }
    if (callRooms.get(roomKey) === room) broadcastCallState(roomKey);
  }

  // Caller ending the call for everyone (Admin End call / newer
  // clients). A non-caller call_end is just a leave.
  function handleCallEnd(conn) {
    const roomKey = conn.callRoomKey;
    if (!roomKey) return;
    const room = callRooms.get(roomKey);
    if (room && conn.participantId === room.callerId) {
      endSession(roomKey, 'ended_by_caller');
    } else {
      leaveCall(conn, 'left');
    }
  }

  // Ringing invites for a socket that (re)connects while a call is
  // still ringing it: offline invitees ring when they come online
  // within the timeout instead of missing the call entirely.
  function sendPendingCallInvites(conn) {
    if (conn.role === 'device' && conn.blockedCode) return;
    const inviteeId = inviteeIdForConn(conn);
    for (const room of callRooms.values()) {
      if (!ringingOf(room) || !room.inviteeIds.has(inviteeId)) continue;
      if (conn.role === 'admin' && !room.notifyAdmin) continue;
      conn.send({
        type: 'call_invite',
        ...roomFields(room),
        participants: [...room.participants.values()].map(participantView),
      });
      conn.send({ type: 'call_state', ...callStateByKey(
        roomKeyFor(room.roomType, room.roomId)) });
    }
  }

  function validSignal(signal) {
    if (!signal || typeof signal !== 'object' || Array.isArray(signal)) return null;
    if (signal.kind === 'offer' || signal.kind === 'answer') {
      if (typeof signal.sdp !== 'string' || !signal.sdp
        || signal.sdp.length > CALL_LIMITS.maxSdpChars) return null;
      return { kind: signal.kind, sdp: signal.sdp };
    }
    if (signal.kind === 'ice') {
      const candidate = signal.candidate;
      if (candidate !== null
        && (typeof candidate !== 'object' || Array.isArray(candidate))) return null;
      let encoded;
      try { encoded = JSON.stringify(candidate); } catch { return null; }
      if (!encoded || encoded.length > CALL_LIMITS.maxIceChars) return null;
      return { kind: 'ice', candidate };
    }
    return null;
  }

  function messageMatchesRoom(conn, message) {
    if (!conn.callRoomKey) return false;
    const ref = callRefFromMessage(message);
    if (!ref) return true; // room implied by the joined connection
    if (ref.type === 'public') return conn.callRoomKey === 'public';
    if (ref.type === 'dm') {
      return !ref.conversationId || conn.callRoomKey === ref.conversationId;
    }
    return conn.callRoomKey === roomKeyFor('group', ref.id);
  }

  function handleCallSignal(conn, message) {
    if (!conn.callRoomKey || !conn.participantId) return;
    if (!messageMatchesRoom(conn, message)) return;
    const room = callRooms.get(conn.callRoomKey);
    if (!room) return;
    const target = typeof message.to === 'string'
      ? room.participants.get(message.to) : null;
    if (!target || target.conn === conn) return;
    const signal = validSignal(message.signal);
    if (!signal) {
      conn.send({
        type: 'call_error', ...roomFields(room), code: 'bad_signal',
        error: 'Signal must be {kind:"offer"|"answer",sdp} or {kind:"ice",candidate}.',
      });
      return;
    }
    const nowMs = now();
    if (!conn.signalWindowAt || nowMs - conn.signalWindowAt >= 60_000) {
      conn.signalWindowAt = nowMs;
      conn.signalCount = 0;
    }
    conn.signalCount += 1;
    if (conn.signalCount > CALL_LIMITS.maxSignalsPerMinute) return;
    target.conn.send({
      type: 'call_signal', ...roomFields(room),
      from: conn.participantId, signal,
    });
  }

  function handleCallStateUpdate(conn, message) {
    if (!conn.callRoomKey || !conn.participantId) return;
    if (!messageMatchesRoom(conn, message)) return;
    const room = callRooms.get(conn.callRoomKey);
    const participant = room && room.participants.get(conn.participantId);
    if (!participant || participant.conn !== conn) return;
    let changed = false;
    if (message.type === 'call_mute' && typeof message.muted === 'boolean'
      && participant.muted !== message.muted) {
      participant.muted = message.muted;
      if (message.muted) participant.speaking = false;
      changed = true;
    }
    if (message.type === 'call_speaking'
      && typeof message.speaking === 'boolean'
      && participant.speaking !== message.speaking) {
      const nowMs = now();
      if (conn.lastSpeakingAt && nowMs - conn.lastSpeakingAt < 250) return;
      conn.lastSpeakingAt = nowMs;
      participant.speaking = message.speaking && !participant.muted;
      changed = true;
    }
    if (!changed) return;
    const update = {
      type: 'call_participant_state',
      ...roomFields(room),
      participantId: participant.id,
      muted: participant.muted,
      speaking: participant.speaking,
    };
    for (const other of room.participants.values()) other.conn.send(update);
    broadcastCallState(conn.callRoomKey);
  }

  // device-groups.mjs change events -> member panels + Admin.
  function handleGroupEvent(evt) {
    if (!evt) return;
    if (evt.kind === 'public_room_updated') {
      const enabled = typeof evt.publicEnabled === 'boolean'
        ? evt.publicEnabled : evt.enabled !== false;
      publicEnabled = enabled;
      // Turning Public off ends any live Public call at once;
      // group/DM calls are untouched.
      if (!enabled) endCall('public', 'public_disabled');
      const message = {
        type: 'public_room_updated',
        publicEnabled: enabled,
        enabled,
      };
      broadcastAdmin(message);
      sendToAllActiveDevices(message);
      return;
    }
    if (evt.kind === 'group_created' || evt.kind === 'group_updated') {
      const group = evt.group;
      if (!group) return;
      const roomKey = roomKeyFor('group', group.id);
      const room = callRooms.get(roomKey);
      if (room) {
        room.groupName = group.name;
        const previousMembers = room.memberDeviceIds || [];
        room.memberDeviceIds = group.memberDeviceIds || [];
        if (room.participants.size > 0 && room.hadInvitees) {
          for (const deviceId of room.memberDeviceIds) {
            const inviteeId = `device:${deviceId}`;
            if (!previousMembers.includes(deviceId)
              && !room.declinedIds.has(inviteeId)
              && ![...room.participants.values()].some(
                (participant) => participant.deviceId === deviceId)) {
              room.inviteeIds.add(inviteeId);
              const set = deviceSockets.get(deviceId);
              if (set) {
                for (const memberConn of [...set]) {
                  if (!memberConn.blockedCode) {
                    memberConn.send({
                      type: 'call_invite', ...roomFields(room),
                      participants: [...room.participants.values()]
                        .map(participantView),
                    });
                  }
                }
              }
            }
          }
          ensureRingTimer(roomKey);
        }
      }
      for (const deviceId of evt.removedDeviceIds || []) {
        evictDeviceFromCalls(deviceId, 'removed_from_group');
        pushDeviceStatus(deviceId, { type: 'group_removed', groupId: group.id });
      }
      sendToDevices(group.memberDeviceIds, { type: 'group_updated', group });
      broadcastAdmin({ type: 'group_updated', group });
      return;
    }
    if (evt.kind === 'group_deleted') {
      endCall(roomKeyFor('group', evt.groupId), 'group_deleted');
      sendToDevices(evt.memberDeviceIds, {
        type: 'group_deleted', groupId: evt.groupId,
      });
      broadcastAdmin({ type: 'group_deleted', groupId: evt.groupId });
      return;
    }
    // chat_message_created + kind aliases
    // (voice/attachment/location_message_created|_deleted) all
    // share one audience rule: conversation recipients, Admin
    // only when notifyAdmin (never device-device DMs). The old
    // voice-only branch broadcast to Admin unconditionally and
    // attachment/location aliases never existed.
    if (evt.kind === 'chat_message_created'
      || evt.kind === 'voice_message_created'
      || evt.kind === 'attachment_message_created'
      || evt.kind === 'location_message_created'
      || evt.kind === 'chat_message_deleted'
      || evt.kind === 'voice_message_deleted'
      || evt.kind === 'attachment_message_deleted'
      || evt.kind === 'location_message_deleted'
      || evt.kind === 'chat_messages_read') {
      const conv = evt.conversation || {};
      const message = {
        type: evt.kind,
        conversation: conv,
        conversationType: conv.type || null,
        conversationId: conv.id || null,
        conversationName: conv.name || evt.groupName || null,
        groupId: evt.groupId || null,
        groupName: evt.groupName
          || (conv.type === 'group' ? conv.name || null : null),
        ...(evt.message && evt.message.preview
          ? { preview: evt.message.preview } : {}),
        ...(evt.message ? { message: evt.message } : {}),
        ...(evt.messageId ? { messageId: evt.messageId } : {}),
        ...(evt.reader ? { reader: evt.reader } : {}),
        ...(evt.messageIds ? { messageIds: evt.messageIds } : {}),
        ...(evt.playedMessageId ? { playedMessageId: evt.playedMessageId } : {}),
        ...(evt.readAt ? { readAt: evt.readAt } : {}),
      };
      if (conv.type === 'public') sendToAllActiveDevices(message);
      else sendToDevices(evt.recipientDeviceIds || evt.memberDeviceIds, message);
      // Admin only when in the audience: never for device-device DMs.
      if (evt.notifyAdmin) broadcastAdmin(message);
    }
  }

  // Devices-service change events: mirror to Admin sockets and push
  // instant control state to the device's panel sockets.
  function handleDeviceChange(evt) {
    if (!evt) return;
    if (evt.deletedId) {
      evictDeviceFromCalls(evt.deletedId, 'device_deleted');
      broadcastAdmin({ type: 'device_deleted', id: evt.deletedId });
      pushDeviceStatus(evt.deletedId, {
        type: 'device_status', ok: false, code: 'token_invalid', device: null,
      });
      closeDeviceSockets(evt.deletedId, 1000, 'device deleted');
      return;
    }
    if (evt.device) broadcastAdmin({ type: 'device_updated', device: evt.device });
    if (evt.device && (evt.code
      || ['regenerate', 'unbind', 'activate'].includes(evt.kind))) {
      // Off/expired/replaced devices leave any live call at once;
      // their socket may stay open (blocked) for the unblock push.
      evictDeviceFromCalls(evt.device.id, evt.code || 'device_replaced');
      const set = deviceSockets.get(evt.device.id);
      if (set) {
        for (const conn of set) conn.blockedCode = evt.code || conn.blockedCode;
      }
    } else if (evt.device && evt.kind === 'patch') {
      const set = deviceSockets.get(evt.device.id);
      if (set) for (const conn of set) conn.blockedCode = '';
    }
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
      id: crypto.randomUUID(),
      role: null,
      deviceId: null,
      deviceName: '',
      blockedCode: '',
      callGroupId: null,
      callRoomKey: null,
      participantId: null,
      signalWindowAt: 0,
      signalCount: 0,
      lastSpeakingAt: 0,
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
        leaveCall(conn, 'disconnected');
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
        conn.send({
          type: 'auth_ok', role: 'admin',
          publicEnabled: await currentPublicEnabled(),
          enabled: publicEnabled,
        });
        sendPendingCallInvites(conn);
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
        conn.deviceName = (verdict.device && verdict.device.name) || '';
        conn.blockedCode = verdict.code || '';
        conn.authed = true;
        deviceSocketSet(deviceId).add(conn);
        conn.send({
          type: 'auth_ok', role: 'device', device: verdict.device,
          publicEnabled: await currentPublicEnabled(),
          enabled: publicEnabled,
        });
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
        sendPendingCallInvites(conn);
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
      if (message.type === 'call_join') { void handleCallJoin(conn, message); return; }
      if (message.type === 'call_decline') { void handleCallDecline(conn, message); return; }
      if (message.type === 'call_end') { handleCallEnd(conn); return; }
      if (message.type === 'call_leave') { leaveCall(conn, 'left'); return; }
      if (message.type === 'call_signal') { handleCallSignal(conn, message); return; }
      if (message.type === 'call_mute' || message.type === 'call_speaking') {
        handleCallStateUpdate(conn, message);
        return;
      }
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
    for (const room of callRooms.values()) clearRingTimer(room);
    for (const conn of [...allConns]) conn.destroy();
  }

  return {
    handleUpgrade,
    broadcastAdmin,
    pushDeviceStatus,
    closeDeviceSockets,
    handleDeviceChange,
    handleGroupEvent,
    getCallState: callState,
    getCallStateForRoom,
    sendToDevices,
    isOnline,
    closeAll,
    counts: () => ({ admin: adminSockets.size, devices: deviceSockets.size }),
  };
}
