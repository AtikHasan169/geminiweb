import { useCallback, useEffect, useRef, useState } from 'react';
import type { FormEvent } from 'react';
import {
  Check, CheckCheck, Download, FileText, Footprints, Globe,
  Image as ImageIcon, MapPin, MessageCircle, Mic, MicOff, Navigation,
  Paperclip, PhoneCall, PhoneOff, Play, Plus, RefreshCw, Reply, Send,
  Trash2, Users, X,
} from 'lucide-react';

// Admin device chat: groups, Public room (all active devices), and
// personal DMs (Admin's own only — device-device DMs are private
// and never shown here). Text, voice, photo/file attachment and
// shared-location messages in every conversation, unread badges,
// read/played state, and live WebRTC voice calls (mesh, signaling
// over /api/device/socket).
//
// Auto-accept: a call_invite for a new session auto-joins when mic
// permission is already granted (navigator.permissions); otherwise
// a one-tap Join banner shows. Leaving manually suppresses rejoin
// for that call session. Mobile-first: 44px tap targets, one column.

interface GroupMember {
  id: string;
  name: string;
  status: 'active' | 'off' | 'expired';
  online: boolean;
}

interface CallParticipant {
  id: string;
  kind: 'admin' | 'device';
  deviceId: string | null;
  name: string;
  muted: boolean;
  speaking: boolean;
  joinedAt: string;
}

interface CallState {
  active: boolean;
  participants: CallParticipant[];
  sessionId?: string | null;
  roomType?: string;
  roomId?: string | null;
  conversationId?: string | null;
}

interface DeviceGroup {
  id: string;
  name: string;
  memberDeviceIds: string[];
  members: GroupMember[];
  memberCount: number;
  unreadCount?: number;
  createdAt: string;
  updatedAt: string;
  call?: CallState;
}

interface AttachmentMeta {
  kind?: string;
  fileName?: string | null;
  mimeType?: string | null;
  size?: number | null;
  caption?: string | null;
}

interface LocationMeta {
  kind?: string;
  latitude: number;
  longitude: number;
  accuracy?: number | null;
  capturedAt?: string | null;
}

interface ChatMessage {
  id: string;
  kind: 'text' | 'voice' | 'attachment' | 'location';
  conversationType: 'group' | 'public' | 'dm';
  conversationId: string;
  groupId: string | null;
  senderKind: 'admin' | 'device';
  senderDeviceId: string | null;
  senderName: string;
  replyToId: string | null;
  text: string | null;
  mimeType: string | null;
  durationMs: number | null;
  sizeBytes: number | null;
  // Attachment / location metadata (nested, with flat fallbacks).
  attachment?: AttachmentMeta | null;
  location?: LocationMeta | null;
  fileName?: string | null;
  caption?: string | null;
  size?: number | null;
  latitude?: number | null;
  longitude?: number | null;
  accuracy?: number | null;
  capturedAt?: string | null;
  readBy: string[];
  playedBy: string[];
  readCount: number;
  mine?: boolean;
  read?: boolean;
  played?: boolean;
  createdAt: string;
  expiresAt: string;
}

interface DmConversation {
  type: 'dm';
  id: string;
  name: string;
  peer: { kind: string; deviceId: string | null; name: string; status: string; online: boolean | null };
  unreadCount: number;
  lastMessageAt: string | null;
  lastMessage: ChatMessage | null;
  call?: CallState;
}

interface PublicRoom {
  type: 'public';
  id: string;
  name: string;
  members: GroupMember[];
  memberCount: number;
  unreadCount?: number;
  call?: CallState;
}

interface DeviceLite {
  id: string;
  name: string;
  status: 'active' | 'off' | 'expired';
  online: boolean;
}

interface CallInvite {
  roomType: 'group' | 'public' | 'dm';
  roomId: string | null;
  conversationId: string | null;
  groupId: string | null;
  name: string;
  sessionId: string;
  caller: CallParticipant;
  autoAccept: boolean;
}

type Tab = 'groups' | 'public' | 'dms';
// Conversation key: 'group:<id>' | 'public' | 'dm:<deviceId>' (Admin peer)
type ConvKey = string;

interface Props {
  adminToken?: string | null;
  onUnauthorized?: () => void;
}

const MAX_RECORD_MS = 120_000;
const MAX_TEXT_CHARS = 2000;
const MAX_ATTACHMENT_BYTES = 5 * 1024 * 1024;

function formatDuration(ms: number): string {
  const total = Math.max(0, Math.round(ms / 1000));
  return `${Math.floor(total / 60)}:${String(total % 60).padStart(2, '0')}`;
}

function formatWhen(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return date.toLocaleString(undefined, {
    day: 'numeric', month: 'short', hour: 'numeric', minute: '2-digit',
  });
}

function formatBytes(bytes: number | null | undefined): string {
  if (typeof bytes !== 'number' || !Number.isFinite(bytes) || bytes < 0) return '';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

function attachmentOf(message: ChatMessage): Required<Omit<AttachmentMeta, 'kind'>> {
  const meta = message.attachment || {};
  return {
    fileName: meta.fileName || message.fileName || 'attachment',
    mimeType: meta.mimeType || message.mimeType || 'application/octet-stream',
    size: meta.size ?? message.size ?? message.sizeBytes ?? null,
    caption: meta.caption || message.caption || null,
  };
}

function isImageAttachment(message: ChatMessage): boolean {
  return (attachmentOf(message).mimeType || '').startsWith('image/');
}

function locationOf(message: ChatMessage): LocationMeta | null {
  const meta = message.location || null;
  const latitude = meta?.latitude ?? message.latitude;
  const longitude = meta?.longitude ?? message.longitude;
  if (typeof latitude !== 'number' || typeof longitude !== 'number'
    || !Number.isFinite(latitude) || !Number.isFinite(longitude)
    || latitude < -90 || latitude > 90
    || longitude < -180 || longitude > 180) return null;
  return {
    latitude,
    longitude,
    accuracy: meta?.accuracy ?? message.accuracy ?? null,
    capturedAt: meta?.capturedAt ?? message.capturedAt ?? null,
  };
}

function messagePreview(message: ChatMessage): string {
  if (message.kind === 'text') return message.text || '';
  if (message.kind === 'voice') {
    return `Voice message (${formatDuration(message.durationMs || 0)})`;
  }
  if (message.kind === 'attachment') {
    const meta = attachmentOf(message);
    return `${isImageAttachment(message) ? 'Photo' : 'File'}: ${meta.fileName}`;
  }
  if (message.kind === 'location') return 'Shared location';
  return 'Message';
}

function pickRecorderMime(): string {
  const candidates = [
    'audio/webm;codecs=opus', 'audio/webm', 'audio/mp4', 'audio/ogg;codecs=opus',
  ];
  for (const mime of candidates) {
    try {
      if (typeof MediaRecorder !== 'undefined' && MediaRecorder.isTypeSupported(mime)) {
        return mime;
      }
    } catch { /* try next */ }
  }
  return '';
}

async function blobToBase64(blob: Blob): Promise<string> {
  const buffer = await blob.arrayBuffer();
  const bytes = new Uint8Array(buffer);
  let binary = '';
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(binary);
}

function messagesPath(convKey: ConvKey): string {
  if (convKey === 'public') return '/api/admin/public/messages';
  if (convKey.startsWith('dm:')) {
    return `/api/admin/dm/${encodeURIComponent(convKey.slice(3))}/messages`;
  }
  return `/api/admin/device-groups/${encodeURIComponent(convKey.slice(6))}/messages`;
}

function convKeyOfMessage(message: ChatMessage): ConvKey | null {
  if (message.conversationType === 'public') return 'public';
  if (message.conversationType === 'group') return `group:${message.conversationId}`;
  if (message.conversationType === 'dm') {
    // Admin is a party: peer is the device sender/recipient. The
    // conversationId is dm:admin|device:<id>.
    const match = message.conversationId.match(/device:([^|]+)/);
    return match ? `dm:${match[1]}` : null;
  }
  return null;
}

function callKeyOf(roomType: string, roomId: string | null, conversationId: string | null): ConvKey | null {
  if (roomType === 'public') return 'public';
  if (roomType === 'group' && roomId) return `group:${roomId}`;
  if (roomType === 'dm' && conversationId) {
    const match = conversationId.match(/device:([^|]+)/);
    return match ? `dm:${match[1]}` : null;
  }
  return null;
}

export function DeviceGroupsAdminCard({ adminToken, onUnauthorized }: Props) {
  const [tab, setTab] = useState<Tab>('groups');
  const [groups, setGroups] = useState<DeviceGroup[]>([]);
  const [devices, setDevices] = useState<DeviceLite[]>([]);
  const [publicRoom, setPublicRoom] = useState<PublicRoom | null>(null);
  const [dmConversations, setDmConversations] = useState<DmConversation[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [selectedDmPeer, setSelectedDmPeer] = useState<string | null>(null);
  const [messages, setMessages] = useState<ChatMessage[]>([]);
  const [feedback, setFeedback] = useState<{ type: 'ok' | 'err'; text: string } | null>(null);
  const [loading, setLoading] = useState(false);
  const [newName, setNewName] = useState('');
  const [createMemberIds, setCreateMemberIds] = useState<Set<string>>(new Set());
  const [addDeviceId, setAddDeviceId] = useState('');
  const [rename, setRename] = useState('');
  const [replyTo, setReplyTo] = useState<ChatMessage | null>(null);
  const [textDraft, setTextDraft] = useState('');
  const [sendingText, setSendingText] = useState(false);
  const [recordingMs, setRecordingMs] = useState<number | null>(null);
  const [sendingVoice, setSendingVoice] = useState(false);
  const [audioUrls, setAudioUrls] = useState<Record<string, string>>({});
  const [pendingFile, setPendingFile] = useState<File | null>(null);
  const [pendingPreviewUrl, setPendingPreviewUrl] = useState<string | null>(null);
  const [sendingAttachment, setSendingAttachment] = useState(false);
  const [sendingLocation, setSendingLocation] = useState(false);
  const [attachmentUrls, setAttachmentUrls] = useState<Record<string, string>>({});
  const [attachmentState, setAttachmentState] = useState<
    Record<string, 'loading' | 'error'>>({});
  const [invite, setInvite] = useState<CallInvite | null>(null);
  const seenToastIdsRef = useRef<Set<string>>(new Set());
  const [toasts, setToasts] = useState<Array<{
    id: string; key: ConvKey; title: string; body: string;
  }>>([]);
  const [notifyPermission, setNotifyPermission] = useState<string>(
    typeof Notification !== 'undefined' ? Notification.permission : 'unsupported');
  const [callStates, setCallStates] = useState<Record<string, CallState>>({});

  // Live call state.
  const [callKey, setCallKey] = useState<ConvKey | null>(null);
  const [callSessionId, setCallSessionId] = useState<string | null>(null);
  const [selfId, setSelfId] = useState<string | null>(null);
  const [participants, setParticipants] = useState<CallParticipant[]>([]);
  const [muted, setMuted] = useState(false);
  const [joining, setJoining] = useState(false);
  const [socketReady, setSocketReady] = useState(false);

  const socketRef = useRef<WebSocket | null>(null);
  const localStreamRef = useRef<MediaStream | null>(null);
  const peersRef = useRef<Map<string, RTCPeerConnection>>(new Map());
  const pendingIceRef = useRef<Map<string, RTCIceCandidateInit[]>>(new Map());
  const remoteAudioRef = useRef<Map<string, HTMLAudioElement>>(new Map());
  const iceServersRef = useRef<RTCIceServer[]>([{ urls: 'stun:stun.l.google.com:19302' }]);
  const callKeyRef = useRef<ConvKey | null>(null);
  callKeyRef.current = callKey;
  const callSessionRef = useRef<string | null>(null);
  callSessionRef.current = callSessionId;
  const mutedRef = useRef(false);
  mutedRef.current = muted;
  const recorderRef = useRef<MediaRecorder | null>(null);
  const recordChunksRef = useRef<Blob[]>([]);
  const recordStartedRef = useRef(0);
  const recordTimerRef = useRef<number | null>(null);
  const recordStreamRef = useRef<MediaStream | null>(null);
  const speakingTimerRef = useRef<number | null>(null);
  const audioContextRef = useRef<AudioContext | null>(null);
  // Sessions Admin manually left / declined: never auto-rejoin.
  const suppressedSessionsRef = useRef<Set<string>>(new Set());
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const pendingPreviewUrlRef = useRef<string | null>(null);
  pendingPreviewUrlRef.current = pendingPreviewUrl;
  const attachmentUrlsRef = useRef<Record<string, string>>({});
  attachmentUrlsRef.current = attachmentUrls;
  const attachmentLoadingRef = useRef<Set<string>>(new Set());
  const joiningRef = useRef(false);
  const groupsRef = useRef<DeviceGroup[]>([]);
  groupsRef.current = groups;
  const dmConversationsRef = useRef<DmConversation[]>([]);
  dmConversationsRef.current = dmConversations;
  // Incoming-call ringing: oscillator after user interaction
  // (autoplay-safe), vibration where available, visual banner
  // always. Stops on join / leave / decline / call end, 30s cap.
  const ringRef = useRef<{
    sessionId: string; startedAt: number;
    interval: number; cap: number; stopTimer: number | null;
  } | null>(null);
  const ringAudioRef = useRef<AudioContext | null>(null);
  const ringUnlockedRef = useRef(false);

  const selected = groups.find((g) => g.id === selectedId) || null;
  const selectedDm = dmConversations.find(
    (c) => c.peer.deviceId === selectedDmPeer) || null;
  const currentConvKey: ConvKey | null = tab === 'public' ? 'public'
    : tab === 'dms' ? (selectedDmPeer ? `dm:${selectedDmPeer}` : null)
      : (selectedId ? `group:${selectedId}` : null);
  const currentConvKeyRef = useRef<ConvKey | null>(null);
  currentConvKeyRef.current = currentConvKey;

  const headers = useCallback(
    (extra: Record<string, string> = {}): Record<string, string> => ({
      ...(adminToken ? { Authorization: `Bearer ${adminToken}` } : {}),
      ...extra,
    }),
    [adminToken],
  );

  const request = useCallback(async (
    path: string,
    init: RequestInit = {},
  ): Promise<{ ok: boolean; body: Record<string, unknown> }> => {
    const res = await fetch(path, {
      ...init,
      headers: headers(init.headers as Record<string, string>),
    });
    if (res.status === 401) {
      onUnauthorized?.();
      return { ok: false, body: {} };
    }
    const body = (await res.json().catch(() => ({}))) as Record<string, unknown>;
    if (!res.ok) {
      setFeedback({
        type: 'err',
        text: String(body.error || body.detail || `Request failed (HTTP ${res.status}).`),
      });
      return { ok: false, body };
    }
    return { ok: true, body };
  }, [headers, onUnauthorized]);

  const noteCallState = useCallback((key: ConvKey | null, call?: CallState | null) => {
    if (!key || !call) return;
    setCallStates((prev) => ({ ...prev, [key]: call }));
  }, []);

  const markConvRead = useCallback(async (convKey: ConvKey) => {
    await request(`${messagesPath(convKey)}/read`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({}),
    }).catch(() => null);
    if (convKey === 'public') {
      setPublicRoom((prev) => (prev ? { ...prev, unreadCount: 0 } : prev));
    } else if (convKey.startsWith('dm:')) {
      const peer = convKey.slice(3);
      setDmConversations((prev) => prev.map(
        (c) => (c.peer.deviceId === peer ? { ...c, unreadCount: 0 } : c)));
    } else {
      const id = convKey.slice(6);
      setGroups((prev) => prev.map(
        (g) => (g.id === id ? { ...g, unreadCount: 0 } : g)));
    }
  }, [request]);

  const loadMessages = useCallback(async (convKey: ConvKey) => {
    const { ok, body } = await request(`${messagesPath(convKey)}?limit=100`);
    if (ok && currentConvKeyRef.current === convKey) {
      setMessages((body.messages as ChatMessage[]) || []);
      const conv = body.conversation as { call?: CallState } | undefined;
      if (conv?.call) noteCallState(convKey, conv.call);
      if (Array.isArray(body.iceServers)) {
        iceServersRef.current = body.iceServers as RTCIceServer[];
      }
      void markConvRead(convKey);
    }
  }, [request, markConvRead, noteCallState]);

  const loadAll = useCallback(async (): Promise<number> => {
    setLoading(true);
    let unreadTotal = 0;
    try {
      const [groupsRes, devicesRes, publicRes, dmRes] = await Promise.all([
        request('/api/admin/device-groups'),
        request('/api/admin/devices'),
        request('/api/admin/public'),
        request('/api/admin/dm'),
      ]);
      if (groupsRes.ok) {
        const next = (groupsRes.body.groups as DeviceGroup[]) || [];
        unreadTotal += next.reduce((sum, g) => sum + (g.unreadCount || 0), 0);
        setGroups(next);
        for (const g of next) noteCallState(`group:${g.id}`, g.call);
        if (Array.isArray(groupsRes.body.iceServers)) {
          iceServersRef.current = groupsRes.body.iceServers as RTCIceServer[];
        }
        setSelectedId((prev) => (prev && next.some((g) => g.id === prev)
          ? prev : (next[0]?.id ?? null)));
      }
      if (devicesRes.ok) {
        setDevices(((devicesRes.body.devices as DeviceLite[]) || [])
          .map((d) => ({ id: d.id, name: d.name, status: d.status, online: d.online })));
      }
      if (publicRes.ok) {
        const room = publicRes.body.public as PublicRoom;
        unreadTotal += room?.unreadCount || 0;
        setPublicRoom(room);
        noteCallState('public', room?.call);
      }
      if (dmRes.ok) {
        const convs = (dmRes.body.conversations as DmConversation[]) || [];
        unreadTotal += convs.reduce((sum, c) => sum + (c.unreadCount || 0), 0);
        setDmConversations(convs);
        for (const c of convs) {
          if (c.peer.deviceId) noteCallState(`dm:${c.peer.deviceId}`, c.call);
        }
        setSelectedDmPeer((prev) => (
          prev && convs.some((c) => c.peer.deviceId === prev)
            ? prev : (convs[0]?.peer.deviceId ?? null)));
      }
    } catch {
      setFeedback({ type: 'err', text: 'Network error while loading chat.' });
    } finally {
      setLoading(false);
    }
    return unreadTotal;
  }, [request, noteCallState]);

  useEffect(() => { void loadAll(); }, [loadAll]);

  useEffect(() => {
    setRename(selected?.name || '');
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [selectedId]);

  useEffect(() => {
    setReplyTo(null);
    setTextDraft('');
    setMessages([]);
    setPendingFile(null);
    if (pendingPreviewUrlRef.current) {
      URL.revokeObjectURL(pendingPreviewUrlRef.current);
      setPendingPreviewUrl(null);
    }
    setAttachmentState({});
    attachmentLoadingRef.current.clear();
    setAttachmentUrls((prev) => {
      for (const url of Object.values(prev)) URL.revokeObjectURL(url);
      return {};
    });
    setAudioUrls((prev) => {
      for (const url of Object.values(prev)) URL.revokeObjectURL(url);
      return {};
    });
    if (currentConvKey) void loadMessages(currentConvKey);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [currentConvKey]);

  // ---- WebRTC mesh -------------------------------------------------------

  const sendSocket = useCallback((message: Record<string, unknown>) => {
    const socket = socketRef.current;
    if (socket && socket.readyState === WebSocket.OPEN) {
      socket.send(JSON.stringify(message));
      return true;
    }
    return false;
  }, []);

  const closePeer = useCallback((participantId: string) => {
    const pc = peersRef.current.get(participantId);
    if (pc) {
      try { pc.close(); } catch { /* ignore */ }
      peersRef.current.delete(participantId);
    }
    pendingIceRef.current.delete(participantId);
    const audio = remoteAudioRef.current.get(participantId);
    if (audio) {
      audio.pause();
      audio.srcObject = null;
      remoteAudioRef.current.delete(participantId);
    }
  }, []);

const ringBeep = useCallback(() => {
    try {
      if (!ringAudioRef.current) ringAudioRef.current = new AudioContext();
      const ctx = ringAudioRef.current;
      if (ctx.state === 'suspended') void ctx.resume().catch(() => {});
      if (ctx.state !== 'running' || !ringUnlockedRef.current) return;
      const now = ctx.currentTime;
      [880, 660].forEach((freq, i) => {
        const osc = ctx.createOscillator();
        const gain = ctx.createGain();
        osc.type = 'sine';
        osc.frequency.value = freq;
        const start = now + i * 0.28;
        gain.gain.setValueAtTime(0.0001, start);
        gain.gain.exponentialRampToValueAtTime(0.12, start + 0.03);
        gain.gain.exponentialRampToValueAtTime(0.0001, start + 0.24);
        osc.connect(gain);
        gain.connect(ctx.destination);
        osc.start(start);
        osc.stop(start + 0.26);
      });
    } catch { /* ringtone is best-effort */ }
  }, []);

  const stopRinging = useCallback((brief = false) => {
    const ring = ringRef.current;
    if (!ring) return;
    if (brief) {
      const remain = 1200 - (Date.now() - ring.startedAt);
      if (remain > 0) {
        if (ring.stopTimer === null) {
          ring.stopTimer = window.setTimeout(() => stopRinging(), remain);
        }
        return;
      }
    }
    window.clearInterval(ring.interval);
    window.clearTimeout(ring.cap);
    if (ring.stopTimer !== null) window.clearTimeout(ring.stopTimer);
    ringRef.current = null;
    try { navigator.vibrate?.(0); } catch { /* ignore */ }
  }, []);

  const startRinging = useCallback((sessionId: string) => {
    if (ringRef.current?.sessionId === sessionId) return;
    stopRinging();
    const pulse = () => {
      ringBeep();
      try { navigator.vibrate?.([400, 200, 400]); } catch { /* ignore */ }
    };
    ringRef.current = {
      sessionId,
      startedAt: Date.now(),
      interval: window.setInterval(pulse, 2000),
      cap: window.setTimeout(() => stopRinging(), 30000),
      stopTimer: null,
    };
    pulse();
  }, [ringBeep, stopRinging]);

  // Unlock ringtone audio on any user interaction.
  useEffect(() => {
    const unlock = () => {
      ringUnlockedRef.current = true;
      try {
        if (!ringAudioRef.current) ringAudioRef.current = new AudioContext();
        if (ringAudioRef.current.state === 'suspended') {
          void ringAudioRef.current.resume().catch(() => {});
        }
      } catch { /* ignore */ }
      if (ringRef.current) ringBeep();
    };
    document.addEventListener('pointerdown', unlock, { passive: true });
    document.addEventListener('keydown', unlock);
    return () => {
      document.removeEventListener('pointerdown', unlock);
      document.removeEventListener('keydown', unlock);
      stopRinging();
    };
  }, [ringBeep, stopRinging]);

// New-message popup notifications: toast sender/room/type/
  // preview, tap opens the conversation. Never own messages or
  // the currently open conversation. Beep only after user
  // interaction (autoplay-safe), vibration where available,
  // browser Notification when granted and tab hidden. Unread
  // badges come from loadAll() server counts.
  const openConversation = useCallback((key: ConvKey) => {
    if (key === 'public') setTab('public');
    else if (key.startsWith('dm:')) {
      setTab('dms');
      setSelectedDmPeer(key.slice(3));
    } else {
      setTab('groups');
      setSelectedId(key.slice(6));
    }
  }, []);

  const showMessageToast = useCallback((chat: ChatMessage, key: ConvKey) => {
    const room = key === 'public' ? 'Public'
      : key.startsWith('dm:')
        ? (dmConversationsRef.current.find(
          (c) => c.peer.deviceId === key.slice(3))?.name
          || chat.senderName || 'Direct message')
        : (groupsRef.current.find((g) => g.id === key.slice(6))?.name
          || 'Group');
    const typeLabel = chat.kind === 'attachment'
      ? (isImageAttachment(chat) ? 'Photo' : 'Attachment')
      : chat.kind === 'location' ? 'Location'
        : chat.kind === 'voice' ? 'Voice message' : 'Message';
    const preview = messagePreview(chat);
    const title = `${chat.senderName || 'Device'} · ${room}`;
    const body = `${typeLabel}${preview ? ` — ${preview}` : ''}`;
    const toast = { id: chat.id, key, title, body };
    setToasts((prev) => [...prev.filter((t) => t.id !== chat.id), toast]
      .slice(-3));
    window.setTimeout(() => {
      setToasts((prev) => prev.filter((t) => t.id !== chat.id));
    }, 6000);
    try {
      if (ringUnlockedRef.current) {
        if (!ringAudioRef.current) ringAudioRef.current = new AudioContext();
        const ctx = ringAudioRef.current;
        if (ctx.state === 'suspended') void ctx.resume().catch(() => {});
        if (ctx.state === 'running') {
          const osc = ctx.createOscillator();
          const gain = ctx.createGain();
          osc.type = 'sine';
          osc.frequency.value = 740;
          const now = ctx.currentTime;
          gain.gain.setValueAtTime(0.0001, now);
          gain.gain.exponentialRampToValueAtTime(0.08, now + 0.02);
          gain.gain.exponentialRampToValueAtTime(0.0001, now + 0.18);
          osc.connect(gain);
          gain.connect(ctx.destination);
          osc.start(now);
          osc.stop(now + 0.2);
        }
      }
    } catch { /* notification sound is best-effort */ }
    try { navigator.vibrate?.([80]); } catch { /* ignore */ }
    try {
      if (typeof Notification !== 'undefined'
        && Notification.permission === 'granted' && document.hidden) {
        const note = new Notification(title, { body, tag: `fc-chat-${key}` });
        note.onclick = () => {
          window.focus();
          openConversation(key);
          note.close();
        };
      }
    } catch { /* ignore */ }
  }, [openConversation]);

  const requestNotificationPermission = useCallback(async () => {
    try {
      if (typeof Notification === 'undefined') return;
      const result = await Notification.requestPermission();
      setNotifyPermission(result);
    } catch { /* unsupported */ }
  }, []);

  const stopLocalCall = useCallback(() => {
    stopRinging();
    for (const participantId of [...peersRef.current.keys()]) closePeer(participantId);
    if (localStreamRef.current) {
      for (const track of localStreamRef.current.getTracks()) track.stop();
      localStreamRef.current = null;
    }
    if (speakingTimerRef.current !== null) {
      window.clearInterval(speakingTimerRef.current);
      speakingTimerRef.current = null;
    }
    if (audioContextRef.current) {
      void audioContextRef.current.close().catch(() => {});
      audioContextRef.current = null;
    }
    setCallKey(null);
    setCallSessionId(null);
    setSelfId(null);
    setParticipants([]);
    setMuted(false);
    setJoining(false);
    joiningRef.current = false;
  }, [closePeer, stopRinging]);

  const ensurePeer = useCallback((participantId: string): RTCPeerConnection => {
    const existing = peersRef.current.get(participantId);
    if (existing) return existing;
    const pc = new RTCPeerConnection({ iceServers: iceServersRef.current });
    peersRef.current.set(participantId, pc);
    const stream = localStreamRef.current;
    if (stream) {
      for (const track of stream.getTracks()) pc.addTrack(track, stream);
    }
    pc.onicecandidate = (event) => {
      const key = callKeyRef.current;
      if (key) {
        sendSocket({
          type: 'call_signal',
          ...callJoinFields(key),
          to: participantId,
          signal: { kind: 'ice', candidate: event.candidate ? event.candidate.toJSON() : null },
        });
      }
    };
    pc.ontrack = (event) => {
      let audio = remoteAudioRef.current.get(participantId);
      if (!audio) {
        audio = new Audio();
        audio.autoplay = true;
        remoteAudioRef.current.set(participantId, audio);
      }
      audio.srcObject = event.streams[0] || new MediaStream([event.track]);
      void audio.play().catch(() => {
        setFeedback({ type: 'err', text: 'Tap Join again to allow call audio playback.' });
      });
    };
    pc.onconnectionstatechange = () => {
      if (pc.connectionState === 'failed' || pc.connectionState === 'closed') {
        closePeer(participantId);
      }
    };
    return pc;
  }, [closePeer, sendSocket]);

  const startSpeakingDetection = useCallback((stream: MediaStream) => {
    try {
      const context = new AudioContext();
      audioContextRef.current = context;
      const source = context.createMediaStreamSource(stream);
      const analyser = context.createAnalyser();
      analyser.fftSize = 512;
      source.connect(analyser);
      const data = new Uint8Array(analyser.fftSize);
      let speaking = false;
      speakingTimerRef.current = window.setInterval(() => {
        analyser.getByteTimeDomainData(data);
        let sum = 0;
        for (const value of data) {
          const centered = (value - 128) / 128;
          sum += centered * centered;
        }
        const rms = Math.sqrt(sum / data.length);
        const next = rms > 0.04 && !mutedRef.current;
        if (next !== speaking) {
          speaking = next;
          const key = callKeyRef.current;
          if (key) sendSocket({ type: 'call_speaking', ...callJoinFields(key), speaking: next });
        }
      }, 200);
    } catch { /* speaking indicator is best-effort */ }
  }, [sendSocket]);

  function callJoinFields(key: ConvKey): Record<string, unknown> {
    if (key === 'public') return { conversationType: 'public' };
    if (key.startsWith('dm:')) {
      return { conversationType: 'dm', peer: key.slice(3) };
    }
    return { conversationType: 'group', conversationId: key.slice(6), groupId: key.slice(6) };
  }

  const joinCall = useCallback(async (key: ConvKey) => {
    if (joiningRef.current || callKeyRef.current === key) return;
    joiningRef.current = true;
    setJoining(true);
    setFeedback(null);
    try {
      if (!navigator.mediaDevices?.getUserMedia) {
        throw new Error('Microphone is not available in this browser.');
      }
      const stream = await navigator.mediaDevices.getUserMedia({
        audio: { echoCancellation: true, noiseSuppression: true, autoGainControl: true },
      });
      localStreamRef.current = stream;
      setCallKey(key);
      callKeyRef.current = key;
      setMuted(false);
      if (!sendSocket({ type: 'call_join', ...callJoinFields(key), muted: false })) {
        throw new Error('Live socket is not connected yet. Wait a moment and retry.');
      }
      stopRinging(true);
      const ringRemain = ringRef.current
        ? 1200 - (Date.now() - ringRef.current.startedAt) : 0;
      if (ringRemain > 0) {
        window.setTimeout(() => setInvite(null), ringRemain);
      } else {
        setInvite(null);
      }
      startSpeakingDetection(stream);
    } catch (err) {
      stopLocalCall();
      setFeedback({
        type: 'err',
        text: err instanceof Error ? err.message : 'Could not join the call.',
      });
    } finally {
      joiningRef.current = false;
      setJoining(false);
    }
  }, [sendSocket, startSpeakingDetection, stopLocalCall, stopRinging]);

  function leaveCall() {
    const key = callKeyRef.current;
    // Manual leave: never auto-rejoin this call session.
    if (callSessionRef.current) {
      suppressedSessionsRef.current.add(callSessionRef.current);
    }
    if (key) sendSocket({ type: 'call_leave', ...callJoinFields(key) });
    stopRinging();
    setInvite(null);
    stopLocalCall();
  }

  function toggleMute() {
    const next = !muted;
    setMuted(next);
    const stream = localStreamRef.current;
    if (stream) {
      for (const track of stream.getAudioTracks()) track.enabled = !next;
    }
    const key = callKeyRef.current;
    if (key) sendSocket({ type: 'call_mute', ...callJoinFields(key), muted: next });
  }

  // Auto-accept an incoming call when mic permission is already
  // granted; otherwise surface the one-tap invite banner.
  const handleInvite = useCallback(async (incoming: CallInvite) => {
    if (!incoming.sessionId
      || suppressedSessionsRef.current.has(incoming.sessionId)) return;
    const key = callKeyOf(incoming.roomType, incoming.roomId, incoming.conversationId);
    if (!key) return;
    if (callKeyRef.current === key) return; // already in this call
    startRinging(incoming.sessionId);
    setInvite(incoming); // visual incoming banner always
    if (callKeyRef.current || joiningRef.current) {
      return; // busy in another call: show/ring, don't switch
    }
    let permission = 'prompt';
    try {
      const status = await navigator.permissions?.query(
        { name: 'microphone' as PermissionName });
      permission = status?.state || 'prompt';
    } catch {
      permission = 'prompt';
    }
    if (suppressedSessionsRef.current.has(incoming.sessionId)
      || callKeyRef.current) {
      if (!callKeyRef.current) stopRinging();
      return;
    }
    if (permission === 'granted' && incoming.autoAccept) {
      setFeedback({
        type: 'ok',
        text: `Incoming call in ${incoming.name || 'chat'} — joining automatically.`,
      });
      await joinCall(key);
    }
    // Not auto-accepted: invite banner + ringing stay until
    // Join / Decline / call end.
  }, [joinCall, startRinging, stopRinging]);

  // ---- Live socket ---------------------------------------------------------

  useEffect(() => {
    let socket: WebSocket | null = null;
    let reconnectTimer: number | null = null;
    let backoffMs = 1000;
    let stopped = false;
    let authedOnce = false;
    let authTimer: number | null = null;
    const connect = () => {
      if (stopped) return;
      const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
      try {
        socket = new WebSocket(`${proto}//${window.location.host}/api/device/socket`);
      } catch {
        scheduleReconnect();
        return;
      }
      socketRef.current = socket;
      // Connecting/auth hang guard (10s), same as panel.
      authTimer = window.setTimeout(() => {
        if (socketRef.current === socket) {
          try { socket?.close(); } catch { /* ignore */ }
        }
      }, 10000);
      socket.onopen = () => {
        socket?.send(JSON.stringify({ type: 'auth', role: 'admin', token: adminToken || '' }));
      };
      socket.onmessage = (event) => {
        let message: Record<string, unknown>;
        try {
          message = JSON.parse(String(event.data)) as Record<string, unknown>;
        } catch {
          return;
        }
        const type = String(message.type || '');
        if (type === 'auth_ok') {
          backoffMs = 1000;
          if (authTimer !== null) window.clearTimeout(authTimer);
          setSocketReady(true);
          const reconnected = authedOnce;
          authedOnce = true;
          void loadAll().then((total) => {
            // Offline sync summary popup after reconnect.
            if (reconnected && total > 0) {
              showMessageToast({
                id: `unread-sync-${Date.now()}`,
                kind: 'text', conversationType: 'public',
                conversationId: 'public', groupId: null,
                senderKind: 'device', senderDeviceId: null,
                senderName: 'Messages', replyToId: null,
                text: `${total} unread message(s) — tap to open`,
                mimeType: null, durationMs: null, sizeBytes: null,
                readBy: [], playedBy: [], readCount: 0,
                createdAt: new Date().toISOString(), expiresAt: '',
              }, 'public');
            }
          });
        } else if (type === 'auth_error') {
          stopped = true;
          try { socket?.close(); } catch { /* ignore */ }
          onUnauthorized?.();
        } else if (type === 'group_updated' && message.group) {
          const group = message.group as DeviceGroup;
          setGroups((prev) => {
            const at = prev.findIndex((g) => g.id === group.id);
            if (at < 0) return [...prev, group];
            const next = [...prev];
            next[at] = { ...group, unreadCount: prev[at].unreadCount, call: prev[at].call };
            return next;
          });
        } else if (type === 'group_deleted') {
          const groupId = String(message.groupId || '');
          setGroups((prev) => prev.filter((g) => g.id !== groupId));
          if (callKeyRef.current === `group:${groupId}`) stopLocalCall();
        } else if (type === 'chat_message_created' || type === 'voice_message_created'
          || type === 'attachment_message_created' || type === 'location_message_created') {
          const chat = message.message as ChatMessage;
          if (!chat) return;
          const key = convKeyOfMessage(chat);
          // Own = sender is Admin. Never trust chat.mine on a
          // socket broadcast: older servers sent the sender-relative
          // view (mine:true) to every recipient, suppressing popups.
          const own = chat.senderKind === 'admin';
          const normalized = { ...chat, mine: own };
          if (key && key === currentConvKeyRef.current) {
            setMessages((prev) => (prev.some((m) => m.id === chat.id)
              ? prev : [...prev, normalized]));
            if (!own) void markConvRead(key);
          }
          if (!own && key && !seenToastIdsRef.current.has(chat.id)) {
            // Popup even for the selected conversation: the Admin
            // card auto-selects the first group/DM and may be
            // scrolled out of view, so selected != seen.
            seenToastIdsRef.current.add(chat.id);
            showMessageToast(normalized, key);
            if (key !== currentConvKeyRef.current) void loadAll();
          }
        } else if (type === 'chat_message_deleted' || type === 'voice_message_deleted'
          || type === 'attachment_message_deleted' || type === 'location_message_deleted') {
          const messageId = String(message.messageId || '');
          setMessages((prev) => prev.filter((m) => m.id !== messageId));
        } else if (type === 'chat_messages_read') {
          const ids = new Set((message.messageIds as string[]) || []);
          const reader = message.reader as { kind?: string } | undefined;
          setMessages((prev) => prev.map((m) => {
            if (!ids.has(m.id)) return m;
            const readBy = reader?.kind === 'admin'
              ? [...new Set([...(m.readBy || []), 'admin'])] : m.readBy;
            return {
              ...m,
              readBy,
              readCount: Math.max(m.readCount || 0, readBy.length - 1),
              ...(message.playedMessageId === m.id && reader?.kind === 'admin'
                ? { played: true } : {}),
            };
          }));
        } else if (type === 'call_invite') {
          void handleInvite(message as unknown as CallInvite);
        } else if (type === 'call_state') {
          const key = callKeyOf(
            String(message.roomType || message.conversationType || 'group'),
            (message.roomId as string) || (message.groupId as string) || null,
            (message.conversationId as string) || null,
          );
          const call: CallState = {
            active: Boolean(message.active),
            participants: (message.participants as CallParticipant[]) || [],
            sessionId: (message.sessionId as string) || null,
          };
          noteCallState(key, call);
          if (key && callKeyRef.current === key) {
            setParticipants(call.participants);
            if (call.sessionId) setCallSessionId(call.sessionId);
          }
          if (!call.active) {
            if (ringRef.current?.sessionId === call.sessionId) stopRinging();
            setInvite((prev) => (prev && prev.sessionId === call.sessionId
              ? null : prev));
          }
        } else if (type === 'call_joined') {
          if (Array.isArray(message.iceServers)) {
            iceServersRef.current = message.iceServers as RTCIceServer[];
          }
          const self = String(message.selfId || '');
          setSelfId(self);
          setCallSessionId(String(message.sessionId || '') || null);
          setInvite(null);
          const roster = (message.participants as CallParticipant[]) || [];
          setParticipants(roster);
          const key = callKeyRef.current;
          // Joiner offers to everyone already in the call (no glare).
          for (const participant of roster) {
            if (participant.id === self) continue;
            const pc = ensurePeer(participant.id);
            void (async () => {
              try {
                const offer = await pc.createOffer();
                await pc.setLocalDescription(offer);
                if (key) {
                  sendSocket({
                    type: 'call_signal',
                    ...callJoinFields(key),
                    to: participant.id,
                    signal: { kind: 'offer', sdp: offer.sdp || '' },
                  });
                }
              } catch { /* peer left meanwhile */ }
            })();
          }
        } else if (type === 'call_participant_joined' && message.participant) {
          const participant = message.participant as CallParticipant;
          setParticipants((prev) => (prev.some((p) => p.id === participant.id)
            ? prev : [...prev, participant]));
        } else if (type === 'call_participant_left') {
          const participantId = String(message.participantId || '');
          closePeer(participantId);
          setParticipants((prev) => prev.filter((p) => p.id !== participantId));
        } else if (type === 'call_participant_state') {
          const participantId = String(message.participantId || '');
          setParticipants((prev) => prev.map((p) => (p.id === participantId
            ? { ...p, muted: Boolean(message.muted), speaking: Boolean(message.speaking) }
            : p)));
        } else if (type === 'call_signal') {
          const from = String(message.from || '');
          const signal = message.signal as {
            kind?: string; sdp?: string; candidate?: RTCIceCandidateInit | null;
          } | undefined;
          const key = callKeyRef.current;
          if (!from || !signal || !key) return;
          void (async () => {
            try {
              const pc = ensurePeer(from);
              if (signal.kind === 'offer' && signal.sdp) {
                await pc.setRemoteDescription({ type: 'offer', sdp: signal.sdp });
                for (const candidate of pendingIceRef.current.get(from) || []) {
                  await pc.addIceCandidate(candidate).catch(() => {});
                }
                pendingIceRef.current.delete(from);
                const answer = await pc.createAnswer();
                await pc.setLocalDescription(answer);
                sendSocket({
                  type: 'call_signal',
                  ...callJoinFields(key),
                  to: from,
                  signal: { kind: 'answer', sdp: answer.sdp || '' },
                });
              } else if (signal.kind === 'answer' && signal.sdp) {
                await pc.setRemoteDescription({ type: 'answer', sdp: signal.sdp });
                for (const candidate of pendingIceRef.current.get(from) || []) {
                  await pc.addIceCandidate(candidate).catch(() => {});
                }
                pendingIceRef.current.delete(from);
              } else if (signal.kind === 'ice') {
                if (signal.candidate) {
                  if (pc.remoteDescription) {
                    await pc.addIceCandidate(signal.candidate).catch(() => {});
                  } else {
                    const queue = pendingIceRef.current.get(from) || [];
                    queue.push(signal.candidate);
                    pendingIceRef.current.set(from, queue);
                  }
                }
              }
            } catch { /* stale signal for a departed peer */ }
          })();
        } else if (type === 'call_error') {
          setFeedback({
            type: 'err',
            text: String(message.error || 'Call error.'),
          });
          if (callKeyRef.current) stopLocalCall();
        } else if (type === 'call_ended') {
          const key = callKeyOf(
            String(message.roomType || message.conversationType || 'group'),
            (message.roomId as string) || (message.groupId as string) || null,
            (message.conversationId as string) || null,
          );
          if (key) noteCallState(key, { active: false, participants: [], sessionId: String(message.sessionId || '') || null });
          if (ringRef.current?.sessionId === message.sessionId) stopRinging();
          setInvite((prev) => (prev && prev.sessionId === message.sessionId
            ? null : prev));
          if (key && callKeyRef.current === key) stopLocalCall();
        }
      };
      socket.onclose = () => {
        if (authTimer !== null) window.clearTimeout(authTimer);
        setSocketReady(false);
        if (socketRef.current === socket) socketRef.current = null;
        socket = null;
        if (callKeyRef.current) stopLocalCall();
        scheduleReconnect();
      };
      socket.onerror = () => {
        try { socket?.close(); } catch { /* ignore */ }
      };
    };
    const scheduleReconnect = () => {
      if (stopped || reconnectTimer !== null) return;
      reconnectTimer = window.setTimeout(() => {
        reconnectTimer = null;
        backoffMs = Math.min(backoffMs * 2, 15000);
        connect();
      }, backoffMs + Math.floor(Math.random() * 250));
    };
    connect();
    const wake = () => {
      if (stopped) return;
      if (socket && (socket.readyState === WebSocket.OPEN
        || socket.readyState === WebSocket.CONNECTING)) return;
      backoffMs = 1000;
      if (reconnectTimer !== null) {
        window.clearTimeout(reconnectTimer);
        reconnectTimer = null;
      }
      connect();
    };
    const onVisible = () => { if (!document.hidden) wake(); };
    window.addEventListener('online', wake);
    document.addEventListener('visibilitychange', onVisible);
    return () => {
      stopped = true;
      window.removeEventListener('online', wake);
      document.removeEventListener('visibilitychange', onVisible);
      if (reconnectTimer !== null) window.clearTimeout(reconnectTimer);
      if (authTimer !== null) window.clearTimeout(authTimer);
      try { socket?.close(); } catch { /* ignore */ }
    };
  }, [adminToken, closePeer, ensurePeer, handleInvite, loadAll, markConvRead,
    noteCallState, onUnauthorized, sendSocket, showMessageToast,
    stopLocalCall, stopRinging]);

  useEffect(() => () => {
    if (pendingPreviewUrlRef.current) {
      URL.revokeObjectURL(pendingPreviewUrlRef.current);
    }
    for (const url of Object.values(attachmentUrlsRef.current)) {
      URL.revokeObjectURL(url);
    }
    stopLocalCall();
    if (recordTimerRef.current !== null) window.clearInterval(recordTimerRef.current);
    if (recordStreamRef.current) {
      for (const track of recordStreamRef.current.getTracks()) track.stop();
    }
  }, [stopLocalCall]);

  // ---- Group actions -------------------------------------------------------

  async function handleCreate(e: FormEvent) {
    e.preventDefault();
    if (!newName.trim()) return;
    const { ok, body } = await request('/api/admin/device-groups', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        name: newName.trim(),
        memberDeviceIds: [...createMemberIds],
      }),
    });
    if (ok) {
      const group = body.group as DeviceGroup;
      setGroups((prev) => [...prev, group]);
      setSelectedId(group.id);
      setNewName('');
      setCreateMemberIds(new Set());
      setFeedback({ type: 'ok', text: `Group “${group.name}” created.` });
    }
  }

  async function handleDeleteGroup(group: DeviceGroup) {
    if (!window.confirm(`Delete group “${group.name}” and its messages?`)) return;
    if (callKeyRef.current === `group:${group.id}`) leaveCall();
    const { ok } = await request(
      `/api/admin/device-groups/${encodeURIComponent(group.id)}`,
      { method: 'DELETE' },
    );
    if (ok) {
      setGroups((prev) => prev.filter((g) => g.id !== group.id));
      setSelectedId((prev) => (prev === group.id ? null : prev));
      setFeedback({ type: 'ok', text: `Group “${group.name}” deleted.` });
    }
  }

  async function handleRename() {
    if (!selected || !rename.trim() || rename.trim() === selected.name) return;
    const { ok, body } = await request(
      `/api/admin/device-groups/${encodeURIComponent(selected.id)}`,
      {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ name: rename.trim() }),
      },
    );
    if (ok) {
      const group = body.group as DeviceGroup;
      setGroups((prev) => prev.map((g) => (g.id === group.id ? { ...group, unreadCount: g.unreadCount } : g)));
      setFeedback({ type: 'ok', text: 'Group renamed.' });
    }
  }

  async function handleAddMember() {
    if (!selected || !addDeviceId) return;
    const { ok, body } = await request(
      `/api/admin/device-groups/${encodeURIComponent(selected.id)}/members`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ deviceId: addDeviceId }),
      },
    );
    if (ok) {
      const group = body.group as DeviceGroup;
      setGroups((prev) => prev.map((g) => (g.id === group.id ? { ...group, unreadCount: g.unreadCount } : g)));
      setAddDeviceId('');
    }
  }

  async function handleRemoveMember(member: GroupMember) {
    if (!selected) return;
    const { ok, body } = await request(
      `/api/admin/device-groups/${encodeURIComponent(selected.id)}/members/${encodeURIComponent(member.id)}`,
      { method: 'DELETE' },
    );
    if (ok) {
      const group = body.group as DeviceGroup;
      setGroups((prev) => prev.map((g) => (g.id === group.id ? { ...group, unreadCount: g.unreadCount } : g)));
    }
  }

  // ---- Messages ------------------------------------------------------------

  async function handleSendText(e: FormEvent) {
    e.preventDefault();
    // With a file attached, the text box is its caption and Send
    // sends the attachment instead of a plain text message.
    if (pendingFile) {
      await handleSendAttachment();
      return;
    }
    const key = currentConvKeyRef.current;
    const text = textDraft.trim();
    if (!key || !text || sendingText) return;
    setSendingText(true);
    try {
      const { ok, body } = await request(messagesPath(key), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          kind: 'text', text, replyToId: replyTo?.id || null,
        }),
      });
      if (ok) {
        const message = body.message as ChatMessage;
        setMessages((prev) => (prev.some((m) => m.id === message.id)
          ? prev : [...prev, message]));
        setTextDraft('');
        setReplyTo(null);
      }
    } catch {
      setFeedback({ type: 'err', text: 'Network error while sending message.' });
    } finally {
      setSendingText(false);
    }
  }

  function clearPendingFile() {
    setPendingFile(null);
    if (pendingPreviewUrlRef.current) {
      URL.revokeObjectURL(pendingPreviewUrlRef.current);
      setPendingPreviewUrl(null);
    }
    if (fileInputRef.current) fileInputRef.current.value = '';
  }

  function handlePickFile(file: File | null) {
    if (!file) return;
    if (file.size === 0) {
      setFeedback({ type: 'err', text: 'That file is empty.' });
      return;
    }
    if (file.size > MAX_ATTACHMENT_BYTES) {
      setFeedback({
        type: 'err',
        text: `File is too large (${formatBytes(file.size)}). `
          + `Maximum is ${formatBytes(MAX_ATTACHMENT_BYTES)}.`,
      });
      return;
    }
    setFeedback(null);
    if (pendingPreviewUrlRef.current) {
      URL.revokeObjectURL(pendingPreviewUrlRef.current);
    }
    setPendingFile(file);
    setPendingPreviewUrl(
      file.type.startsWith('image/') ? URL.createObjectURL(file) : null);
  }

  async function handleSendAttachment() {
    const key = currentConvKeyRef.current;
    const file = pendingFile;
    if (!key || !file || sendingAttachment) return;
    setSendingAttachment(true);
    try {
      const dataBase64 = await blobToBase64(file);
      const { ok, body } = await request(messagesPath(key), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          kind: 'attachment',
          fileName: file.name,
          mimeType: file.type || 'application/octet-stream',
          size: file.size,
          dataBase64,
          caption: textDraft.trim() || null,
          replyToId: replyTo?.id || null,
        }),
      });
      if (ok) {
        const message = body.message as ChatMessage;
        if (currentConvKeyRef.current === key) {
          setMessages((prev) => (prev.some((m) => m.id === message.id)
            ? prev : [...prev, message]));
        }
        clearPendingFile();
        setTextDraft('');
        setReplyTo(null);
        setFeedback({
          type: 'ok',
          text: file.type.startsWith('image/')
            ? 'Photo sent.' : 'File sent.',
        });
      }
    } catch {
      setFeedback({ type: 'err', text: 'Network error while sending attachment.' });
    } finally {
      setSendingAttachment(false);
    }
  }

  async function handleShareLocation() {
    const key = currentConvKeyRef.current;
    if (!key || sendingLocation) return;
    if (!navigator.geolocation) {
      setFeedback({
        type: 'err',
        text: 'Location is not available in this browser.',
      });
      return;
    }
    setSendingLocation(true);
    setFeedback(null);
    try {
      const position = await new Promise<GeolocationPosition>((resolve, reject) => {
        navigator.geolocation.getCurrentPosition(resolve, reject, {
          enableHighAccuracy: true,
          timeout: 15_000,
          maximumAge: 0,
        });
      });
      const { ok, body } = await request(messagesPath(key), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          kind: 'location',
          latitude: position.coords.latitude,
          longitude: position.coords.longitude,
          accuracy: position.coords.accuracy,
          capturedAt: new Date(position.timestamp).toISOString(),
          replyToId: replyTo?.id || null,
        }),
      });
      if (ok) {
        const message = body.message as ChatMessage;
        if (currentConvKeyRef.current === key) {
          setMessages((prev) => (prev.some((m) => m.id === message.id)
            ? prev : [...prev, message]));
        }
        setReplyTo(null);
        setFeedback({ type: 'ok', text: 'Current location shared.' });
      }
    } catch (err) {
      const code = (err as GeolocationPositionError)?.code;
      setFeedback({
        type: 'err',
        text: code === 1
          ? 'Location permission denied. Allow location for this site and retry.'
          : code === 3
            ? 'Location timed out. Retry in an open area.'
            : 'Could not get your current location.',
      });
    } finally {
      setSendingLocation(false);
    }
  }

  // Authenticated attachment blob: GET <messages base>/:id/attachment
  // with the Admin bearer header, shown/downloaded via object URL.
  async function fetchAttachmentBlob(
    message: ChatMessage,
  ): Promise<Blob | null> {
    const key = currentConvKeyRef.current;
    if (!key) return null;
    const res = await fetch(
      `${messagesPath(key)}/${encodeURIComponent(message.id)}/attachment`,
      { headers: headers() },
    );
    if (res.status === 401) {
      onUnauthorized?.();
      return null;
    }
    if (!res.ok) {
      setFeedback({
        type: 'err',
        text: `Could not load attachment (HTTP ${res.status}).`,
      });
      return null;
    }
    return res.blob();
  }

  async function loadAttachmentImage(message: ChatMessage) {
    if (attachmentUrlsRef.current[message.id]
      || attachmentLoadingRef.current.has(message.id)) return;
    const key = currentConvKeyRef.current;
    attachmentLoadingRef.current.add(message.id);
    setAttachmentState((prev) => ({ ...prev, [message.id]: 'loading' }));
    try {
      const blob = await fetchAttachmentBlob(message);
      if (!blob) throw new Error('attachment load failed');
      const url = URL.createObjectURL(blob);
      if (currentConvKeyRef.current !== key) {
        URL.revokeObjectURL(url);
        return;
      }
      setAttachmentUrls((prev) => ({ ...prev, [message.id]: url }));
      setAttachmentState((prev) => {
        const next = { ...prev };
        delete next[message.id];
        return next;
      });
    } catch {
      if (currentConvKeyRef.current === key) {
        setAttachmentState((prev) => ({ ...prev, [message.id]: 'error' }));
      }
    } finally {
      attachmentLoadingRef.current.delete(message.id);
    }
  }

  async function downloadAttachment(message: ChatMessage) {
    const meta = attachmentOf(message);
    try {
      let url = attachmentUrlsRef.current[message.id];
      let revoke = false;
      if (!url) {
        const blob = await fetchAttachmentBlob(message);
        if (!blob) return;
        url = URL.createObjectURL(blob);
        revoke = true;
      }
      const link = document.createElement('a');
      link.href = url;
      link.download = meta.fileName || 'attachment';
      document.body.appendChild(link);
      link.click();
      link.remove();
      if (revoke) {
        window.setTimeout(() => URL.revokeObjectURL(url), 10_000);
      }
    } catch {
      setFeedback({ type: 'err', text: 'Network error while downloading attachment.' });
    }
  }

  // Lazy photo: metadata only in list; bytes load on tap.

  async function startRecording() {
    if (!currentConvKeyRef.current || recordingMs !== null || sendingVoice) return;
    setFeedback(null);
    try {
      if (!navigator.mediaDevices?.getUserMedia || typeof MediaRecorder === 'undefined') {
        throw new Error('Voice recording is not available in this browser.');
      }
      const stream = await navigator.mediaDevices.getUserMedia({
        audio: { echoCancellation: true, noiseSuppression: true, autoGainControl: true },
      });
      recordStreamRef.current = stream;
      const mimeType = pickRecorderMime();
      const recorder = mimeType
        ? new MediaRecorder(stream, { mimeType, audioBitsPerSecond: 32_000 })
        : new MediaRecorder(stream, { audioBitsPerSecond: 32_000 });
      recorderRef.current = recorder;
      recordChunksRef.current = [];
      recorder.ondataavailable = (event) => {
        if (event.data.size > 0) recordChunksRef.current.push(event.data);
      };
      recorder.onstop = () => { void finishRecording(recorder.mimeType || mimeType); };
      recordStartedRef.current = Date.now();
      recorder.start(250);
      setRecordingMs(0);
      recordTimerRef.current = window.setInterval(() => {
        const elapsed = Date.now() - recordStartedRef.current;
        setRecordingMs(elapsed);
        if (elapsed >= MAX_RECORD_MS) stopRecording();
      }, 250);
    } catch (err) {
      setFeedback({
        type: 'err',
        text: err instanceof Error ? err.message : 'Could not start recording.',
      });
    }
  }

  function stopRecording() {
    if (recordTimerRef.current !== null) {
      window.clearInterval(recordTimerRef.current);
      recordTimerRef.current = null;
    }
    const recorder = recorderRef.current;
    if (recorder && recorder.state !== 'inactive') recorder.stop();
  }

  function cancelRecording() {
    recordChunksRef.current = [];
    recordStartedRef.current = 0;
    stopRecording();
    setRecordingMs(null);
    if (recordStreamRef.current) {
      for (const track of recordStreamRef.current.getTracks()) track.stop();
      recordStreamRef.current = null;
    }
  }

  async function finishRecording(mimeType: string) {
    const durationMs = Date.now() - recordStartedRef.current;
    const chunks = recordChunksRef.current;
    recordChunksRef.current = [];
    setRecordingMs(null);
    if (recordStreamRef.current) {
      for (const track of recordStreamRef.current.getTracks()) track.stop();
      recordStreamRef.current = null;
    }
    const key = currentConvKeyRef.current;
    if (!key || !chunks.length || durationMs < 300) return;
    setSendingVoice(true);
    try {
      const blob = new Blob(chunks, { type: mimeType || 'audio/webm' });
      const audioBase64 = await blobToBase64(blob);
      const { ok, body } = await request(messagesPath(key), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          kind: 'voice',
          mimeType: (mimeType || 'audio/webm').split(';')[0],
          durationMs: Math.min(durationMs, MAX_RECORD_MS),
          audioBase64,
          replyToId: replyTo?.id || null,
        }),
      });
      if (ok) {
        const message = body.message as ChatMessage;
        setMessages((prev) => (prev.some((m) => m.id === message.id)
          ? prev : [...prev, message]));
        setReplyTo(null);
        setFeedback({ type: 'ok', text: 'Voice message sent.' });
      }
    } catch {
      setFeedback({ type: 'err', text: 'Network error while sending voice message.' });
    } finally {
      setSendingVoice(false);
    }
  }

  async function loadAudio(message: ChatMessage) {
    const key = currentConvKeyRef.current;
    if (!key || audioUrls[message.id]) return;
    try {
      const res = await fetch(
        `${messagesPath(key)}/${encodeURIComponent(message.id)}/audio`,
        { headers: headers() },
      );
      if (res.status === 401) {
        onUnauthorized?.();
        return;
      }
      if (!res.ok) {
        setFeedback({ type: 'err', text: `Could not load audio (HTTP ${res.status}).` });
        return;
      }
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      setAudioUrls((prev) => ({ ...prev, [message.id]: url }));
    } catch {
      setFeedback({ type: 'err', text: 'Network error while loading audio.' });
    }
  }

  function markPlayed(message: ChatMessage) {
    const key = currentConvKeyRef.current;
    if (!key || message.mine) return;
    setMessages((prev) => prev.map(
      (m) => (m.id === message.id ? { ...m, played: true, read: true } : m)));
    void request(`${messagesPath(key)}/${encodeURIComponent(message.id)}/played`, {
      method: 'POST',
    }).catch(() => null);
  }

  async function handleDeleteMessage(message: ChatMessage) {
    const key = currentConvKeyRef.current;
    if (!key) return;
    if (!window.confirm('Delete this message?')) return;
    const { ok } = await request(
      `${messagesPath(key)}/${encodeURIComponent(message.id)}`,
      { method: 'DELETE' },
    );
    if (ok) setMessages((prev) => prev.filter((m) => m.id !== message.id));
  }

  // ---- Render helpers --------------------------------------------------------

  const btn = 'inline-flex min-h-[44px] items-center justify-center gap-1.5 rounded-xl px-3 py-2 text-sm font-semibold transition-colors disabled:cursor-not-allowed disabled:opacity-50';
  const input = 'min-h-[44px] w-full rounded-xl border border-slate-200 bg-slate-50 px-3 py-2 text-sm text-slate-900 outline-none focus:border-emerald-500 focus:ring-2 focus:ring-emerald-500/20 dark:border-slate-700 dark:bg-[#090D16] dark:text-slate-100';
  const badge = (count?: number) => (count && count > 0 ? (
    <span className="inline-flex min-w-[20px] items-center justify-center rounded-full bg-red-600 px-1.5 py-0.5 text-[11px] font-bold text-white">
      {count > 99 ? '99+' : count}
    </span>
  ) : null);

  const groupUnread = groups.reduce((sum, g) => sum + (g.unreadCount || 0), 0);
  const dmUnread = dmConversations.reduce((sum, c) => sum + (c.unreadCount || 0), 0);
  const nonMembers = selected
    ? devices.filter((d) => !selected.memberDeviceIds.includes(d.id))
    : [];
  const messageById = new Map(messages.map((m) => [m.id, m]));

  function renderCallPanel(key: ConvKey, title: string) {
    const inCall = callKey === key;
    const state = callStates[key];
    const callActive = Boolean(state?.active);
    const visible = inCall ? participants : (state?.participants || []);
    return (
      <div className="rounded-2xl border border-slate-200 p-3.5 dark:border-slate-700">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="text-sm font-bold text-slate-900 dark:text-slate-100">
            Live voice call
            {(inCall || callActive) && (
              <span className="ml-2 inline-flex items-center gap-1 text-xs font-bold text-red-600 dark:text-red-400">
                <span className="h-2 w-2 animate-pulse rounded-full bg-red-500" />
                {visible.length} in call
              </span>
            )}
          </h3>
          {!inCall ? (
            <button
              type="button"
              onClick={() => void joinCall(key)}
              disabled={joining || Boolean(callKey) || !socketReady}
              className={`${btn} bg-emerald-700 text-white hover:bg-emerald-800`}
            >
              <PhoneCall className="h-4 w-4" />
              {joining ? 'Joining…' : !socketReady ? 'Connecting…' : callActive ? 'Join call' : 'Start call'}
            </button>
          ) : (
            <div className="flex gap-2">
              <button
                type="button"
                onClick={toggleMute}
                aria-pressed={muted}
                className={`${btn} border ${
                  muted
                    ? 'border-red-300 bg-red-50 text-red-700 dark:border-red-900 dark:bg-red-950/60 dark:text-red-300'
                    : 'border-slate-200 bg-slate-50 text-slate-700 dark:border-slate-700 dark:bg-[#090D16] dark:text-slate-200'
                }`}
              >
                {muted ? <MicOff className="h-4 w-4" /> : <Mic className="h-4 w-4" />}
                {muted ? 'Unmute' : 'Mute'}
              </button>
              <button
                type="button"
                onClick={leaveCall}
                className={`${btn} bg-red-600 text-white hover:bg-red-700`}
              >
                <PhoneOff className="h-4 w-4" />
                Leave
              </button>
            </div>
          )}
        </div>
        {inCall && (
          <p className="mt-2 text-xs font-semibold text-emerald-700 dark:text-emerald-400">
            You are in the {title} call{muted ? ' (muted)' : ''}.
          </p>
        )}
        {callKey && !inCall && (
          <p className="mt-2 text-xs text-slate-500 dark:text-slate-400">
            You are in another call. Leave it before joining this one.
          </p>
        )}
        {visible.length > 0 ? (
          <ul className="mt-3 space-y-1.5">
            {visible.map((participant) => (
              <li
                key={participant.id}
                className={`flex min-h-[40px] items-center gap-2.5 rounded-xl px-3 py-1.5 text-sm ${
                  participant.speaking && !participant.muted
                    ? 'bg-emerald-50 ring-1 ring-emerald-300 dark:bg-emerald-950/50 dark:ring-emerald-800'
                    : 'bg-slate-50 dark:bg-[#090D16]'
                }`}
              >
                <span className={`h-2.5 w-2.5 shrink-0 rounded-full ${
                  participant.speaking && !participant.muted
                    ? 'animate-pulse bg-emerald-500' : 'bg-slate-300 dark:bg-slate-600'
                }`} />
                <span className="min-w-0 flex-1 truncate font-medium text-slate-800 dark:text-slate-100">
                  {participant.name}
                  {participant.id === selfId ? ' (you)' : ''}
                </span>
                {participant.muted ? (
                  <span className="inline-flex items-center gap-1 text-xs text-red-600 dark:text-red-400">
                    <MicOff className="h-3.5 w-3.5" /> Muted
                  </span>
                ) : participant.speaking ? (
                  <span className="text-xs font-semibold text-emerald-700 dark:text-emerald-400">
                    Speaking
                  </span>
                ) : null}
              </li>
            ))}
          </ul>
        ) : (
          <p className="mt-2 text-sm text-slate-500 dark:text-slate-400">
            No live call. Start one — online devices auto-join when their
            microphone permission is already granted.
          </p>
        )}
      </div>
    );
  }

  function renderAttachment(message: ChatMessage) {
    const meta = attachmentOf(message);
    const caption = meta.caption || message.text;
    const url = attachmentUrls[message.id];
    const state = attachmentState[message.id];
    const sizeLabel = formatBytes(meta.size);
    return (
      <div className="mt-2">
        {isImageAttachment(message) ? (
          url ? (
            <a
              href={url}
              target="_blank"
              rel="noreferrer"
              aria-label={`Open photo ${meta.fileName}`}
              className="block max-w-sm overflow-hidden rounded-xl border border-slate-200 dark:border-slate-700"
            >
              <img
                src={url}
                alt={caption || meta.fileName || 'Shared photo'}
                className="max-h-80 w-full object-cover"
                loading="lazy"
              />
            </a>
          ) : (
            <button
              type="button"
              onClick={() => void loadAttachmentImage(message)}
              disabled={state === 'loading'}
              className={`${btn} border border-slate-200 bg-slate-50 text-slate-700 hover:bg-slate-100 dark:border-slate-700 dark:bg-[#090D16] dark:text-slate-200`}
            >
              <ImageIcon className="h-4 w-4" />
              {state === 'loading'
                ? 'Loading photo…'
                : state === 'error' ? 'Retry photo' : 'View photo'}
            </button>
          )
        ) : (
          <div className="flex max-w-md flex-wrap items-center gap-2.5 rounded-xl border border-slate-200 bg-slate-50 px-3 py-2.5 dark:border-slate-700 dark:bg-[#090D16]">
            <FileText className="h-5 w-5 shrink-0 text-emerald-700 dark:text-emerald-400" />
            <span className="min-w-0 flex-1">
              <span className="block truncate text-sm font-semibold text-slate-800 dark:text-slate-100">
                {meta.fileName}
              </span>
              <span className="block text-xs text-slate-400">
                {[sizeLabel, meta.mimeType].filter(Boolean).join(' · ')}
              </span>
            </span>
            <button
              type="button"
              onClick={() => void downloadAttachment(message)}
              className={`${btn} shrink-0 bg-emerald-700 text-white hover:bg-emerald-800`}
            >
              <Download className="h-4 w-4" />
              Download
            </button>
          </div>
        )}
        <p className="mt-1.5 truncate text-xs text-slate-400">
          {meta.fileName}{sizeLabel ? ` · ${sizeLabel}` : ''}
        </p>
        {caption && (
          <p className="mt-1 text-sm whitespace-pre-wrap break-words text-slate-800 dark:text-slate-100">
            {caption}
          </p>
        )}
      </div>
    );
  }

  function renderLocation(message: ChatMessage) {
    const location = locationOf(message);
    if (!location) {
      return (
        <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
          Shared location (coordinates unavailable)
        </p>
      );
    }
    const coords = `${location.latitude},${location.longitude}`;
    const embedUrl = `https://maps.google.com/maps?q=${coords}&z=17&output=embed`;
    const mapsUrl = `https://www.google.com/maps?q=${coords}`;
    const directionsUrl = 'https://www.google.com/maps/dir/?api=1'
      + `&destination=${coords}&travelmode=driving`;
    const walkUrl = 'https://www.google.com/maps/dir/?api=1'
      + `&destination=${coords}&travelmode=walking`;
    const accuracyLabel = typeof location.accuracy === 'number'
      ? ` · ±${Math.round(location.accuracy)} m` : '';
    const capturedLabel = location.capturedAt
      ? ` · ${formatWhen(location.capturedAt)}` : '';
    const linkBtn = `${btn} border border-emerald-200 bg-emerald-50 text-emerald-700 hover:bg-emerald-100 dark:border-emerald-900/70 dark:bg-emerald-950/60 dark:text-emerald-300`;
    return (
      <div className="mt-2 max-w-md overflow-hidden rounded-xl border border-slate-200 dark:border-slate-700">
        <div className="flex items-center gap-1.5 px-3 py-2 text-xs font-semibold text-slate-600 dark:text-slate-300">
          <MapPin className="h-4 w-4 shrink-0 text-emerald-700 dark:text-emerald-400" />
          <span className="min-w-0 truncate tabular-nums">
            Shared location · {location.latitude.toFixed(6)},{' '}
            {location.longitude.toFixed(6)}{accuracyLabel}{capturedLabel}
          </span>
        </div>
        <iframe
          title={`Shared location from ${message.senderName}`}
          src={embedUrl}
          className="h-56 w-full border-0 sm:h-64"
          loading="lazy"
          referrerPolicy="no-referrer-when-downgrade"
          allowFullScreen
        />
        <div className="flex flex-wrap gap-2 px-3 py-2.5">
          <a
            href={directionsUrl}
            target="_blank"
            rel="noreferrer"
            className={`${btn} bg-emerald-700 text-white hover:bg-emerald-800`}
          >
            <Navigation className="h-4 w-4" />
            Directions
          </a>
          <a href={walkUrl} target="_blank" rel="noreferrer" className={linkBtn}>
            <Footprints className="h-4 w-4" />
            Walk
          </a>
          <a href={mapsUrl} target="_blank" rel="noreferrer" className={linkBtn}>
            <MapPin className="h-4 w-4" />
            Open Maps
          </a>
        </div>
      </div>
    );
  }

  function renderMessages() {
    return (
      <div>
        <h3 className="mb-2 text-sm font-bold text-slate-900 dark:text-slate-100">
          Messages
        </h3>
        {messages.length === 0 ? (
          <p className="mb-3 text-sm text-slate-500 dark:text-slate-400">
            No messages yet. Send text, a voice message, a photo/file or
            your location below — offline devices can read, play and reply
            later. Messages keep 30 days.
          </p>
        ) : (
          <ul className="mb-3 space-y-2">
            {messages.map((message) => {
              const replyTarget = message.replyToId
                ? messageById.get(message.replyToId) : null;
              const unread = !message.mine && !message.read;
              return (
                <li
                  key={message.id}
                  className={`rounded-xl border px-3 py-2.5 ${
                    unread
                      ? 'border-emerald-300 bg-emerald-50/60 dark:border-emerald-800 dark:bg-emerald-950/40'
                      : 'border-slate-200 dark:border-slate-700'
                  }`}
                >
                  <div className="flex flex-wrap items-baseline gap-x-2 gap-y-0.5">
                    <span className="text-sm font-semibold text-slate-800 dark:text-slate-100">
                      {message.senderName}
                    </span>
                    <span className="text-xs text-slate-400">
                      {formatWhen(message.createdAt)}
                      {message.kind === 'voice' && message.durationMs
                        ? ` · ${formatDuration(message.durationMs)}` : ''}
                    </span>
                    {message.mine ? (
                      <span className="inline-flex items-center gap-1 text-xs text-slate-400">
                        {message.readCount > 0
                          ? <><CheckCheck className="h-3.5 w-3.5 text-emerald-600" /> Read ({message.readCount})</>
                          : <><Check className="h-3.5 w-3.5" /> Sent</>}
                      </span>
                    ) : unread ? (
                      <span className="text-xs font-bold text-emerald-700 dark:text-emerald-400">New</span>
                    ) : null}
                    {message.kind === 'voice' && !message.mine && message.played ? (
                      <span className="text-xs text-slate-400">Played</span>
                    ) : null}
                  </div>
                  {message.replyToId && (
                    <p className="mt-0.5 truncate text-xs text-slate-400">
                      Reply to {replyTarget
                        ? `${replyTarget.senderName}: ${messagePreview(replyTarget)}`
                        : 'an earlier message'}
                    </p>
                  )}
                  {message.kind === 'text' ? (
                    <p className="mt-1 text-sm whitespace-pre-wrap break-words text-slate-800 dark:text-slate-100">
                      {message.text ?? '(message unavailable)'}
                    </p>
                  ) : message.kind === 'attachment' ? (
                    renderAttachment(message)
                  ) : message.kind === 'location' ? (
                    renderLocation(message)
                  ) : (
                    <div className="mt-2 flex flex-wrap items-center gap-2">
                      {audioUrls[message.id] ? (
                        // eslint-disable-next-line jsx-a11y/media-has-caption
                        <audio
                          controls
                          autoPlay
                          src={audioUrls[message.id]}
                          onPlay={() => markPlayed(message)}
                          className="h-10 min-w-0 flex-1"
                        />
                      ) : (
                        <button
                          type="button"
                          onClick={() => void loadAudio(message)}
                          className={`${btn} border border-slate-200 bg-slate-50 text-slate-700 hover:bg-slate-100 dark:border-slate-700 dark:bg-[#090D16] dark:text-slate-200`}
                        >
                          <Play className="h-4 w-4" />
                          Play ({formatDuration(message.durationMs || 0)})
                        </button>
                      )}
                    </div>
                  )}
                  <div className="mt-2 flex flex-wrap items-center gap-2">
                    <button
                      type="button"
                      onClick={() => setReplyTo(message)}
                      className={`${btn} border border-slate-200 bg-slate-50 text-slate-700 hover:bg-slate-100 dark:border-slate-700 dark:bg-[#090D16] dark:text-slate-200`}
                    >
                      <Reply className="h-4 w-4" />
                      Reply
                    </button>
                    <button
                      type="button"
                      onClick={() => void handleDeleteMessage(message)}
                      aria-label="Delete message"
                      className="inline-flex min-h-[44px] min-w-[44px] items-center justify-center rounded-xl text-red-600 hover:bg-red-50 dark:text-red-400 dark:hover:bg-red-950/60"
                    >
                      <Trash2 className="h-4 w-4" />
                    </button>
                  </div>
                </li>
              );
            })}
          </ul>
        )}

        {replyTo && (
          <div className="mb-2 flex items-center gap-2 rounded-xl bg-emerald-50 px-3 py-2 text-sm text-emerald-800 dark:bg-emerald-950/50 dark:text-emerald-300">
            <Reply className="h-4 w-4 shrink-0" />
            <span className="min-w-0 flex-1 truncate">
              Replying to {replyTo.senderName}: {messagePreview(replyTo)}
            </span>
            <button
              type="button"
              onClick={() => setReplyTo(null)}
              aria-label="Cancel reply"
              className="inline-flex min-h-[36px] min-w-[36px] items-center justify-center rounded-lg hover:bg-emerald-100 dark:hover:bg-emerald-900/60"
            >
              <X className="h-4 w-4" />
            </button>
          </div>
        )}

        {pendingFile && (
          <div className="mb-2 flex items-center gap-2.5 rounded-xl border border-emerald-200 bg-emerald-50 px-3 py-2 dark:border-emerald-900/70 dark:bg-emerald-950/50">
            {pendingPreviewUrl ? (
              <img
                src={pendingPreviewUrl}
                alt=""
                className="h-11 w-11 shrink-0 rounded-lg object-cover"
              />
            ) : (
              <FileText className="h-5 w-5 shrink-0 text-emerald-700 dark:text-emerald-400" />
            )}
            <span className="min-w-0 flex-1">
              <span className="block truncate text-sm font-semibold text-emerald-900 dark:text-emerald-200">
                {pendingFile.name}
              </span>
              <span className="block text-xs text-emerald-700 dark:text-emerald-400">
                {formatBytes(pendingFile.size)} · type a caption below (optional),
                then Send
              </span>
            </span>
            <button
              type="button"
              onClick={clearPendingFile}
              disabled={sendingAttachment}
              aria-label="Remove attachment"
              className="inline-flex min-h-[40px] min-w-[40px] shrink-0 items-center justify-center rounded-lg text-emerald-800 hover:bg-emerald-100 disabled:opacity-50 dark:text-emerald-300 dark:hover:bg-emerald-900/60"
            >
              <X className="h-4 w-4" />
            </button>
          </div>
        )}

        <form onSubmit={handleSendText} className="mb-2 flex flex-col gap-2 sm:flex-row">
          <input
            value={textDraft}
            onChange={(e) => setTextDraft(e.target.value)}
            placeholder={pendingFile ? 'Add a caption (optional)…' : 'Type a message…'}
            maxLength={MAX_TEXT_CHARS}
            className={input}
            aria-label={pendingFile ? 'Attachment caption' : 'Text message'}
          />
          <button
            type="submit"
            disabled={sendingText || sendingAttachment
              || (!pendingFile && !textDraft.trim())}
            className={`${btn} shrink-0 bg-emerald-700 text-white hover:bg-emerald-800`}
          >
            <Send className="h-4 w-4" />
            {sendingText || sendingAttachment
              ? 'Sending…'
              : pendingFile ? 'Send attachment' : 'Send'}
          </button>
        </form>

        <input
          ref={fileInputRef}
          type="file"
          className="hidden"
          aria-label="Attach photo or file"
          onChange={(e) => {
            handlePickFile(e.target.files?.[0] || null);
            e.target.value = '';
          }}
        />
        <div className="flex flex-wrap gap-2">
          <button
            type="button"
            onClick={() => fileInputRef.current?.click()}
            disabled={sendingAttachment || recordingMs !== null}
            className={`${btn} border border-slate-200 bg-slate-50 text-slate-700 hover:bg-slate-100 dark:border-slate-700 dark:bg-[#090D16] dark:text-slate-200`}
          >
            <Paperclip className="h-4 w-4" />
            Attach photo/file
          </button>
          <button
            type="button"
            onClick={() => void handleShareLocation()}
            disabled={sendingLocation || recordingMs !== null}
            className={`${btn} border border-slate-200 bg-slate-50 text-slate-700 hover:bg-slate-100 dark:border-slate-700 dark:bg-[#090D16] dark:text-slate-200`}
          >
            <MapPin className="h-4 w-4" />
            {sendingLocation ? 'Getting location…' : 'Share current location'}
          </button>
        </div>

        {recordingMs === null ? (
          <button
            type="button"
            onClick={() => void startRecording()}
            disabled={sendingVoice}
            className={`${btn} mt-2 w-full border border-slate-200 bg-slate-50 text-slate-700 hover:bg-slate-100 dark:border-slate-700 dark:bg-[#090D16] dark:text-slate-200 sm:w-auto`}
          >
            <Mic className="h-4 w-4" />
            {sendingVoice ? 'Sending…' : replyTo ? 'Record reply' : 'Record voice message'}
          </button>
        ) : (
          <div className="mt-2 flex flex-wrap items-center gap-2">
            <span className="inline-flex min-h-[44px] items-center gap-2 rounded-xl bg-red-50 px-3 py-2 text-sm font-bold text-red-700 dark:bg-red-950/60 dark:text-red-300">
              <span className="h-2.5 w-2.5 animate-pulse rounded-full bg-red-500" />
              Recording {formatDuration(recordingMs)} / 2:00
            </span>
            <button
              type="button"
              onClick={stopRecording}
              className={`${btn} bg-emerald-700 text-white hover:bg-emerald-800`}
            >
              Stop &amp; send
            </button>
            <button
              type="button"
              onClick={cancelRecording}
              className={`${btn} border border-slate-200 bg-slate-50 text-slate-700 dark:border-slate-700 dark:bg-[#090D16] dark:text-slate-200`}
            >
              Cancel
            </button>
          </div>
        )}
      </div>
    );
  }

  const inviteKey = invite
    ? callKeyOf(invite.roomType, invite.roomId, invite.conversationId) : null;

  return (
    <section className="rounded-2xl border border-slate-200 bg-white p-4 shadow-sm sm:p-6 ring-1 ring-slate-900/[0.02] dark:border-slate-800 dark:bg-[#111827]">
      <div className="mb-4 flex flex-wrap items-start justify-between gap-3 border-b border-slate-100 pb-4 dark:border-slate-800">
        <div className="flex items-start gap-2.5">
          <div className="mt-0.5 flex h-9 w-9 shrink-0 items-center justify-center rounded-xl bg-emerald-50 text-emerald-700 ring-1 ring-emerald-100 dark:bg-emerald-950/60 dark:text-emerald-400 dark:ring-emerald-900/60">
            <Users className="h-4 w-4" />
          </div>
          <div>
            <h2 className="text-base font-bold tracking-tight text-slate-900 sm:text-lg dark:text-slate-100">
              Device Groups &amp; Voice
            </h2>
            <p className="mt-0.5 text-xs leading-relaxed text-slate-500 dark:text-slate-400">
              Groups, Public room and personal DMs: text, voice, photo/file
              and location messages plus live voice calls. Messages keep
              30 days, voice max 2 minutes, attachments max 5 MB.
              Device-to-device DMs are private and are not shown to Admin.
            </p>
          </div>
        </div>
        {notifyPermission === 'default' && (
          <button
            type="button"
            onClick={() => void requestNotificationPermission()}
            className={`${btn} border border-slate-200 bg-slate-50 text-slate-700 hover:bg-slate-100 dark:border-slate-700 dark:bg-[#090D16] dark:text-slate-200`}
          >
            Enable notifications
          </button>
        )}
        <button
          type="button"
          onClick={() => void loadAll()}
          disabled={loading}
          className={`${btn} border border-slate-200 bg-slate-50 text-slate-700 hover:bg-slate-100 dark:border-slate-700 dark:bg-[#090D16] dark:text-slate-200`}
        >
          <RefreshCw className="h-3.5 w-3.5" />
          Refresh
        </button>
      </div>

      {toasts.length > 0 && (
        <div className="fixed right-3 top-3 z-[2147483000] flex w-[min(360px,calc(100vw-24px))] flex-col gap-2">
          {toasts.map((toast) => (
            <div
              key={toast.id}
              role="status"
              onClick={() => {
                openConversation(toast.key);
                setToasts((prev) => prev.filter((t) => t.id !== toast.id));
              }}
              className="flex cursor-pointer items-center gap-2 rounded-2xl bg-slate-900 px-3.5 py-3 text-white shadow-xl dark:bg-slate-100 dark:text-slate-900"
            >
              <div className="min-w-0 flex-1">
                <p className="truncate text-sm font-bold">💬 {toast.title}</p>
                <p className="truncate text-xs opacity-85">{toast.body}</p>
              </div>
              <button
                type="button"
                aria-label="Dismiss notification"
                onClick={(e) => {
                  e.stopPropagation();
                  setToasts((prev) => prev.filter((t) => t.id !== toast.id));
                }}
                className="shrink-0 rounded-lg border border-white/40 px-2 py-1 text-xs font-bold dark:border-slate-400"
              >
                ×
              </button>
            </div>
          ))}
        </div>
      )}

      {feedback && (
        <div
          role={feedback.type === 'err' ? 'alert' : 'status'}
          className={`mb-4 rounded-xl border px-3.5 py-3 text-xs leading-relaxed break-words ${
            feedback.type === 'err'
              ? 'border-red-200 bg-red-50 text-red-700 dark:border-red-900/70 dark:bg-red-950/60 dark:text-red-300'
              : 'border-emerald-200 bg-emerald-50 text-emerald-800 dark:border-emerald-900/70 dark:bg-emerald-950/60 dark:text-emerald-300'
          }`}
        >
          {feedback.text}
        </div>
      )}

      {invite && inviteKey && (
        <div className="mb-4 flex flex-wrap items-center gap-2 rounded-2xl border border-red-200 bg-red-50 px-3.5 py-3 dark:border-red-900/70 dark:bg-red-950/60">
          <span className="h-2.5 w-2.5 animate-pulse rounded-full bg-red-500" />
          <p className="min-w-0 flex-1 text-sm font-semibold text-red-800 dark:text-red-200">
            Incoming call from {invite.caller?.name || 'a device'} in {invite.name || 'chat'} — ringing…
            Tap Join to enable microphone and join.
          </p>
          <button
            type="button"
            onClick={() => void joinCall(inviteKey)}
            disabled={joining || Boolean(callKey)}
            className={`${btn} bg-emerald-700 text-white hover:bg-emerald-800`}
          >
            <PhoneCall className="h-4 w-4" />
            Join call
          </button>
          <button
            type="button"
            onClick={() => {
              suppressedSessionsRef.current.add(invite.sessionId);
              stopRinging();
              setInvite(null);
            }}
            className={`${btn} border border-red-200 bg-white text-red-700 dark:border-red-900 dark:bg-transparent dark:text-red-300`}
          >
            Decline
          </button>
        </div>
      )}

      {callKey && (
        <div className="mb-4 flex flex-wrap items-center gap-2 rounded-2xl border border-emerald-200 bg-emerald-50 px-3.5 py-3 dark:border-emerald-900/70 dark:bg-emerald-950/60">
          <span className="h-2.5 w-2.5 animate-pulse rounded-full bg-emerald-500" />
          <p className="min-w-0 flex-1 text-sm font-semibold text-emerald-800 dark:text-emerald-200">
            In call — {participants.length} participant{participants.length === 1 ? '' : 's'}
            {muted ? ' · you are muted' : ''}
          </p>
          <button
            type="button"
            onClick={toggleMute}
            aria-pressed={muted}
            className={`${btn} border border-emerald-300 bg-white text-emerald-800 dark:border-emerald-800 dark:bg-transparent dark:text-emerald-200`}
          >
            {muted ? <MicOff className="h-4 w-4" /> : <Mic className="h-4 w-4" />}
            {muted ? 'Unmute' : 'Mute'}
          </button>
          <button
            type="button"
            onClick={leaveCall}
            className={`${btn} bg-red-600 text-white hover:bg-red-700`}
          >
            <PhoneOff className="h-4 w-4" />
            Leave
          </button>
        </div>
      )}

      {/* Tabs */}
      <div className="mb-5 flex flex-wrap gap-2" role="tablist" aria-label="Chat sections">
        <button
          type="button" role="tab" aria-selected={tab === 'groups'}
          onClick={() => setTab('groups')}
          className={`${btn} border ${tab === 'groups'
            ? 'border-emerald-600 bg-emerald-700 text-white'
            : 'border-slate-200 bg-slate-50 text-slate-700 hover:bg-slate-100 dark:border-slate-700 dark:bg-[#090D16] dark:text-slate-200'}`}
        >
          <Users className="h-4 w-4" /> Groups {badge(groupUnread)}
        </button>
        <button
          type="button" role="tab" aria-selected={tab === 'public'}
          onClick={() => setTab('public')}
          className={`${btn} border ${tab === 'public'
            ? 'border-emerald-600 bg-emerald-700 text-white'
            : 'border-slate-200 bg-slate-50 text-slate-700 hover:bg-slate-100 dark:border-slate-700 dark:bg-[#090D16] dark:text-slate-200'}`}
        >
          <Globe className="h-4 w-4" /> Public {badge(publicRoom?.unreadCount)}
          {callStates.public?.active && (
            <span className="h-2 w-2 animate-pulse rounded-full bg-red-400" />
          )}
        </button>
        <button
          type="button" role="tab" aria-selected={tab === 'dms'}
          onClick={() => setTab('dms')}
          className={`${btn} border ${tab === 'dms'
            ? 'border-emerald-600 bg-emerald-700 text-white'
            : 'border-slate-200 bg-slate-50 text-slate-700 hover:bg-slate-100 dark:border-slate-700 dark:bg-[#090D16] dark:text-slate-200'}`}
        >
          <MessageCircle className="h-4 w-4" /> DMs {badge(dmUnread)}
        </button>
      </div>

      {tab === 'groups' && (
        <>
          <form onSubmit={handleCreate} className="mb-5 space-y-3">
            <div className="flex flex-col gap-2 sm:flex-row">
              <input
                value={newName}
                onChange={(e) => setNewName(e.target.value)}
                placeholder="New group name"
                maxLength={80}
                className={input}
                aria-label="New group name"
              />
              <button
                type="submit"
                disabled={!newName.trim()}
                className={`${btn} shrink-0 bg-emerald-700 text-white hover:bg-emerald-800`}
              >
                <Plus className="h-4 w-4" />
                Create group
              </button>
            </div>
            {devices.length > 0 && (
              <div className="max-h-36 space-y-1 overflow-y-auto rounded-xl border border-slate-200 p-2 dark:border-slate-700">
                {devices.map((device) => (
                  <label
                    key={device.id}
                    className="flex min-h-[40px] cursor-pointer items-center gap-2.5 rounded-lg px-2 py-1.5 text-sm text-slate-700 hover:bg-slate-50 dark:text-slate-200 dark:hover:bg-slate-800"
                  >
                    <input
                      type="checkbox"
                      checked={createMemberIds.has(device.id)}
                      onChange={(e) => setCreateMemberIds((prev) => {
                        const next = new Set(prev);
                        if (e.target.checked) next.add(device.id);
                        else next.delete(device.id);
                        return next;
                      })}
                      className="h-4 w-4 shrink-0 accent-emerald-600"
                    />
                    <span className={`h-2 w-2 shrink-0 rounded-full ${device.online ? 'bg-emerald-500' : 'bg-slate-300 dark:bg-slate-600'}`} />
                    <span className="min-w-0 flex-1 truncate">{device.name}</span>
                    <span className="text-xs text-slate-400">{device.status}</span>
                  </label>
                ))}
              </div>
            )}
          </form>

          {groups.length === 0 ? (
            <p className="rounded-xl bg-slate-50 px-3.5 py-3 text-sm text-slate-500 dark:bg-[#090D16] dark:text-slate-400">
              No groups yet. Create one above and add devices.
            </p>
          ) : (
            <div className="mb-5 flex flex-wrap gap-2">
              {groups.map((group) => (
                <button
                  key={group.id}
                  type="button"
                  onClick={() => setSelectedId(group.id)}
                  aria-pressed={group.id === selectedId}
                  className={`${btn} border ${
                    group.id === selectedId
                      ? 'border-emerald-600 bg-emerald-700 text-white'
                      : 'border-slate-200 bg-slate-50 text-slate-700 hover:bg-slate-100 dark:border-slate-700 dark:bg-[#090D16] dark:text-slate-200'
                  }`}
                >
                  {group.name}
                  <span className="text-xs opacity-80">({group.memberCount})</span>
                  {badge(group.unreadCount)}
                  {(callStates[`group:${group.id}`]?.active || group.call?.active) && (
                    <span className="inline-flex items-center gap-1 text-xs font-bold">
                      <span className="h-2 w-2 animate-pulse rounded-full bg-red-400" />
                      Live
                    </span>
                  )}
                </button>
              ))}
            </div>
          )}

          {selected && (
            <div className="space-y-5">
              <div className="flex flex-col gap-2 sm:flex-row">
                <input
                  value={rename}
                  onChange={(e) => setRename(e.target.value)}
                  maxLength={80}
                  className={input}
                  aria-label="Group name"
                />
                <button
                  type="button"
                  onClick={() => void handleRename()}
                  disabled={!rename.trim() || rename.trim() === selected.name}
                  className={`${btn} shrink-0 border border-slate-200 bg-slate-50 text-slate-700 hover:bg-slate-100 dark:border-slate-700 dark:bg-[#090D16] dark:text-slate-200`}
                >
                  Rename
                </button>
                <button
                  type="button"
                  onClick={() => void handleDeleteGroup(selected)}
                  className={`${btn} shrink-0 border border-red-200 bg-red-50 text-red-700 hover:bg-red-100 dark:border-red-900/70 dark:bg-red-950/60 dark:text-red-300`}
                >
                  <Trash2 className="h-4 w-4" />
                  Delete group
                </button>
              </div>

              <div>
                <h3 className="mb-2 text-sm font-bold text-slate-900 dark:text-slate-100">
                  Members ({selected.memberCount})
                </h3>
                {selected.members.length === 0 ? (
                  <p className="text-sm text-slate-500 dark:text-slate-400">
                    No devices in this group yet.
                  </p>
                ) : (
                  <ul className="space-y-1.5">
                    {selected.members.map((member) => (
                      <li
                        key={member.id}
                        className="flex min-h-[44px] items-center gap-2.5 rounded-xl border border-slate-200 px-3 py-1.5 dark:border-slate-700"
                      >
                        <span className={`h-2.5 w-2.5 shrink-0 rounded-full ${member.online ? 'bg-emerald-500' : 'bg-slate-300 dark:bg-slate-600'}`} />
                        <span className="min-w-0 flex-1 truncate text-sm font-medium text-slate-800 dark:text-slate-100">
                          {member.name}
                        </span>
                        <span className="text-xs text-slate-400">
                          {member.online ? 'online' : member.status}
                        </span>
                        <button
                          type="button"
                          onClick={() => void handleRemoveMember(member)}
                          aria-label={`Remove ${member.name} from group`}
                          className="inline-flex min-h-[40px] min-w-[40px] items-center justify-center rounded-lg text-red-600 hover:bg-red-50 dark:text-red-400 dark:hover:bg-red-950/60"
                        >
                          <X className="h-4 w-4" />
                        </button>
                      </li>
                    ))}
                  </ul>
                )}
                {nonMembers.length > 0 && (
                  <div className="mt-2 flex flex-col gap-2 sm:flex-row">
                    <select
                      value={addDeviceId}
                      onChange={(e) => setAddDeviceId(e.target.value)}
                      className={input}
                      aria-label="Device to add"
                    >
                      <option value="">Add a device…</option>
                      {nonMembers.map((device) => (
                        <option key={device.id} value={device.id}>
                          {device.name} ({device.online ? 'online' : device.status})
                        </option>
                      ))}
                    </select>
                    <button
                      type="button"
                      onClick={() => void handleAddMember()}
                      disabled={!addDeviceId}
                      className={`${btn} shrink-0 bg-emerald-700 text-white hover:bg-emerald-800`}
                    >
                      <Plus className="h-4 w-4" />
                      Add
                    </button>
                  </div>
                )}
              </div>

              {renderCallPanel(`group:${selected.id}`, selected.name)}
              {renderMessages()}
            </div>
          )}
        </>
      )}

      {tab === 'public' && (
        <div className="space-y-5">
          <div>
            <h3 className="mb-2 text-sm font-bold text-slate-900 dark:text-slate-100">
              Public room — all active devices ({publicRoom?.memberCount ?? 0})
            </h3>
            <p className="mb-2 text-xs text-slate-500 dark:text-slate-400">
              Every active device and Admin can read, send text, voice,
              photo/file and location messages, and join the live call. Off or expired devices are
              excluded automatically; there is no add/remove.
            </p>
            {(publicRoom?.members || []).length > 0 && (
              <ul className="space-y-1.5">
                {(publicRoom?.members || []).map((member) => (
                  <li
                    key={member.id}
                    className="flex min-h-[40px] items-center gap-2.5 rounded-xl border border-slate-200 px-3 py-1.5 dark:border-slate-700"
                  >
                    <span className={`h-2.5 w-2.5 shrink-0 rounded-full ${member.online ? 'bg-emerald-500' : 'bg-slate-300 dark:bg-slate-600'}`} />
                    <span className="min-w-0 flex-1 truncate text-sm font-medium text-slate-800 dark:text-slate-100">
                      {member.name}
                    </span>
                    <span className="text-xs text-slate-400">
                      {member.online ? 'online' : member.status}
                    </span>
                  </li>
                ))}
              </ul>
            )}
          </div>
          {renderCallPanel('public', 'Public')}
          {renderMessages()}
        </div>
      )}

      {tab === 'dms' && (
        <div className="space-y-5">
          {dmConversations.length === 0 ? (
            <p className="rounded-xl bg-slate-50 px-3.5 py-3 text-sm text-slate-500 dark:bg-[#090D16] dark:text-slate-400">
              No devices yet. DMs with each device will appear here.
            </p>
          ) : (
            <ul className="space-y-1.5">
              {dmConversations.map((conv) => {
                const peerId = conv.peer.deviceId || '';
                const isSelected = peerId === selectedDmPeer;
                const preview = conv.lastMessage
                  ? messagePreview(conv.lastMessage)
                  : 'No messages yet';
                return (
                  <li key={conv.id}>
                    <button
                      type="button"
                      onClick={() => setSelectedDmPeer(peerId)}
                      aria-pressed={isSelected}
                      className={`flex min-h-[52px] w-full items-center gap-2.5 rounded-xl border px-3 py-2 text-left ${
                        isSelected
                          ? 'border-emerald-600 bg-emerald-50 dark:border-emerald-800 dark:bg-emerald-950/50'
                          : 'border-slate-200 hover:bg-slate-50 dark:border-slate-700 dark:hover:bg-slate-800'
                      }`}
                    >
                      <span className={`h-2.5 w-2.5 shrink-0 rounded-full ${conv.peer.online ? 'bg-emerald-500' : 'bg-slate-300 dark:bg-slate-600'}`} />
                      <span className="min-w-0 flex-1">
                        <span className="block truncate text-sm font-semibold text-slate-800 dark:text-slate-100">
                          {conv.name}
                        </span>
                        <span className="block truncate text-xs text-slate-400">
                          {preview}
                        </span>
                      </span>
                      {callStates[`dm:${peerId}`]?.active && (
                        <span className="inline-flex items-center gap-1 text-xs font-bold text-red-600 dark:text-red-400">
                          <span className="h-2 w-2 animate-pulse rounded-full bg-red-500" />
                          Live
                        </span>
                      )}
                      <span className="text-xs text-slate-400">
                        {conv.peer.online ? 'online' : conv.peer.status}
                      </span>
                      {badge(conv.unreadCount)}
                    </button>
                  </li>
                );
              })}
            </ul>
          )}
          {selectedDm && selectedDmPeer && (
            <>
              {renderCallPanel(`dm:${selectedDmPeer}`, `DM with ${selectedDm.name}`)}
              {renderMessages()}
            </>
          )}
        </div>
      )}
    </section>
  );
}
