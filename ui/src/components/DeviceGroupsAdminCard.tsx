import { useCallback, useEffect, useRef, useState } from 'react';
import type { FormEvent } from 'react';
import {
  Mic, MicOff, PhoneCall, PhoneOff, Plus, RefreshCw, Reply, Trash2, Users, X,
} from 'lucide-react';

// Admin device groups: create/delete groups, add/remove devices, join
// the group's live WebRTC voice call (mesh, signaling over the same
// /api/device/socket as Admin Devices), and record/play/reply to
// encrypted voice messages. Mobile-first: full-width tap targets,
// single column, no horizontal tables.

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

interface DeviceGroup {
  id: string;
  name: string;
  memberDeviceIds: string[];
  members: GroupMember[];
  memberCount: number;
  createdAt: string;
  updatedAt: string;
  call?: { active: boolean; participants: CallParticipant[] };
}

interface VoiceMessage {
  id: string;
  groupId: string;
  senderKind: 'admin' | 'device';
  senderDeviceId: string | null;
  senderName: string;
  replyToId: string | null;
  mimeType: string;
  durationMs: number;
  sizeBytes: number;
  createdAt: string;
  expiresAt: string;
}

interface DeviceLite {
  id: string;
  name: string;
  status: 'active' | 'off' | 'expired';
  online: boolean;
}

interface Props {
  adminToken?: string | null;
  onUnauthorized?: () => void;
}

const MAX_RECORD_MS = 120_000;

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

export function DeviceGroupsAdminCard({ adminToken, onUnauthorized }: Props) {
  const [groups, setGroups] = useState<DeviceGroup[]>([]);
  const [devices, setDevices] = useState<DeviceLite[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [messages, setMessages] = useState<VoiceMessage[]>([]);
  const [feedback, setFeedback] = useState<{ type: 'ok' | 'err'; text: string } | null>(null);
  const [loading, setLoading] = useState(false);
  const [newName, setNewName] = useState('');
  const [createMemberIds, setCreateMemberIds] = useState<Set<string>>(new Set());
  const [addDeviceId, setAddDeviceId] = useState('');
  const [rename, setRename] = useState('');
  const [replyTo, setReplyTo] = useState<VoiceMessage | null>(null);
  const [recordingMs, setRecordingMs] = useState<number | null>(null);
  const [sendingVoice, setSendingVoice] = useState(false);
  const [audioUrls, setAudioUrls] = useState<Record<string, string>>({});

  // Live call state.
  const [callGroupId, setCallGroupId] = useState<string | null>(null);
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
  const callGroupIdRef = useRef<string | null>(null);
  callGroupIdRef.current = callGroupId;
  const mutedRef = useRef(false);
  mutedRef.current = muted;
  const recorderRef = useRef<MediaRecorder | null>(null);
  const recordChunksRef = useRef<Blob[]>([]);
  const recordStartedRef = useRef(0);
  const recordTimerRef = useRef<number | null>(null);
  const recordStreamRef = useRef<MediaStream | null>(null);
  const speakingTimerRef = useRef<number | null>(null);
  const audioContextRef = useRef<AudioContext | null>(null);
  const selectedIdRef = useRef<string | null>(null);
  selectedIdRef.current = selectedId;

  const selected = groups.find((g) => g.id === selectedId) || null;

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

  const loadMessages = useCallback(async (groupId: string) => {
    const { ok, body } = await request(
      `/api/admin/device-groups/${encodeURIComponent(groupId)}/voice-messages?limit=100`,
    );
    if (ok && selectedIdRef.current === groupId) {
      setMessages((body.messages as VoiceMessage[]) || []);
    }
  }, [request]);

  const loadAll = useCallback(async () => {
    setLoading(true);
    try {
      const [groupsRes, devicesRes] = await Promise.all([
        request('/api/admin/device-groups'),
        request('/api/admin/devices'),
      ]);
      if (groupsRes.ok) {
        const next = (groupsRes.body.groups as DeviceGroup[]) || [];
        setGroups(next);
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
    } catch {
      setFeedback({ type: 'err', text: 'Network error while loading groups.' });
    } finally {
      setLoading(false);
    }
  }, [request]);

  useEffect(() => { void loadAll(); }, [loadAll]);

  useEffect(() => {
    setRename(selected?.name || '');
    setReplyTo(null);
    setMessages([]);
    setAudioUrls((prev) => {
      for (const url of Object.values(prev)) URL.revokeObjectURL(url);
      return {};
    });
    if (selectedId) void loadMessages(selectedId);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [selectedId]);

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

  const stopLocalCall = useCallback(() => {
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
    setCallGroupId(null);
    setSelfId(null);
    setParticipants([]);
    setMuted(false);
    setJoining(false);
  }, [closePeer]);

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
      const groupId = callGroupIdRef.current;
      if (groupId) {
        sendSocket({
          type: 'call_signal',
          groupId,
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
          const groupId = callGroupIdRef.current;
          if (groupId) sendSocket({ type: 'call_speaking', groupId, speaking: next });
        }
      }, 200);
    } catch { /* speaking indicator is best-effort */ }
  }, [sendSocket]);

  async function joinCall(group: DeviceGroup) {
    if (joining || callGroupId === group.id) return;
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
      setCallGroupId(group.id);
      callGroupIdRef.current = group.id;
      setMuted(false);
      if (!sendSocket({ type: 'call_join', groupId: group.id, muted: false })) {
        throw new Error('Live socket is not connected yet. Wait a moment and retry.');
      }
      startSpeakingDetection(stream);
    } catch (err) {
      stopLocalCall();
      setFeedback({
        type: 'err',
        text: err instanceof Error ? err.message : 'Could not join the call.',
      });
    } finally {
      setJoining(false);
    }
  }

  function leaveCall() {
    const groupId = callGroupIdRef.current;
    if (groupId) sendSocket({ type: 'call_leave', groupId });
    stopLocalCall();
  }

  function toggleMute() {
    const next = !muted;
    setMuted(next);
    const stream = localStreamRef.current;
    if (stream) {
      for (const track of stream.getAudioTracks()) track.enabled = !next;
    }
    const groupId = callGroupIdRef.current;
    if (groupId) sendSocket({ type: 'call_mute', groupId, muted: next });
  }

  // ---- Live socket ---------------------------------------------------------

  useEffect(() => {
    let socket: WebSocket | null = null;
    let reconnectTimer: number | null = null;
    let backoffMs = 1000;
    let stopped = false;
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
          setSocketReady(true);
          void loadAll();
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
            next[at] = { ...group, call: prev[at].call };
            return next;
          });
        } else if (type === 'group_deleted') {
          const groupId = String(message.groupId || '');
          setGroups((prev) => prev.filter((g) => g.id !== groupId));
          if (callGroupIdRef.current === groupId) stopLocalCall();
        } else if (type === 'voice_message_created') {
          const voice = message.message as VoiceMessage;
          if (voice && voice.groupId === selectedIdRef.current) {
            setMessages((prev) => (prev.some((m) => m.id === voice.id)
              ? prev : [...prev, voice]));
          }
        } else if (type === 'voice_message_deleted') {
          const messageId = String(message.messageId || '');
          setMessages((prev) => prev.filter((m) => m.id !== messageId));
        } else if (type === 'call_state') {
          const groupId = String(message.groupId || '');
          const call = {
            active: Boolean(message.active),
            participants: (message.participants as CallParticipant[]) || [],
          };
          setGroups((prev) => prev.map((g) => (g.id === groupId ? { ...g, call } : g)));
          if (callGroupIdRef.current === groupId) setParticipants(call.participants);
        } else if (type === 'call_joined') {
          const groupId = String(message.groupId || '');
          if (Array.isArray(message.iceServers)) {
            iceServersRef.current = message.iceServers as RTCIceServer[];
          }
          const self = String(message.selfId || '');
          setSelfId(self);
          const roster = (message.participants as CallParticipant[]) || [];
          setParticipants(roster);
          // Joiner offers to everyone already in the call (no glare).
          for (const participant of roster) {
            if (participant.id === self) continue;
            const pc = ensurePeer(participant.id);
            void (async () => {
              try {
                const offer = await pc.createOffer();
                await pc.setLocalDescription(offer);
                sendSocket({
                  type: 'call_signal',
                  groupId,
                  to: participant.id,
                  signal: { kind: 'offer', sdp: offer.sdp || '' },
                });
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
          const groupId = String(message.groupId || '');
          const signal = message.signal as {
            kind?: string; sdp?: string; candidate?: RTCIceCandidateInit | null;
          } | undefined;
          if (!from || !signal || callGroupIdRef.current !== groupId) return;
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
                  groupId,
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
          if (callGroupIdRef.current
            && String(message.groupId || '') === callGroupIdRef.current) {
            stopLocalCall();
          }
        } else if (type === 'call_ended') {
          if (callGroupIdRef.current === String(message.groupId || '')) stopLocalCall();
        }
      };
      socket.onclose = () => {
        setSocketReady(false);
        if (socketRef.current === socket) socketRef.current = null;
        socket = null;
        if (callGroupIdRef.current) stopLocalCall();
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
        backoffMs = Math.min(backoffMs * 2, 30000);
        connect();
      }, backoffMs);
    };
    connect();
    return () => {
      stopped = true;
      if (reconnectTimer !== null) window.clearTimeout(reconnectTimer);
      try { socket?.close(); } catch { /* ignore */ }
    };
  }, [adminToken, closePeer, ensurePeer, loadAll, onUnauthorized, sendSocket, stopLocalCall]);

  useEffect(() => () => {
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
    if (!window.confirm(`Delete group “${group.name}” and its voice messages?`)) return;
    if (callGroupIdRef.current === group.id) leaveCall();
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
      setGroups((prev) => prev.map((g) => (g.id === group.id ? group : g)));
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
      setGroups((prev) => prev.map((g) => (g.id === group.id ? group : g)));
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
      setGroups((prev) => prev.map((g) => (g.id === group.id ? group : g)));
    }
  }

  // ---- Voice messages --------------------------------------------------------

  async function startRecording() {
    if (!selected || recordingMs !== null || sendingVoice) return;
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
    const groupId = selectedIdRef.current;
    if (!groupId || !chunks.length || durationMs < 300) return;
    setSendingVoice(true);
    try {
      const blob = new Blob(chunks, { type: mimeType || 'audio/webm' });
      const audioBase64 = await blobToBase64(blob);
      const { ok, body } = await request(
        `/api/admin/device-groups/${encodeURIComponent(groupId)}/voice-messages`,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            mimeType: (mimeType || 'audio/webm').split(';')[0],
            durationMs: Math.min(durationMs, MAX_RECORD_MS),
            audioBase64,
            replyToId: replyTo?.id || null,
          }),
        },
      );
      if (ok) {
        const message = body.message as VoiceMessage;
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

  async function loadAudio(message: VoiceMessage) {
    if (audioUrls[message.id]) return;
    try {
      const res = await fetch(
        `/api/admin/device-groups/${encodeURIComponent(message.groupId)}/voice-messages/${encodeURIComponent(message.id)}`,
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

  async function handleDeleteMessage(message: VoiceMessage) {
    if (!window.confirm('Delete this voice message?')) return;
    const { ok } = await request(
      `/api/admin/device-groups/${encodeURIComponent(message.groupId)}/voice-messages/${encodeURIComponent(message.id)}`,
      { method: 'DELETE' },
    );
    if (ok) setMessages((prev) => prev.filter((m) => m.id !== message.id));
  }

  const nonMembers = selected
    ? devices.filter((d) => !selected.memberDeviceIds.includes(d.id))
    : [];
  const inCall = Boolean(selected && callGroupId === selected.id);
  const callActive = Boolean(selected?.call?.active);
  const visibleParticipants = inCall
    ? participants
    : (selected?.call?.participants || []);
  const messageById = new Map(messages.map((m) => [m.id, m]));

  const btn = 'inline-flex min-h-[44px] items-center justify-center gap-1.5 rounded-xl px-3 py-2 text-sm font-semibold transition-colors disabled:cursor-not-allowed disabled:opacity-50';
  const input = 'min-h-[44px] w-full rounded-xl border border-slate-200 bg-slate-50 px-3 py-2 text-sm text-slate-900 outline-none focus:border-emerald-500 focus:ring-2 focus:ring-emerald-500/20 dark:border-slate-700 dark:bg-[#090D16] dark:text-slate-100';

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
              Group live voice calls and voice messages for panel devices.
              Voice messages keep 30 days, max 2 minutes each.
            </p>
          </div>
        </div>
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

      {/* Create group */}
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

      {/* Group picker */}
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
              {group.call?.active && (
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
          {/* Rename / delete */}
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

          {/* Members */}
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

          {/* Live call */}
          <div className="rounded-2xl border border-slate-200 p-3.5 dark:border-slate-700">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h3 className="text-sm font-bold text-slate-900 dark:text-slate-100">
                Live voice call
                {(inCall || callActive) && (
                  <span className="ml-2 inline-flex items-center gap-1 text-xs font-bold text-red-600 dark:text-red-400">
                    <span className="h-2 w-2 animate-pulse rounded-full bg-red-500" />
                    {visibleParticipants.length} in call
                  </span>
                )}
              </h3>
              {!inCall ? (
                <button
                  type="button"
                  onClick={() => void joinCall(selected)}
                  disabled={joining || Boolean(callGroupId) || !socketReady}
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
            {callGroupId && !inCall && (
              <p className="mt-2 text-xs text-slate-500 dark:text-slate-400">
                You are in a call in another group. Leave it before joining this one.
              </p>
            )}
            {visibleParticipants.length > 0 ? (
              <ul className="mt-3 space-y-1.5">
                {visibleParticipants.map((participant) => (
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
                No live call. Start one — group devices can join from the panel.
              </p>
            )}
          </div>

          {/* Voice messages */}
          <div>
            <h3 className="mb-2 text-sm font-bold text-slate-900 dark:text-slate-100">
              Voice messages
            </h3>
            {messages.length === 0 ? (
              <p className="mb-3 text-sm text-slate-500 dark:text-slate-400">
                No voice messages yet. Record one below — offline members can
                play and reply later.
              </p>
            ) : (
              <ul className="mb-3 space-y-2">
                {messages.map((message) => {
                  const replyTarget = message.replyToId
                    ? messageById.get(message.replyToId) : null;
                  return (
                    <li
                      key={message.id}
                      className="rounded-xl border border-slate-200 px-3 py-2.5 dark:border-slate-700"
                    >
                      <div className="flex flex-wrap items-baseline gap-x-2 gap-y-0.5">
                        <span className="text-sm font-semibold text-slate-800 dark:text-slate-100">
                          {message.senderName}
                        </span>
                        <span className="text-xs text-slate-400">
                          {formatWhen(message.createdAt)} · {formatDuration(message.durationMs)}
                        </span>
                      </div>
                      {message.replyToId && (
                        <p className="mt-0.5 text-xs text-slate-400">
                          Reply to {replyTarget ? replyTarget.senderName : 'an earlier message'}
                        </p>
                      )}
                      <div className="mt-2 flex flex-wrap items-center gap-2">
                        {audioUrls[message.id] ? (
                          // eslint-disable-next-line jsx-a11y/media-has-caption
                          <audio
                            controls
                            autoPlay
                            src={audioUrls[message.id]}
                            className="h-10 min-w-0 flex-1"
                          />
                        ) : (
                          <button
                            type="button"
                            onClick={() => void loadAudio(message)}
                            className={`${btn} border border-slate-200 bg-slate-50 text-slate-700 hover:bg-slate-100 dark:border-slate-700 dark:bg-[#090D16] dark:text-slate-200`}
                          >
                            Play ({formatDuration(message.durationMs)})
                          </button>
                        )}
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
                          aria-label="Delete voice message"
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
                  Replying to {replyTo.senderName} ({formatDuration(replyTo.durationMs)})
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

            {recordingMs === null ? (
              <button
                type="button"
                onClick={() => void startRecording()}
                disabled={sendingVoice}
                className={`${btn} w-full bg-emerald-700 text-white hover:bg-emerald-800 sm:w-auto`}
              >
                <Mic className="h-4 w-4" />
                {sendingVoice ? 'Sending…' : replyTo ? 'Record reply' : 'Record voice message'}
              </button>
            ) : (
              <div className="flex flex-wrap items-center gap-2">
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
        </div>
      )}
    </section>
  );
}
