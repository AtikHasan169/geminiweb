// Chat attachment + location messages: encrypted at rest,
// allowlist/magic-byte validation, membership-checked download
// (removal revokes), DM/Public privacy, retention/prune/delete,
// socket events, and HTTP route wiring.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  GROUP_LIMITS,
  createDeviceGroupService,
  sanitizeAttachmentFileName,
  validateAttachmentBody,
  validateLocationBody,
} from '../src/device-groups.mjs';

class FakeCollection {
  constructor() { this.docs = new Map(); }
  matches(doc, q) { return Object.entries(q).every(([k, v]) => doc[k] === v); }
  async findOne(q) {
    for (const doc of this.docs.values()) {
      if (this.matches(doc, q)) return structuredClone(doc);
    }
    return null;
  }
  find(q = {}) {
    const rows = [...this.docs.values()].filter((d) => this.matches(d, q));
    return { toArray: async () => structuredClone(rows) };
  }
  async insertOne(doc) { this.docs.set(doc._id, structuredClone(doc)); return { insertedId: doc._id }; }
  async updateOne(q, update) {
    for (const doc of this.docs.values()) {
      if (this.matches(doc, q)) {
        Object.assign(doc, structuredClone(update.$set || {}));
        return { matchedCount: 1, modifiedCount: 1 };
      }
    }
    return { matchedCount: 0, modifiedCount: 0 };
  }
  async deleteOne(q) {
    for (const doc of [...this.docs.values()]) {
      if (this.matches(doc, q)) {
        this.docs.delete(doc._id);
        return { deletedCount: 1 };
      }
    }
    return { deletedCount: 0 };
  }
}

const ADMIN = { kind: 'admin' };
const as = (id) => ({ kind: 'device', deviceId: id });
const tick = (ms = 30) => new Promise((r) => setTimeout(r, ms));

const PNG = Buffer.concat([
  Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
  Buffer.from('fake-png-payload'),
]);
const pngBody = (patch = {}) => ({
  kind: 'attachment',
  fileName: 'photo.png',
  mimeType: 'image/png',
  size: PNG.length,
  dataBase64: PNG.toString('base64'),
  ...patch,
});
const LOCATION = {
  kind: 'location',
  latitude: 23.8103,
  longitude: 90.4125,
  accuracy: 12.5,
  capturedAt: new Date().toISOString(),
  label: 'Dhaka office',
};

function makeWorld(env = { SESSION_SECRET: 'attach-test-secret' }) {
  const collections = {
    device_groups: new FakeCollection(),
    device_voice_messages: new FakeCollection(),
    bookmarklet_devices: new FakeCollection(),
  };
  const events = [];
  const service = createDeviceGroupService({
    collections,
    env,
    onEvent: (evt) => events.push(evt),
  });
  const seed = (id, name, patch = {}) => collections.bookmarklet_devices.insertOne({
    _id: id, name, status: 'active', expiresAt: null,
    lastSeenAt: new Date().toISOString(), ...patch,
  });
  return { collections, service, events, seed };
}

test('group attachment + location: encrypted, metadata view, download, revoke, delete', async () => {
  const { service, collections, seed, events } = makeWorld();
  await seed('dev-a', 'A'); await seed('dev-b', 'B'); await seed('dev-c', 'C');
  const { payload } = await service.adminCreateGroup({
    name: 'Team', memberDeviceIds: ['dev-a', 'dev-b'],
  });
  const ref = { type: 'group', id: payload.group.id };

  const sent = await service.createMessage(ref, as('dev-a'),
    pngBody({ caption: 'secret caption' }));
  assert.equal(sent.status, 200);
  const msg = sent.payload.message;
  assert.equal(msg.kind, 'attachment');
  assert.deepEqual(msg.attachment, {
    fileName: 'photo.png', mimeType: 'image/png',
    size: PNG.length, sizeBytes: PNG.length, caption: 'secret caption',
  });
  assert.equal(msg.caption, 'secret caption');
  assert.equal(msg.mimeType, 'image/png');
  assert.equal(msg.sizeBytes, PNG.length);
  assert.equal(msg.text, null);
  // No file bytes anywhere in the view / socket payload.
  const viewJson = JSON.stringify(msg);
  assert.ok(!viewJson.includes(PNG.toString('base64')));
  assert.ok(!viewJson.includes('attachmentBlob'));
  const created = events.find((e) => e.kind === 'chat_message_created');
  assert.equal(created.message.kind, 'attachment');
  assert.ok(!JSON.stringify(created).includes(PNG.toString('base64')));

  // Encrypted at rest: no name/caption/bytes plaintext, no plain fields.
  const stored = [...collections.device_voice_messages.docs.values()]
    .find((d) => d._id === msg.id);
  const storedJson = JSON.stringify(stored);
  assert.ok(!storedJson.includes('photo.png'));
  assert.ok(!storedJson.includes('secret caption'));
  assert.ok(!storedJson.includes(PNG.toString('base64')));
  assert.equal(stored.fileName, undefined);
  assert.equal(stored.mimeType, null);
  assert.ok(stored.attachmentBlob && stored.attachmentMetaBlob);

  // Download: member + Admin get exact bytes; non-member gets 404.
  const dl = await service.getMessageAttachment(ref, msg.id, as('dev-b'));
  assert.equal(dl.status, 200);
  assert.deepEqual(dl.data, PNG);
  assert.equal(dl.fileName, 'photo.png');
  assert.equal(dl.mimeType, 'image/png');
  assert.equal((await service.getMessageAttachment(ref, msg.id, ADMIN)).status, 200);
  assert.equal((await service.getMessageAttachment(ref, msg.id, as('dev-c'))).status, 404);
  // Audio endpoint does not serve attachments and vice versa.
  assert.equal((await service.getMessageAudio(ref, msg.id, as('dev-b'))).status, 404);

  // Location in the same conversation, replying to the attachment.
  const loc = await service.createMessage(ref, as('dev-b'),
    { ...LOCATION, replyToId: msg.id });
  assert.equal(loc.status, 200);
  assert.equal(loc.payload.message.kind, 'location');
  assert.deepEqual(loc.payload.message.location, {
    latitude: 23.8103, longitude: 90.4125, accuracy: 12.5,
    capturedAt: LOCATION.capturedAt, label: 'Dhaka office',
  });
  assert.equal(loc.payload.message.latitude, 23.8103);
  assert.equal(loc.payload.message.label, 'Dhaka office');
  const storedLoc = [...collections.device_voice_messages.docs.values()]
    .find((d) => d._id === loc.payload.message.id);
  assert.ok(!JSON.stringify(storedLoc).includes('23.8103'));
  assert.ok(!JSON.stringify(storedLoc).includes('Dhaka office'));
  assert.ok(storedLoc.locationBlob);
  assert.equal((await service.getMessageAttachment(
    ref, loc.payload.message.id, ADMIN)).status, 404);

  // Unread/read covers the new kinds.
  assert.equal((await service.unreadSummary(as('dev-a'))).payload.total, 1);
  const list = await service.listMessages(ref, as('dev-a'));
  assert.deepEqual(list.payload.messages.map((m) => m.kind),
    ['attachment', 'location']);
  await service.markRead(ref, as('dev-a'), {});
  assert.equal((await service.unreadSummary(as('dev-a'))).payload.total, 0);

  // Removal revokes download + list for the removed member.
  await service.adminRemoveMember(ref.id, 'dev-b');
  assert.equal((await service.getMessageAttachment(ref, msg.id, as('dev-b'))).status, 404);
  assert.equal((await service.listMessages(ref, as('dev-b'))).status, 404);
  assert.equal((await service.getMessageAttachment(ref, msg.id, as('dev-a'))).status, 200);

  // Delete: other device cannot, sender can; event reuses chat kind.
  assert.equal((await service.deleteMessage(ref, loc.payload.message.id,
    as('dev-a'))).status, 403);
  assert.equal((await service.deleteMessage(ref, msg.id, as('dev-a'))).status, 200);
  assert.ok(events.some((e) => e.kind === 'chat_message_deleted'
    && e.messageId === msg.id));
  assert.equal((await service.getMessageAttachment(ref, msg.id, ADMIN)).status, 404);
  assert.equal((await service.deleteMessage(ref, loc.payload.message.id,
    ADMIN)).status, 200);
});

test('DM attachment stays private; Public location needs active device', async () => {
  const { service, collections, seed, events } = makeWorld();
  await seed('dev-a', 'A'); await seed('dev-b', 'B');
  await seed('dev-off', 'Off', { status: 'off' });

  const sent = await service.createMessage({ type: 'dm', peer: 'dev-b' },
    as('dev-a'), pngBody());
  assert.equal(sent.status, 200);
  const convId = sent.payload.message.conversationId;
  const evt = events.find((e) => e.kind === 'chat_message_created');
  assert.equal(evt.notifyAdmin, false);
  // Party downloads; Admin (non-party) and the wrong DM get 404.
  assert.equal((await service.getMessageAttachment(
    { type: 'dm', peer: 'dev-a' }, sent.payload.message.id, as('dev-b'))).status, 200);
  assert.equal((await service.getMessageAttachment(
    { type: 'dm', conversationId: convId }, sent.payload.message.id, ADMIN)).status, 404);
  assert.equal((await service.getMessageAttachment(
    { type: 'dm', peer: 'admin' }, sent.payload.message.id, as('dev-a'))).status, 404);
  // Admin DM attachment works for its two parties.
  const fromAdmin = await service.createMessage({ type: 'dm', peer: 'dev-a' },
    ADMIN, { ...LOCATION });
  assert.equal(fromAdmin.status, 200);
  const aDm = await service.listMessages({ type: 'dm', peer: 'admin' }, as('dev-a'));
  assert.equal(aDm.payload.messages[0].kind, 'location');

  // Public: active posts/downloads; off device is refused, and a
  // device turned off after posting loses download access.
  const pub = await service.createMessage({ type: 'public' }, as('dev-a'), pngBody());
  assert.equal(pub.status, 200);
  assert.equal((await service.createMessage({ type: 'public' }, as('dev-off'),
    { ...LOCATION })).status, 403);
  assert.equal((await service.getMessageAttachment(
    { type: 'public' }, pub.payload.message.id, as('dev-off'))).status, 403);
  assert.equal((await service.getMessageAttachment(
    { type: 'public' }, pub.payload.message.id, as('dev-b'))).status, 200);
  const devB = collections.bookmarklet_devices.docs.get('dev-b');
  devB.status = 'off';
  service.invalidateCache('bookmarklet_devices');
  assert.equal((await service.getMessageAttachment(
    { type: 'public' }, pub.payload.message.id, as('dev-b'))).status, 403);
  const pubLoc = await service.createMessage({ type: 'public' }, ADMIN,
    { ...LOCATION, label: undefined });
  assert.equal(pubLoc.status, 200);
  assert.equal(pubLoc.payload.message.location.label, null);
});

test('attachment validation: allowlist, magic bytes, size, filename sanitize', () => {
  assert.equal(sanitizeAttachmentFileName('../../etc/photo.PNG'), 'photo.png');
  assert.equal(sanitizeAttachmentFileName('C:\\Users\\x\\a"b<c>.pdf'), 'abc.pdf');
  assert.equal(sanitizeAttachmentFileName('...hidden.txt'), 'hidden.txt');
  assert.equal(sanitizeAttachmentFileName('no-extension'), null);
  assert.equal(sanitizeAttachmentFileName(`${'a'.repeat(200)}.png`).length, 120);

  const ole = Buffer.from([0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1, 1, 2]);
  const zip = Buffer.concat([Buffer.from([0x50, 0x4b, 0x03, 0x04]), Buffer.from('zipdata')]);
  const allowed = [
    ['a.jpg', 'image/jpeg', Buffer.from([0xff, 0xd8, 0xff, 0xe0, 1])],
    ['a.jpeg', 'image/jpeg', Buffer.from([0xff, 0xd8, 0xff, 0xe1, 1])],
    ['a.png', 'image/png', PNG],
    ['a.webp', 'image/webp', Buffer.from('RIFF\x04\x00\x00\x00WEBPxx', 'latin1')],
    ['a.gif', 'image/gif', Buffer.from('GIF89a....')],
    ['a.pdf', 'application/pdf', Buffer.from('%PDF-1.7 body')],
    ['a.txt', 'text/plain; charset=utf-8', Buffer.from('hello world')],
    ['a.doc', 'application/msword', ole],
    ['a.xls', 'application/vnd.ms-excel', ole],
    ['a.ppt', 'application/vnd.ms-powerpoint', ole],
    ['a.docx', 'application/vnd.openxmlformats-officedocument.wordprocessingml.document', zip],
    ['a.xlsx', 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet', zip],
    ['a.pptx', 'application/vnd.openxmlformats-officedocument.presentationml.presentation', zip],
    ['a.zip', 'application/zip', zip],
  ];
  for (const [fileName, mimeType, bytes] of allowed) {
    const verdict = validateAttachmentBody({
      fileName, mimeType, size: bytes.length,
      dataBase64: bytes.toString('base64'),
    });
    assert.equal(verdict.error, undefined, fileName);
    assert.equal(verdict.size, bytes.length, fileName);
  }

  const rejected = [
    // Executable / html / svg / script by extension+mime.
    ['evil.exe', 'application/x-msdownload', Buffer.from([0x4d, 0x5a, 1, 2])],
    ['evil.html', 'text/html', Buffer.from('<html></html>')],
    ['evil.svg', 'image/svg+xml', Buffer.from('<svg onload=alert(1)>')],
    ['evil.js', 'text/javascript', Buffer.from('alert(1)')],
    ['evil.sh', 'application/x-sh', Buffer.from('#!/bin/sh\nid')],
    ['evil.png.exe', 'image/png', PNG],
    // Spoofed contents under an allowlisted pair.
    ['evil.png', 'image/png', Buffer.from([0x4d, 0x5a, 0x90, 0x00])],
    ['evil.png', 'image/png', Buffer.from('<svg onload=alert(1)>')],
    ['evil.pdf', 'application/pdf', Buffer.from('<html>not pdf</html>')],
    ['evil.txt', 'text/plain', Buffer.from('<script>alert(1)</script>')],
    ['evil.txt', 'text/plain', Buffer.from('#!/bin/sh\nid')],
    ['evil.zip', 'application/zip', Buffer.from('not a zip')],
    // Mime/extension mismatch.
    ['a.png', 'image/jpeg', PNG],
    ['a.png', 'text/html', PNG],
    ['a.txt', 'application/pdf', Buffer.from('hello')],
  ];
  for (const [fileName, mimeType, bytes] of rejected) {
    const verdict = validateAttachmentBody({
      fileName, mimeType, size: bytes.length,
      dataBase64: bytes.toString('base64'),
    });
    assert.ok(verdict.error, `${fileName} ${mimeType}`);
  }

  // Size mismatch, bad base64, empty, caption cap, >5 MiB.
  assert.ok(validateAttachmentBody(pngBody({ size: PNG.length + 1 })).error);
  assert.ok(validateAttachmentBody(pngBody({ size: 'x' })).error);
  assert.ok(validateAttachmentBody(pngBody({ dataBase64: '!!!' })).error);
  assert.ok(validateAttachmentBody(pngBody({ dataBase64: '' })).error);
  assert.ok(validateAttachmentBody(pngBody({ caption: 'x'.repeat(2001) })).error);
  const big = Buffer.alloc(GROUP_LIMITS.attachmentMaxBytes + 1, 0x61);
  Buffer.from('%PDF-').copy(big);
  assert.ok(validateAttachmentBody({
    fileName: 'big.pdf', mimeType: 'application/pdf', size: big.length,
    dataBase64: big.toString('base64'),
  }).error);
  const atCap = Buffer.alloc(GROUP_LIMITS.attachmentMaxBytes, 0x61);
  Buffer.from('%PDF-').copy(atCap);
  assert.equal(validateAttachmentBody({
    fileName: 'big.pdf', mimeType: 'application/pdf', size: atCap.length,
    dataBase64: atCap.toString('base64'),
  }).error, undefined);
});

test('location validation', () => {
  const now = Date.now();
  const ok = validateLocationBody({ ...LOCATION, capturedAt: now }, now);
  assert.equal(ok.error, undefined);
  assert.equal(ok.capturedAt, new Date(now).toISOString());
  assert.equal(validateLocationBody({
    latitude: 0, longitude: 0, accuracy: 0,
    capturedAt: new Date(now).toISOString(),
  }, now).error, undefined);
  for (const patch of [
    { latitude: 91 }, { latitude: -90.1 }, { latitude: '23.8' },
    { latitude: NaN }, { longitude: 181 }, { longitude: Infinity },
    { accuracy: -1 }, { accuracy: undefined }, { accuracy: 'high' },
    { capturedAt: 'not-a-date' }, { capturedAt: undefined },
    { capturedAt: now + 48 * 3600_000 }, { capturedAt: 0 },
    { label: 'x'.repeat(201) }, { label: 42 },
  ]) {
    assert.ok(validateLocationBody({ ...LOCATION, ...patch }, now).error,
      JSON.stringify(patch));
  }
});

test('retention prune, conversation cap, no-secret refusal', async () => {
  const { service, collections, seed } = makeWorld();
  await seed('dev-a', 'A');
  const { payload } = await service.adminCreateGroup({
    name: 'Team', memberDeviceIds: ['dev-a'],
  });
  const ref = { type: 'group', id: payload.group.id };
  const sent = await service.createMessage(ref, as('dev-a'), pngBody());
  assert.equal(sent.status, 200);

  // Expire it: list prunes it and download 404s.
  const stored = collections.device_voice_messages.docs.get(sent.payload.message.id);
  stored.expiresAt = new Date(Date.now() - 1000).toISOString();
  service.invalidateCache('device_voice_messages');
  await service.flushPersistence();
  assert.equal((await service.getMessageAttachment(
    ref, sent.payload.message.id, as('dev-a'))).status, 404);
  const list = await service.listMessages(ref, as('dev-a'));
  assert.equal(list.payload.messages.length, 0);
  assert.equal(collections.device_voice_messages.docs.size, 0);

  // Cap: 500 seeded + 1 new attachment prunes the oldest.
  const base = Date.now() - 500_000;
  for (let i = 0; i < GROUP_LIMITS.messageMaxPerConversation; i += 1) {
    await collections.device_voice_messages.insertOne({
      _id: `seed-${i}`, kind: 'location', conversationType: 'group',
      conversationId: ref.id, groupId: ref.id, senderKind: 'admin',
      senderDeviceId: null, senderName: 'Admin', readBy: [], playedBy: [],
      createdAt: new Date(base + i * 1000).toISOString(),
      expiresAt: new Date(Date.now() + 86400_000).toISOString(),
    });
  }
  service.invalidateCache('device_voice_messages');
  assert.equal((await service.createMessage(ref, ADMIN, pngBody())).status, 200);
  await service.flushPersistence();
  assert.equal(collections.device_voice_messages.docs.size,
    GROUP_LIMITS.messageMaxPerConversation);
  assert.ok(!collections.device_voice_messages.docs.has('seed-0'));

  // No server secret: refuse rather than store plaintext.
  const bare = makeWorld({});
  await bare.seed('dev-a', 'A');
  const bareGroup = await bare.service.adminCreateGroup({
    name: 'Team', memberDeviceIds: ['dev-a'],
  });
  const bareRef = { type: 'group', id: bareGroup.payload.group.id };
  for (const body of [pngBody(), { ...LOCATION }]) {
    const verdict = await bare.service.createMessage(bareRef, as('dev-a'), body);
    assert.equal(verdict.status, 503);
    assert.equal(verdict.payload.code, 'encryption_unavailable');
  }
  assert.equal(bare.collections.device_voice_messages.docs.size, 0);
});

test('HTTP wiring: attachment route + disposition headers, auth on all prefixes', async () => {
  const root = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
  const serverSource = fs.readFileSync(path.join(root, 'server.mjs'), 'utf8');
  assert.match(serverSource, /seg\[1\] === 'attachment'/);
  assert.match(serverSource, /chatMessageAttachment\(ref, messageId, actor\)/);
  assert.match(serverSource, /'Content-Disposition': `attachment;/);
  assert.match(serverSource, /filename\*=UTF-8''/);
  assert.match(serverSource, /'X-Content-Type-Options': 'nosniff'/);

  const { spawn } = await import('node:child_process');
  const os = await import('node:os');
  const port = 19900 + Math.floor(Math.random() * 90);
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'geminiweb-attach-'));
  const env = { ...process.env };
  for (const key of Object.keys(env)) {
    if (/MONGO/.test(key)) delete env[key];
  }
  const child = spawn(process.execPath, ['server.mjs'], {
    cwd: root,
    env: {
      ...env,
      PORT: String(port),
      APP_PASSWORD: 'app-pass-test',
      ADMIN_PASSWORD: 'admin-pass-test',
      GEMINIWEB_DATA_DIR: dataDir,
      GEMINIWEB_BACKEND_PORT: String(port + 1000),
      GEMINIWEB_DIST_DIR: path.join(dataDir, 'no-dist'),
    },
    stdio: 'ignore',
  });
  const base = `http://127.0.0.1:${port}`;
  try {
    let up = false;
    for (let i = 0; i < 50 && !up; i += 1) {
      try {
        const res = await fetch(`${base}/api/health`);
        up = res.ok;
      } catch { /* not up yet */ }
      if (!up) await tick(100);
    }
    assert.ok(up, 'server came up');
    // Attachment download requires auth on every conversation prefix.
    for (const pathname of [
      '/api/admin/device-groups/g1/messages/m1/attachment',
      '/api/admin/public/messages/m1/attachment',
      '/api/admin/dm/dev-1/messages/m1/attachment',
      '/api/device/groups/g1/messages/m1/attachment',
      '/api/device/public/messages/m1/attachment',
      '/api/device/dm/admin/messages/m1/attachment',
    ]) {
      const res = await fetch(`${base}${pathname}`);
      assert.equal(res.status, 401, pathname);
    }
    const login = await fetch(`${base}/api/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ password: 'admin-pass-test' }),
    });
    assert.equal(login.status, 200);
    const { adminToken } = await login.json();
    const auth = {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${adminToken}`,
    };
    // Existing POST endpoint accepts the new kinds: invalid file is
    // a 400 from validation; a valid one reaches the store (503,
    // no MongoDB in this test) instead of 400/404/405.
    const bad = await fetch(`${base}/api/admin/public/messages`, {
      method: 'POST', headers: auth,
      body: JSON.stringify({
        kind: 'attachment', fileName: 'evil.svg',
        mimeType: 'image/svg+xml', size: 5,
        dataBase64: Buffer.from('<svg>').toString('base64'),
      }),
    });
    assert.equal(bad.status, 400);
    const good = await fetch(`${base}/api/admin/public/messages`, {
      method: 'POST', headers: auth, body: JSON.stringify(pngBody()),
    });
    assert.equal(good.status, 503);
    const loc = await fetch(`${base}/api/admin/public/messages`, {
      method: 'POST', headers: auth, body: JSON.stringify(LOCATION),
    });
    assert.equal(loc.status, 503);
    const dl = await fetch(`${base}/api/admin/public/messages/m1/attachment`, {
      headers: auth,
    });
    assert.equal(dl.status, 503);
  } finally {
    child.kill('SIGKILL');
    fs.rmSync(dataDir, { recursive: true, force: true });
  }
});
