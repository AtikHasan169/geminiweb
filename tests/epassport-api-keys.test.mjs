// Per-device e-Passport API keys: attached to existing device records
// (same device ids), hashed at rest, shown once, revocable, usage
// tracked. Owner EPASSPORT_API_KEY / device-token paths unchanged.
import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  createDeviceService, hashEpassportApiKey, isEpassportApiKeyCandidate,
} from '../src/devices.mjs';

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');

class FakeCollection {
  constructor() { this.docs = new Map(); }
  matches(doc, q) {
    return Object.entries(q).every(([k, v]) => doc[k] === v);
  }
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
  async insertOne(doc) {
    if (this.docs.has(doc._id)) throw new Error('duplicate _id');
    this.docs.set(doc._id, structuredClone(doc));
    return { insertedId: doc._id };
  }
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

function makeService() {
  const collection = new FakeCollection();
  let nowMs = Date.parse('2026-12-24T00:00:00.000Z');
  const service = createDeviceService({
    collection, env: {}, secret: 'test-secret', now: () => nowMs,
  });
  return { collection, service, advance(ms) { nowMs += ms; } };
}

test('create attaches key to existing device id, stores only hash, shown once', async () => {
  const { collection, service } = makeService();
  const created = await service.adminCreate({ name: 'GD project', expiresAt: null });
  const deviceId = created.payload.device.id;
  assert.equal(created.payload.device.epassportApiKey.configured, false);

  const made = await service.adminCreateEpassportApiKey(deviceId);
  assert.equal(made.status, 200);
  const apiKey = made.payload.apiKey;
  assert.match(apiKey, /^gw_ep_[A-Za-z0-9_-]{43}$/);
  assert.equal(isEpassportApiKeyCandidate(apiKey), true);
  assert.equal(made.payload.device.id, deviceId, 'same existing device id');
  assert.equal(made.payload.device.epassportApiKey.configured, true);
  assert.equal(made.payload.device.epassportApiKey.last4, apiKey.slice(-4));
  assert.equal(made.payload.device.epassportApiKey.usageCount, 0);

  const stored = [...collection.docs.values()];
  assert.equal(stored.length, 1, 'no separate identity record');
  assert.ok(!JSON.stringify(stored).includes(apiKey), 'plaintext never stored');
  assert.equal(stored[0].epassportApiKeyHash, hashEpassportApiKey(apiKey));
  assert.equal(
    stored[0].epassportApiKeyHash,
    crypto.createHash('sha256').update(apiKey, 'utf8').digest('hex'),
  );

  const list = await service.adminListEpassportApiKeys();
  assert.equal(list.status, 200);
  assert.equal(list.payload.apiKeys.length, 1);
  assert.equal(list.payload.apiKeys[0].deviceId, deviceId);
  assert.equal(list.payload.apiKeys[0].configured, true);
  assert.ok(!JSON.stringify(list.payload).includes(apiKey));
  assert.ok(!JSON.stringify(list.payload).includes('epassportApiKeyHash'));

  const devices = await service.adminList();
  assert.ok(!JSON.stringify(devices.payload).includes(apiKey));
});

test('validate records usage count + last used; wrong/revoked/off keys fail', async () => {
  const { service, advance } = makeService();
  const created = await service.adminCreate({ name: 'Tablet', expiresAt: null });
  const deviceId = created.payload.device.id;
  const { payload } = await service.adminCreateEpassportApiKey(deviceId);
  const apiKey = payload.apiKey;

  assert.deepEqual(await service.validateEpassportApiKey('gw_ep_wrongwrongwrongwrongwrongwrongwrong'),
    { ok: false, code: 'api_key_invalid' });
  assert.deepEqual(await service.validateEpassportApiKey('not-a-key'),
    { ok: false, code: 'api_key_invalid' });

  advance(60_000);
  const first = await service.validateEpassportApiKey(apiKey);
  assert.equal(first.ok, true);
  assert.equal(first.device.id, deviceId);
  assert.equal(first.usageCount, 1);
  assert.equal(first.lastUsedAt, '2026-12-24T00:01:00.000Z');
  const second = await service.validateEpassportApiKey(apiKey);
  assert.equal(second.usageCount, 2);

  const list = await service.adminListEpassportApiKeys();
  assert.equal(list.payload.apiKeys[0].usageCount, 2);
  assert.equal(list.payload.apiKeys[0].lastUsedAt, '2026-12-24T00:01:00.000Z');

  // Device off: its API key stops working too.
  await service.adminPatch(deviceId, { status: 'off' });
  assert.deepEqual(await service.validateEpassportApiKey(apiKey),
    { ok: false, code: 'device_off' });
  await service.adminPatch(deviceId, { status: 'active' });
  assert.equal((await service.validateEpassportApiKey(apiKey)).ok, true);

  // Revoke: hash cleared, key dead, usage reset in list.
  const revoked = await service.adminRevokeEpassportApiKey(deviceId);
  assert.equal(revoked.status, 200);
  assert.equal(revoked.payload.device.epassportApiKey.configured, false);
  assert.deepEqual(await service.validateEpassportApiKey(apiKey),
    { ok: false, code: 'api_key_invalid' });

  // Regenerate after revoke issues a fresh, different key.
  const remade = await service.adminCreateEpassportApiKey(deviceId);
  assert.notEqual(remade.payload.apiKey, apiKey);
  assert.equal((await service.validateEpassportApiKey(remade.payload.apiKey)).ok, true);
  assert.deepEqual(await service.validateEpassportApiKey(apiKey),
    { ok: false, code: 'api_key_invalid' });

  assert.equal((await service.adminCreateEpassportApiKey('missing')).status, 404);
  assert.equal((await service.adminRevokeEpassportApiKey('missing')).status, 404);
});

test('server + Admin UI wiring keeps owner key and device token paths', () => {
  const server = fs.readFileSync(path.join(ROOT, 'server.mjs'), 'utf8');
  assert.match(server, /hasEpassportApiKey\(req\)/, 'owner env key unchanged');
  assert.match(server, /deviceValidateEpassportApiKey\(candidate\)/);
  assert.match(server, /epassport-api-key:device:/);
  assert.match(server, /\/api\/admin\/epassport\/api-keys/);
  assert.match(server, /epassport-api-key/);
  assert.match(server, /deviceValidateToken\(deviceToken\)/, 'bookmarklet token unchanged');
  const card = fs.readFileSync(
    path.join(ROOT, 'ui/src/components/DevicesAdminCard.tsx'), 'utf8');
  assert.match(card, /Create e-Passport API key/);
  assert.match(card, /Revoke e-Passport API key/);
  assert.match(card, /epassport-api-key/);
});
