// Family Card PMT calculation/display tests. Synthetic shape only.
import test from 'node:test';
import assert from 'node:assert/strict';
import {
  calculateFamilyPmtScore,
  familyPmtBreakdown,
  familyPmtDisplayRows,
} from '../src/family-card-pmt.mjs';
import { createFamilyCardRegistryService } from '../src/family-card-registry.mjs';
import { encryptJsonBlob } from '../src/mongo.mjs';

function sampleFamily() {
  return {
    head: {
      age: 61,
      education_status_id: 190,
      no_of_room_name: '২',
      no_of_room: 502,
      pmt_kitchen: 297,
      pmt_dining: 292,
      pmt_land: 405,
      pmt_ownership: 572,
      pmt_occupation: 402,
      pmt_lpg: 590,
      pmt_diesel: 596,
      pmt_remittance: 276,
      pmt_water: 399,
      pmt_latrine: 386,
      pmt_electricity: 568,
      pmt_fuel: 550,
      pmt_assets: [435, 559, 563, 561, 591, 592],
      pmt_assets_explicit: true,
      pmt_floor: 537,
      pmt_wall: 338,
      pmt_roof: 396,
    },
    family_members: [
      { relation: 'Husband', relationship_id: 159, age: 55, education_status_id: 190 },
      { relation: 'Son', relationship_id: 160, age: 17, education_status_id: 90 },
    ],
    form_defaults: {
      total_members: 3,
      children_under_18: 1,
      area_type_id: 1,
      is_ethnic: 0,
      pmt: {
        22: 402, 25: 405, 29: 276, 30: 338, 33: 292, 36: 297,
        40: 399, 41: 386, 47: [435, 559, 563, 561, 591, 592],
        393: 396, 500: 502, 536: 537, 548: 550, 567: 568,
        571: 572, 579: 590, 595: 596,
      },
    },
  };
}

test('PMT score calculates from saved answers when score is null shape', () => {
  assert.equal(calculateFamilyPmtScore(sampleFamily()), 826);
  const rows = familyPmtDisplayRows(sampleFamily());
  assert.equal(rows.length, 24);
  const room = rows.find((row) => row.qid === 500);
  assert.equal(room.question, 'খানায় মোট রুম/কক্ষ সংখ্যা');
  assert.equal(room.answer, '২');
  assert.equal(room.score, 0);
  assert.match(rows.find((row) => row.qid === 47).answer, /মোবাইল ফোন/);
  assert.equal(rows.find((row) => row.qid === 536).answer,
    'ঢালাই (সিমেন্ট/কংক্রিট/ইট /পোড়ামাটি)');
  // Per-question scores sum exactly to the raw option total.
  const breakdown = familyPmtBreakdown(sampleFamily());
  assert.equal(rows.reduce((sum, row) => sum + row.score, 0),
    breakdown.raw_option_total);
});

test('PMT breakdown sample 826 sums exact with rounding', () => {
  const b = familyPmtBreakdown(sampleFamily());
  assert.equal(b.source, 'calculated');
  assert.equal(b.complete, true);
  assert.equal(b.base, 871);
  assert.equal(b.household_size, 3);
  assert.equal(b.rooms, 2);
  assert.equal(b.deduction, 10.5);
  assert.equal(b.unrounded, 871 + b.raw_option_total - 10.5);
  assert.equal(b.rounded, 826);
  assert.equal(b.calculated_score, 826);
  assert.equal(b.score, 826);
  assert.equal(b.server_score, null);
  assert.deepEqual(b.missing, []);
});

test('PMT breakdown server score preserved, exact check flagged', () => {
  const exact = familyPmtBreakdown(sampleFamily(), 826);
  assert.equal(exact.source, 'server');
  assert.equal(exact.score, 826);
  assert.equal(exact.server_score, 826);
  assert.equal(exact.calculated_matches_server, true);
  const different = familyPmtBreakdown(sampleFamily(), 812);
  assert.equal(different.source, 'server');
  assert.equal(different.score, 812);
  assert.equal(different.calculated_score, 826);
  assert.equal(different.calculated_matches_server, false);
});

test('incomplete manual PMT answers are not guessed', () => {
  const family = sampleFamily();
  delete family.head.pmt_floor;
  delete family.form_defaults.pmt[536];
  assert.equal(calculateFamilyPmtScore(family), null);
  assert.equal(familyPmtDisplayRows(family).some((row) => row.qid === 536), false);
  const b = familyPmtBreakdown(family);
  assert.equal(b.source, 'incomplete');
  assert.equal(b.complete, false);
  assert.equal(b.score, null);
  assert.equal(b.raw_option_total, null);
  assert.equal(b.deduction, null);
  assert.equal(b.unrounded, null);
  assert.deepEqual(b.missing.map((m) => m.qid), [536]);
  assert.match(b.missing[0].question, /মেঝে/);
});

class FakeCollection {
  constructor() { this.docs = new Map(); }
  async createIndex() { return 'idx'; }
  async countDocuments() { return this.docs.size; }
  async findOne(query) {
    for (const doc of this.docs.values()) {
      if (Object.entries(query).every(([k, v]) => doc[k] === v
        || (v && Array.isArray(v.$in)
          && Array.isArray(doc[k]) && doc[k].some((x) => v.$in.includes(x))))) {
        return structuredClone(doc);
      }
    }
    return null;
  }
  find() {
    let rows = [...this.docs.values()];
    const cursor = {
      sort() { return cursor; },
      skip(n) { rows = rows.slice(n); return cursor; },
      limit(n) { rows = rows.slice(0, n); return cursor; },
      async toArray() { return structuredClone(rows); },
    };
    return cursor;
  }
  async updateOne(query, update, options = {}) {
    for (const doc of this.docs.values()) {
      if (doc._id === query._id) {
        Object.assign(doc, structuredClone(update.$set || {}));
        return { matchedCount: 1, upsertedCount: 0 };
      }
    }
    if (!options.upsert) return { matchedCount: 0, upsertedCount: 0 };
    const doc = { ...structuredClone(query),
      ...structuredClone(update.$setOnInsert || {}),
      ...structuredClone(update.$set || {}) };
    this.docs.set(doc._id, doc);
    return { matchedCount: 0, upsertedCount: 1, upsertedId: doc._id };
  }
}

test('registry calculates missing score, preserves provided score, returns PMT rows', async () => {
  const service = createFamilyCardRegistryService({
    collection: new FakeCollection(),
    secret: 'test-pmt-secret',
  });
  const identity = { head_nid: '19651234567890123', head_dob: '1965-01-01' };
  const actor = { type: 'device', id: 'device-pmt-test' };
  await service.save({
    ...identity,
    status: 'submitted',
    family: sampleFamily(),
    result: { score: null },
  }, actor);
  let list = await service.adminList({});
  assert.equal(list.payload.families[0].helping.pmt_score, 826);
  let profile = await service.adminGet(list.payload.families[0].id);
  assert.equal(profile.payload.profile.pmt_score, 826);
  assert.equal(profile.payload.profile.pmt_breakdown.source, 'calculated');
  assert.equal(profile.payload.profile.pmt_breakdown.base, 871);
  assert.equal(profile.payload.profile.pmt_breakdown.rounded, 826);
  assert.equal(profile.payload.profile.pmt_rows.length, 24);
  assert.equal(profile.payload.profile.pmt_rows
    .find((row) => row.qid === 500).answer, '২');
  assert.equal(profile.payload.profile.pmt_rows
    .reduce((sum, row) => sum + row.score, 0),
  profile.payload.profile.pmt_breakdown.raw_option_total);

  await service.save({
    ...identity,
    status: 'submitted',
    family: sampleFamily(),
    result: { score: 812 },
  }, actor);
  list = await service.adminList({});
  assert.equal(list.payload.families[0].helping.pmt_score, 812);
  profile = await service.adminGet(list.payload.families[0].id);
  assert.equal(profile.payload.profile.pmt_score, 812);
  assert.equal(profile.payload.profile.pmt_breakdown.source, 'server');
  assert.equal(profile.payload.profile.pmt_breakdown.server_score, 812);
  assert.equal(profile.payload.profile.pmt_breakdown.calculated_score, 826);
  assert.equal(
    profile.payload.profile.pmt_breakdown.calculated_matches_server, false);
});

test('PMT calculation accepts real panel payload shape variants', () => {
  const panelShape = sampleFamily();
  panelShape.head.dob = '15-03[Mar]-1965';
  delete panelShape.head.age;
  panelShape.head.no_of_room = '';
  panelShape.head.no_of_room_name = '২';
  panelShape.head.pmt_floor = '537';
  panelShape.head.pmt_wall = { id: '338' };
  panelShape.head.pmt_roof = [396];
  panelShape.family_members[0].dob = '20-08[Aug]-1971';
  delete panelShape.family_members[0].age;
  panelShape.family_members[1].dob = '13/08/2009';
  delete panelShape.family_members[1].age;
  delete panelShape.form_defaults.children_under_18;
  delete panelShape.form_defaults.pmt[500];
  assert.equal(calculateFamilyPmtScore(panelShape), 826);

  const aliasShape = sampleFamily();
  aliasShape.members = [
    { relation: 'Self', relationship_id: 260, age: 61 },
    ...aliasShape.family_members,
  ];
  delete aliasShape.family_members;
  aliasShape.formDefaults = aliasShape.form_defaults;
  delete aliasShape.form_defaults;
  delete aliasShape.head.pmt_floor;
  delete aliasShape.head.pmt_wall;
  delete aliasShape.head.pmt_roof;
  delete aliasShape.formDefaults.pmt[536];
  delete aliasShape.formDefaults.pmt[30];
  delete aliasShape.formDefaults.pmt[393];
  aliasShape.head.home_combo = '3';
  aliasShape.head.education_status_id = '190';
  aliasShape.members[1].education_status_id = { id: 190 };
  aliasShape.head.pmt_occupation = { value_id: '402' };
  assert.equal(calculateFamilyPmtScore(aliasShape), 826);
  assert.equal(familyPmtBreakdown(aliasShape).household_size, 3);

  const pulledShape = sampleFamily();
  delete pulledShape.head.pmt_floor;
  delete pulledShape.head.pmt_wall;
  delete pulledShape.head.pmt_roof;
  delete pulledShape.head.no_of_room;
  delete pulledShape.head.no_of_room_name;
  delete pulledShape.form_defaults.pmt;
  pulledShape.application_pmt = [
    { variable_id: '536', sub_variables: [{ sub_variable_id: '537' }] },
    { question_id: 30, answers: [{ option_id: 338 }] },
    { pmt_variable_id: 393, selected_options: [{ value_id: 396 }] },
    { id: 500, value: { id: 502 } },
  ];
  assert.equal(calculateFamilyPmtScore(pulledShape), 826);
});

test('list backfills stale null PMT label once and names incomplete missing', async () => {
  const collection = new FakeCollection();
  const service = createFamilyCardRegistryService({
    collection, secret: 'test-pmt-secret',
  });
  const actor = { type: 'device', id: 'device-pmt-backfill' };
  await service.save({
    head_nid: '19651234567890123', head_dob: '1965-01-01',
    status: 'autofill', family: sampleFamily(), result: { score: null },
  }, actor);
  const doc = [...collection.docs.values()][0];
  doc.labelBlob = encryptJsonBlob({
    head_nid: '19651234567890123', ids_checked: true,
    pmt_score_checked: true,
    helping: { member_count: 3, pmt_score: null },
    submitted_by: { device_assigned_name: 'KeepMe' },
  }, 'test-pmt-secret');
  let blobReads = 0;
  const originalUpdateOne = collection.updateOne.bind(collection);
  collection.updateOne = async (query, update, options) => {
    if (update?.$set?.labelBlob) blobReads += 1;
    return originalUpdateOne(query, update, options);
  };
  let list = await service.adminList({});
  assert.equal(list.payload.families[0].helping.pmt_score, 826);
  assert.equal(list.payload.families[0].helping.pmt_source, 'calculated');
  assert.deepEqual(list.payload.families[0].helping.pmt_missing, []);
  assert.ok(list.payload.families[0].submitted_by);
  assert.equal(blobReads, 1);
  list = await service.adminList({});
  assert.equal(list.payload.families[0].helping.pmt_score, 826);
  assert.equal(blobReads, 1, 'healed label is not backfilled again');

  const incomplete = sampleFamily();
  delete incomplete.head.pmt_floor;
  delete incomplete.form_defaults.pmt[536];
  await service.save({
    head_nid: '19701234567890123', head_dob: '1970-01-01',
    status: 'submitted', family: incomplete, result: { score: null },
  }, actor);
  list = await service.adminList({});
  const row = list.payload.families.find(
    (f) => f.head_nid === '19701234567890123');
  assert.equal(row.helping.pmt_score, null);
  assert.equal(row.helping.pmt_source, 'incomplete');
  assert.deepEqual(row.helping.pmt_missing.map((m) => m.qid), [536]);
  const profile = await service.adminGet(row.id);
  assert.equal(profile.payload.profile.pmt_score, null);
  assert.deepEqual(
    profile.payload.profile.pmt_breakdown.missing.map((m) => m.qid), [536]);
});

test('list PMT backfill is bounded per load, remainder exact pending', async () => {
  const collection = new FakeCollection();
  const service = createFamilyCardRegistryService({
    collection, secret: 'test-pmt-secret',
  });
  const actor = { type: 'device', id: 'device-pmt-bound' };
  for (let i = 0; i < 25; i += 1) {
    const nid = `19651234567890${String(100 + i)}`;
    await service.save({
      head_nid: nid, head_dob: '1965-01-01', status: 'autofill',
      family: sampleFamily(), result: { score: null },
    }, actor);
    const doc = [...collection.docs.values()]
      .find((d) => d.labelBlob && d._id.includes('fcfam_')
        && !d._stalePmtTest);
    doc._stalePmtTest = true;
    doc.labelBlob = encryptJsonBlob({
      head_nid: nid, ids_checked: true, pmt_score_checked: true,
      helping: { member_count: 3, pmt_score: null },
    }, 'test-pmt-secret');
  }
  let list = await service.adminList({ limit: 25 });
  assert.equal(list.payload.families.filter(
    (f) => f.helping.pmt_score === 826).length, 20);
  const pending = list.payload.families.filter(
    (f) => f.helping.pmt_score === null);
  assert.equal(pending.length, 5);
  assert.match(pending[0].helping.pmt_missing[0].question, /Refresh/);
  list = await service.adminList({ limit: 25 });
  assert.equal(list.payload.families.filter(
    (f) => f.helping.pmt_score === 826).length, 25);
});

test('spouse education Bangla relation + alias/corrections; server score spouse-only missing suppressed in label', async () => {
  const bangla = sampleFamily();
  bangla.family_members[0] = { relation: 'স্বামী', age: 55, education_id: 190 };
  assert.equal(calculateFamilyPmtScore(bangla), 826);
  const corr = sampleFamily();
  delete corr.family_members[0].education_status_id;
  corr.family_members[0].nid = '19711234567890123';
  corr.family_members[0].dob = '1971-08-20';
  corr.corrections = { members: {
    '19711234567890123|1971-08-20': { education_status_id: 190 } } };
  assert.equal(calculateFamilyPmtScore(corr), 826);
  // Server score + spouse education truly absent: breakdown keeps
  // exact missing, list label suppresses incomplete warning.
  const collection = new FakeCollection();
  const service = createFamilyCardRegistryService({
    collection, secret: 'test-pmt-secret' });
  const fam = sampleFamily();
  delete fam.family_members[0].education_status_id;
  await service.save({
    head_nid: '19651234567890123', head_dob: '1965-01-01',
    status: 'submitted', family: fam, result: { score: 832 },
  }, { type: 'device', id: 'device-pmt-server' });
  const list = await service.adminList({});
  assert.equal(list.payload.families[0].helping.pmt_score, 832);
  assert.equal(list.payload.families[0].helping.pmt_source, 'server');
  assert.deepEqual(list.payload.families[0].helping.pmt_missing, []);
  const profile = await service.adminGet(list.payload.families[0].id);
  assert.equal(profile.payload.profile.pmt_breakdown.source, 'server');
  assert.deepEqual(
    profile.payload.profile.pmt_breakdown.missing.map((m) => m.qid), [18]);
});
