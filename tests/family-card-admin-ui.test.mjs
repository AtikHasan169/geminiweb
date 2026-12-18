import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
const card = fs.readFileSync(
  path.join(ROOT, 'ui/src/components/FamilyCardAdminCard.tsx'), 'utf8');

test('saved families fetch times out with exact Refresh status', () => {
  assert.match(card, /const FETCH_TIMEOUT_MS = 15_000/);
  assert.match(card, /new AbortController\(\)/);
  assert.match(card, /Saved families list/);
  assert.match(card, /timed out after/);
  assert.match(card, /Tap Refresh to try again/);
});

test('saved families auth, empty and count states are exact', () => {
  assert.match(card, /requires an Admin login session\. Sign in again, then tap Refresh/);
  assert.match(card, /saved \$\{total === 1 \? 'family' : 'families'\} in MongoDB/);
  assert.match(card, /No saved family in MongoDB yet/);
  assert.match(card, /Saved to MongoDB family checker/);
  assert.match(card, /Manual website submit alone does not save here/);
  assert.match(card, /No saved family matches this search/);
  assert.doesNotMatch(card, /Download ZIP/);
});

test('profile loading is visible and profile scrolls into view', () => {
  assert.match(card, /Loading profile…/);
  assert.match(card, /profileRef\.current\?\.scrollIntoView/);
  assert.match(card, /Applicant photo/);
  assert.match(card, /Signature/);
  assert.match(card, /Download JSON/);
});

test('saved families card is stable: memo, load once, no lock loop', () => {
  assert.match(card, /export const FamilyCardAdminCard = memo\(/);
  assert.match(card, /loadInFlightRef/);
  assert.match(card, /tokenRef\.current/);
  assert.doesNotMatch(card, /onUnauthorized\?\.\(\)/);
  assert.match(card, /refreshing…/);
  assert.match(card, /showing latest/);
});

test('v466 submitted-by both names, dates, helping, search', () => {
  assert.match(card, /Device \(assigned\)/);
  assert.match(card, /Bhata \(server\)/);
  assert.match(card, /bhata_username/);
  assert.match(card, /bhata_user_id/);
  assert.match(card, /bhata_mobile_masked/);
  assert.match(card, /bhata_role/);
  assert.match(card, /First saved/);
  assert.match(card, /Submitted \$\{fmtDate/);
  assert.match(card, /PMT score/);
  assert.match(card, /device, bhata username, user ID, ward, village or date/);
});

test('list row applicant thumbnail visible before profile', () => {
  assert.match(card, /function FamilyThumb/);
  assert.match(card, /\/thumb/);
  assert.match(card, /alt="Applicant photo"/);
  assert.match(card, /<FamilyThumb id=\{family\.id\}/);
  assert.match(card, /No photo/);
});
