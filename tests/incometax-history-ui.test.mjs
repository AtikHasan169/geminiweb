import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
const card = fs.readFileSync(
  path.join(ROOT, 'ui/src/components/IncometaxAdminCard.tsx'), 'utf8');

test('Saved Verify History is collapsed by default with search first', () => {
  assert.match(card, /const \[historyOpen, setHistoryOpen\] = useState\(false\)/);
  assert.match(card, /aria-expanded=\{historyOpen\}/);
  assert.match(card, /aria-controls="saved-verify-history-list"/);
  const searchAt = card.indexOf('Search name, NID, PIN or mobile');
  const listAt = card.indexOf('id="saved-verify-history-list"');
  assert.ok(searchAt > 0 && listAt > searchAt, 'search renders before the list');
  assert.match(card, /if \(e\.target\.value\.trim\(\)\) setHistoryOpen\(true\)/);
});

test('Saved Verify History shows latest 10 with Show more pagination', () => {
  assert.match(card, /const \[historyVisibleCount, setHistoryVisibleCount\] = useState\(10\)/);
  assert.match(card, /profiles\.slice\(0, historyVisibleCount\)/);
  assert.match(card, /setHistoryVisibleCount\(\(count\) => count \+ 10\)/);
  assert.match(card, /Show more/);
  assert.match(card, /Showing \{Math\.min\(historyVisibleCount, profiles\.length\)\} of \{profiles\.length\}/);
  // A new search restarts from the latest 10 matches.
  assert.match(card, /setProfileQuery\(e\.target\.value\);\s+setHistoryVisibleCount\(10\);/);
});

test('clicking a history row expands profile details, clicking again collapses', () => {
  assert.match(card, /if \(selected && String\(selected\.id\) === id\) \{\s+setSelected\(null\);\s+return;\s+\}/);
  assert.match(card, /aria-expanded=\{selected\?\.id === item\.id\}/);
  // Profile details and raw JSON are preserved.
  assert.match(card, /Saved profile \(raw\)/);
  assert.match(card, /JSON\.stringify\(raw, null, 2\)/);
  assert.match(card, /Download photo/);
});
