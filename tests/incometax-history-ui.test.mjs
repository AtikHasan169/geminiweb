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

test('Admin cap failure display shows stage, timings, proxy and code', () => {
  // Failure branch of the status pill: failed stage + total and
  // per-stage timings + source/proxy/code/time, not just the error.
  assert.match(card, /failed at \$\{status\.cap\.failed_stage \|\| 'unknown'\}/);
  assert.match(card, /last_duration_ms \?\? '—'\}ms total · challenge \$\{status\.cap\.stage_ms\?\.challenge/);
  assert.match(card, /solve \$\{status\.cap\.stage_ms\?\.solve/);
  assert.match(card, /redeem \$\{status\.cap\.stage_ms\?\.redeem/);
  assert.match(card, /status\.cap\.proxy_source \|\| 'direct'/);
  assert.match(card, /status\.cap\.code/);
  // A failed cap test/login response updates the pill immediately and
  // keeps the cap record in the raw-error details.
  assert.match(card, /if \(data\.cap\) setStatus\(\(prev\) => \(prev \? \{ \.\.\.prev, cap: data\.cap \} : prev\)\)/);
  assert.match(card, /cap: data\.cap \|\| null/);
});
