import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
const app = fs.readFileSync(path.join(ROOT, 'ui/src/App.tsx'), 'utf8');

test('admin sections start shrunk and expand/shrink with one click', () => {
  assert.match(app, /function AdminSection\(/);
  assert.match(app, /aria-expanded=\{open\}/);
  assert.match(app, /\{open \? 'Shrink' : 'Expand'\}/);
  assert.match(app, /const \[openAdminSections, setOpenAdminSections\] = useState</);
  // No section is open by default: initial state is an empty record.
  assert.match(app, /Partial<Record<AdminSectionId, boolean>>\s*>\(\{\}\)/);
  assert.match(app, /Expand all/);
  assert.match(app, /Shrink all/);
});

test('section code/data load only on first expand, then stay mounted', () => {
  // Children render only after first open; shrinking hides, never unmounts.
  assert.match(app, /const \[everOpened, setEverOpened\] = useState\(open\)/);
  assert.match(app, /\{everOpened && \(/);
  assert.match(app, /<div hidden=\{!open\}/);
  // Every heavy admin card sits inside an AdminSection, so its lazy chunk
  // and mount fetches do not run while the section is shrunk.
  for (const title of [
    'Google Session Cookies',
    'e-Passport NID',
    'Income Tax (Number Belongs To)',
    'Family Card Saved Families',
    'Devices',
    'Device Groups & Voice',
    'Gateway Rate Limits & Per-Model Usage Quotas',
    'Quick Protocol Snippets',
  ]) {
    assert.ok(app.includes(`title="${title}"`), `missing AdminSection: ${title}`);
  }
});

test('usage polling runs only while usage is expanded (or Models view)', () => {
  assert.match(
    app,
    /activeView === 'models' \|\| \(activeView === 'admin' && Boolean\(openAdminSections\.usage\)\)/,
  );
});
