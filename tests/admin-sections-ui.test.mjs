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

test('section code/data load only while expanded; shrink unmounts', () => {
  // Children render only while open. Shrinking unmounts the card, so
  // its fetches, timers and WebSockets stop instead of running hidden
  // (ProxyPin showed hidden sections still making requests).
  assert.doesNotMatch(app, /everOpened/);
  assert.match(app, /\{open && <div className="mt-3 sm:mt-4">\{children\}<\/div>\}/);
  // Every heavy admin card sits inside an AdminSection, so its lazy chunk
  // and mount fetches do not run while the section is shrunk.
  for (const title of [
    'Google Session Cookies',
    'e-Passport NID',
    'Income Tax (Number Belongs To)',
    'BRN Playground',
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

test('sliding-token rotation cannot retrigger the auth bootstrap loop', () => {
  // /api/auth/status reissues a token every call. Token state must not
  // be a dependency of the header builder or the bootstrap effect, and
  // the bootstrap itself is guarded to run once per page load.
  assert.match(app, /const t = tokenOverride \?\? adminTokenRef\.current;/);
  assert.doesNotMatch(app, /const t = tokenOverride \?\? adminToken;/);
  assert.match(app, /const authBootstrapStartedRef = useRef\(false\);/);
  assert.match(app, /if \(authBootstrapStartedRef\.current\) return;/);
  assert.match(app, /authBootstrapStartedRef\.current = true;/);
  // Exactly two auth/status call sites: bootstrap once + throttled
  // 401 re-check. No polling interval may call it.
  assert.equal((app.match(/fetch\('\/api\/auth\/status'/g) || []).length, 2);
});

test('BRN Playground admin section opens on BRN Search', () => {
  assert.match(app, /'brn-playground'/);
  assert.match(app, /title="BRN Playground"/);
  assert.match(app, /subtitle="BRN Search \/ eVerify \/ captcha methods"/);
  assert.match(app, /initialMethod="brn-search"/);
  assert.match(app, /locked=\{isIdentityLocked\}/);
});
