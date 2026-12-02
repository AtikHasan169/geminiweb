// Static interface tests: public/ carries the geminiwebapi interface
// (Playground + Cookie Admin) adapted to geminiweb's API/auth.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const PUBLIC = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'public');
const html = fs.readFileSync(path.join(PUBLIC, 'index.html'), 'utf8');
const js = fs.readFileSync(path.join(PUBLIC, 'app.js'), 'utf8');
const css = fs.readFileSync(path.join(PUBLIC, 'styles.css'), 'utf8');

test('interface is the geminiwebapi Studio & Cookie Admin layout', () => {
  assert.match(html, /Gemini Gateway · Studio &amp; Cookie Admin/);
  assert.match(html, /id="test-view"/);
  assert.match(html, /id="admin-view"/);
  assert.match(html, /Extraction Output/);
  assert.match(css, /\.topbar/);
});

test('asset references resolve to files server.mjs serves from public/', () => {
  assert.match(html, /href="\/styles\.css"/);
  assert.match(html, /src="\/app\.js"/);
  assert.ok(fs.existsSync(path.join(PUBLIC, 'styles.css')));
  assert.ok(fs.existsSync(path.join(PUBLIC, 'app.js')));
});

test('playground keeps model, thinking, JSON, stream, temporary and uploads', () => {
  for (const id of ['test-model', 'test-thinking', 'test-json-mode', 'test-stream',
    'test-temporary', 'test-dropzone', 'test-file-input', 'run-test-btn']) {
    assert.ok(html.includes(`id="${id}"`), id);
  }
  assert.match(js, /\/api\/generate/);
  assert.match(js, /\/api\/models/);
});

test('admin keeps login, cookie admin and e-Passport NID section', () => {
  for (const id of ['login-form', 'cookie-form', 'refresh-cookies-btn',
    'epassport-form', 'epassport-refresh-token', 'epassport-phone',
    'epassport-check-key', 'epassport-reset-btn', 'reset-usage-btn']) {
    assert.ok(html.includes(`id="${id}"`), id);
  }
  assert.match(js, /\/api\/admin\/epassport/);
  assert.match(js, /\/api\/admin\/epassport\/reset/);
  assert.match(js, /\/api\/admin\/cookies\/refresh/);
});

test('auth uses geminiweb Bearer session token, not X-Admin-Token', () => {
  assert.match(js, /Authorization: `Bearer \$\{state\.adminToken\}`/);
  assert.doesNotMatch(js, /X-Admin-Token/);
  assert.match(js, /\/api\/login/);
  assert.match(js, /\/api\/auth\/status/);
});
