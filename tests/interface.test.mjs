// Interface tests: ui/ carries geminiwebapi's React studio interface
// (the one actually used) adapted to geminiweb's API/auth; server.mjs
// serves the built dist/ with SPA fallback, and falls back to the static
// public/ interface when dist/ has not been built.
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
const read = (...parts) => fs.readFileSync(path.join(ROOT, ...parts), 'utf8');

test('ui/ is the React studio interface from geminiwebapi', () => {
  const html = read('ui', 'index.html');
  assert.match(html, /id="root"/);
  assert.match(html, /src="\.\/src\/main\.tsx"/);
  const app = read('ui', 'src', 'App.tsx');
  for (const view of ['PlaygroundView', 'ModelsView', 'DocsView', 'DeployGuideView', 'LoginGate', 'TopBar', 'MobileNavBar']) {
    assert.ok(app.includes(view), view);
  }
  assert.match(read('ui', 'src', 'main.tsx'), /createRoot/);
});

test('admin keeps cookie admin and e-Passport NID card', () => {
  const app = read('ui', 'src', 'App.tsx');
  assert.match(app, /EpassportAdminCard/);
  assert.match(app, /\/api\/admin\/cookies/);
  const card = read('ui', 'src', 'components', 'EpassportAdminCard.tsx');
  assert.match(card, /\/api\/admin\/epassport/);
  assert.match(card, /\/api\/admin\/epassport\/reset/);
  assert.match(card, /type="password"/);
  assert.match(card, /leave blank to keep/);
  // Portal login: username + password + hCaptcha widget in the same
  // card, manual refresh-token save kept as fallback.
  assert.match(card, /\/api\/admin\/epassport\/login/);
  assert.match(card, /Portal Login/);
  assert.match(card, /epassport-login-username/);
  assert.match(card, /epassport-login-password/);
  assert.match(card, /js\.hcaptcha\.com\/1\/api\.js\?render=explicit/);
  assert.match(card, /12baaa15-55cb-409a-bbbe-900132d52afa/);
  assert.match(card, /verification_required/);
  assert.match(card, /Manual Refresh Token/);
  assert.match(card, /Save Credentials/);
  assert.match(card, /Remove Saved Login/);
  assert.match(card, /save_credentials/);
  assert.match(card, /encrypted in MongoDB/);
  assert.match(card, /\/api\/admin\/epassport\/credentials/);
});

test('auth uses geminiweb Bearer session token, not X-Admin-Token', () => {
  for (const file of ['App.tsx', 'components/PlaygroundView.tsx', 'components/DeployGuideView.tsx', 'components/EpassportAdminCard.tsx']) {
    const src = read('ui', 'src', file);
    assert.doesNotMatch(src, /X-Admin-Token/, file);
    assert.doesNotMatch(src, /python-bundle/, file);
  }
  assert.match(read('ui', 'src', 'App.tsx'), /Authorization: `Bearer \$\{t\}`/);
});

test('Dockerfile builds the UI and prunes dev dependencies', () => {
  const dockerfile = read('Dockerfile');
  assert.match(dockerfile, /COPY ui \.\/ui/);
  assert.match(dockerfile, /npm run build:ui/);
  assert.match(dockerfile, /npm prune --omit=dev/);
  const pkg = JSON.parse(read('package.json'));
  assert.equal(pkg.scripts['build:ui'], 'vite build --config ui/vite.config.ts');
});

async function withServer(env, fn) {
  const port = 18700 + Math.floor(Math.random() * 500);
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'geminiweb-test-'));
  const child = spawn(process.execPath, ['server.mjs'], {
    cwd: ROOT,
    env: {
      ...process.env,
      PORT: String(port),
      APP_PASSWORD: 'test-password',
      GEMINIWEB_DATA_DIR: dataDir,
      GEMINIWEB_BACKEND_PORT: String(port + 1000),
      ...env,
    },
    stdio: 'ignore',
  });
  const base = `http://127.0.0.1:${port}`;
  try {
    for (let i = 0; i < 50; i++) {
      try {
        const res = await fetch(`${base}/api/health`);
        if (res.ok) break;
      } catch { /* not up yet */ }
      await new Promise((r) => setTimeout(r, 100));
    }
    await fn(base);
  } finally {
    child.kill('SIGKILL');
    fs.rmSync(dataDir, { recursive: true, force: true });
  }
}

test('server serves built dist/ with SPA fallback', async () => {
  const dist = fs.mkdtempSync(path.join(os.tmpdir(), 'geminiweb-dist-'));
  fs.mkdirSync(path.join(dist, 'assets'));
  fs.writeFileSync(path.join(dist, 'index.html'), '<div id="root">REACT-UI</div><script src="/assets/app.js"></script>');
  fs.writeFileSync(path.join(dist, 'assets', 'app.js'), 'console.log(1)');
  try {
    await withServer({ GEMINIWEB_DIST_DIR: dist }, async (base) => {
      const root = await fetch(`${base}/`);
      assert.equal(root.status, 200);
      assert.match(await root.text(), /REACT-UI/);
      const asset = await fetch(`${base}/assets/app.js`);
      assert.equal(asset.status, 200);
      const spa = await fetch(`${base}/some/ui/route`);
      assert.equal(spa.status, 200);
      assert.match(await spa.text(), /REACT-UI/);
      const api404 = await fetch(`${base}/api/nope`);
      assert.equal(api404.status, 404);
      const admin = await fetch(`${base}/api/admin/epassport`);
      assert.equal(admin.status, 401);
    });
  } finally {
    fs.rmSync(dist, { recursive: true, force: true });
  }
});

test('server falls back to public/ when dist/ is absent', async () => {
  const missing = path.join(os.tmpdir(), `geminiweb-no-dist-${Date.now()}`);
  await withServer({ GEMINIWEB_DIST_DIR: missing }, async (base) => {
    const root = await fetch(`${base}/`);
    assert.equal(root.status, 200);
    assert.match(await root.text(), /Studio &amp; Cookie Admin/);
  });
});

test('playground Stream + Temporary toggles are visible and wired', () => {
  const pg = read('ui', 'src', 'components', 'PlaygroundView.tsx');
  // Both toggles visible in the gateway (multipart) section, stream off /
  // temporary on by default (same defaults as the static interface).
  assert.match(pg, /<span>Temporary Chat<\/span>/);
  assert.match(pg, /<span>Stream \(SSE\)<\/span>/);
  assert.match(pg, /useState\(true\);[\s\S]{0,400}temporaryChat|temporaryChat, setTemporaryChat\] = useState\(true\)/);
  assert.match(pg, /streamSse, setStreamSse\] = useState\(false\)/);
  // Wired into every gateway request path.
  assert.match(pg, /temporary: temporaryChat,\s*stream: streamSse,/);
  assert.match(pg, /form\.append\('temporary', temporaryChat \? 'true' : 'false'\);\s*form\.append\('stream', streamSse \? 'true' : 'false'\);/);
  // Live SSE display: incremental reader, not await res.text() for streams.
  assert.match(pg, /res\.body\.getReader\(\)/);
  assert.match(pg, /new TextDecoder\(\)/);
  assert.match(pg, /applySseData\(acc,/);
  assert.match(pg, /running && !response/);
  // Live publishes are throttled and keep raw SSE out of state until the
  // end, so a delta does not re-render/re-highlight the whole playground.
  assert.match(pg, /now - lastPublishAt < 50/);
  assert.match(pg, /rawText: '',\s*prettyText: '',/);
  // Terminal SSE events end the reader even if the body stays open, and
  // a manual Stop aborts the fetch (no automatic timeout: long
  // legitimate generations must not be killed).
  assert.match(pg, /finish_reason/);
  assert.match(pg, /reader\.cancel\(\)/);
  assert.match(pg, /requestAbortRef/);
  assert.match(pg, />Stop</);
  assert.doesNotMatch(pg, /AbortSignal\.timeout/);
});

test('playground output shows clean answer, raw collapsed', () => {
  const pg = read('ui', 'src', 'components', 'PlaygroundView.tsx');
  // Answer extraction for gateway + protocol shapes.
  assert.match(pg, /function extractAnswerText/);
  assert.match(pg, /choices\?\.\[0\]\?\.message\?\.content/);
  assert.match(pg, /b\?\.type === 'text'/);
  assert.match(pg, /!part\?\.thought/);
  assert.match(pg, /answerText = extractAnswerText\(parsed\)/);
  // Stream combined text is the answer; errors extracted cleanly.
  assert.match(pg, /answerText: acc\.combinedText/);
  assert.match(pg, /function extractErrorText/);
  // Primary Output block, raw behind collapsed details, copy = clean text.
  assert.match(pg, /\['pretty', 'Output'\]/);
  assert.match(pg, /response\.answerText \|\| response\.errorText \|\| response\.prettyText/);
  assert.match(pg, /<details className="group">/);
  assert.match(pg, /Raw response/);
  assert.match(pg, /Copy raw/);
  // Send Request box sits directly above Output (top of the response
  // pane), with exactly one send control.
  const sendAt = pg.indexOf('Send Request box, directly above Output');
  const outputAt = pg.indexOf("['pretty', 'Output']");
  assert.ok(sendAt > 0 && outputAt > sendAt);
  assert.equal(pg.match(/onClick=\{\(\) => void handleSendRequest\(\)\}/g).length, 1);
});

test('playground Identity Check: NID e-Passport/captcha, BRN Search/eVerify/captcha', () => {
  const pg = read('ui', 'src', 'components', 'PlaygroundView.tsx');
  assert.match(pg, /IdentityCheckCard/);
  const card = read('ui', 'src', 'components', 'IdentityCheckCard.tsx');
  assert.match(card, /Identity Check/);
  assert.match(card, /NID \(e-Passport\)/);
  assert.match(card, /NID \(captcha\)/);
  assert.match(card, /BRN \(Search\)/);
  assert.match(card, /BRN \(eVerify\)/);
  assert.match(card, /BRN \(captcha\)/);
  // BRN Search: BRN+DOB only; captcha VISIBLE from the start with OCR
  // prefill at the same time (editable), start/guess/submit session.
  assert.match(card, /\/api\/brn\/search\/start/);
  assert.match(card, /\/api\/brn\/search\/guess/);
  assert.match(card, /\/api\/brn\/search\/submit/);
  assert.match(card, /Best method: BRN \+ date of birth only/);
  assert.match(card, /Captcha answer \(AI prefilled — edit if wrong\)/);
  assert.match(card, /captcha_wrong/);
  assert.match(card, /startedOnceRef/);
  // BRN eVerify: method everify + name/mobile, optional PDF download.
  assert.match(card, /\/api\/brn\/verify/);
  assert.match(card, /method: 'everify'/);
  assert.match(card, /name_en: nameEn\.trim\(\)/);
  assert.match(card, /include_pdf: includePdf/);
  assert.match(card, /Download PDF report/);
  // Both render the shared record rows + exact stage on error.
  assert.match(card, /function brnRecordRows/);
  assert.match(card, /record\.registrationOfficeBn/);
  assert.match(card, /error\.stage/);
  // Admin BRN Playground opens this same card on BRN Search.
  assert.match(read('ui', 'src', 'App.tsx'), /title="BRN Playground"/);
  assert.match(read('ui', 'src', 'App.tsx'), /initialMethod="brn-search"/);
  assert.match(card, /Number Belongs To/);
  assert.match(card, /FC Bhata Benefit/);
  assert.match(card, /\/api\/nid\/mobile/);
  assert.match(card, /\/api\/nid\/benefit/);
  // Number Belongs To is Income Tax only.
  assert.doesNotMatch(card, /fallback|recaptcha/i);
  assert.match(card, /Checking Income Tax/);
  assert.match(card, /\['Source', data\.cached === true \? 'Database \(saved, no OTP\)' : 'Income Tax'\]/);
  // Bangla digits normalize to English in every NID/BRN input before
  // length validation (e-Passport, captcha, mobile, benefit).
  assert.match(card, /function cleanIdentityNumber/);
  assert.match(card, /\[০-৯\]/);
  assert.equal(card.match(/cleanIdentityNumber\((nid|number|id)\)/g).length, 4);
  // 12-digit NID accepted in every method; BRN stays 17 digits.
  assert.match(card, /10, 12, 13 or 17 digits/);
  assert.doesNotMatch(card, /10, 13 or 17 digits/);
  assert.equal(card.match(/\\d\{12\}/g).length, 4);
  assert.match(card, /BRN number must be 17 digits/);
  // e-Passport NID: no captcha, {nid, dob} to the epassport route.
  assert.match(card, /\/api\/nid\/epassport/);
  assert.match(card, /fatherFullName/);
  assert.match(card, /motherFullName/);
  assert.match(card, /not_configured/);
  // Captcha flows: start shows image immediately, guess auto-fills only
  // when still empty, validate sends session + number + dob parts + captcha.
  assert.match(card, /\/api\/\$\{kind\}\/start/);
  assert.match(card, /\/api\/\$\{kind\}\/guess/);
  assert.match(card, /\/api\/\$\{kind\}\/validate/);
  assert.match(card, /captcha_image/);
  assert.match(card, /captcha_guess/);
  assert.match(card, /captchaRef\.current === ''/);
  assert.match(card, /session_id: sessionId/);
  // Clean result rows, raw collapsed underneath.
  assert.match(card, /name_bangla/);
  assert.match(card, /name_english/);
  assert.match(card, /<details/);
  assert.match(card, /Raw response/);
  // Website Identity Check is admin-login only: App computes the lock
  // (including before auth status loads), Playground passes it through,
  // and the card shows a locked message instead of the check forms.
  const app = read('ui', 'src', 'App.tsx');
  assert.match(app, /const isIdentityLocked = !authLoaded \|\| !authState\.authRequired \|\| !authState\.authenticated/);
  assert.match(app, /identityLocked=\{isIdentityLocked\}/);
  assert.match(pg, /identityLocked/);
  assert.match(pg, /<IdentityCheckCard adminToken=\{adminToken\} locked=\{identityLocked\} \/>/);
  assert.match(card, /locked/);
  assert.match(card, /Identity Check is locked/);
  assert.match(card, /Log in with the Admin password/);
  assert.match(card, /API key or activation key alone does not unlock/);
  // Unlocked calls carry the admin session token.
  assert.match(card, /Authorization: `Bearer \$\{adminToken\}`/);
});

test('refresh restores the current view from hash, query, or storage', () => {
  const app = read('ui', 'src', 'App.tsx');
  // Initial view is derived, never hard-coded to the playground: a refresh
  // on Admin/Models/etc. must land back on that same page.
  assert.doesNotMatch(app, /useState<StudioView>\('playground'\)/);
  assert.match(app, /useState<StudioView>\(\(\) => readInitialView\(\)\)/);
  assert.match(app, /function parseViewValue/);
  assert.match(app, /window\.location\.hash/);
  assert.match(app, /searchParams\.get\('view'\)/);
  assert.match(app, /gemini_gateway_active_view/);
  // Selecting a view records it in the URL hash + storage, and back/forward
  // (hashchange) moves the UI with it.
  assert.match(app, /const selectView = useCallback/);
  assert.match(app, /#\/\$\{view\}/);
  assert.match(app, /addEventListener\('hashchange'/);
  assert.match(app, /onSelectView=\{selectView\}/);
  assert.doesNotMatch(app, /onSelectView=\{setActiveView\}/);
});

test('a transient 401 never deletes the stored admin login', () => {
  const app = read('ui', 'src', 'App.tsx');
  // The stored token is cleared in exactly one place: explicit sign-out.
  // A 401 during a redeploy only locks the screen; the retained token is
  // re-checked on refresh / by the delayed recheck and unlocks again.
  const clears = app.match(/updateAdminToken\(null\)/g) || [];
  assert.equal(clears.length, 1, 'token cleared only on explicit logout');
  const logoutAt = app.indexOf('async function handleLogout');
  const clearAt = app.indexOf('updateAdminToken(null)');
  assert.ok(logoutAt > 0 && clearAt > logoutAt && clearAt - logoutAt < 700);
  assert.match(app, /const handleUnauthorized = useCallback/);
  assert.match(app, /onUnauthorized=\{handleUnauthorized\}/);
  assert.doesNotMatch(app, /status\.authRequired && !status\.authenticated && storedToken\) \{\s*updateAdminToken/);
});

test('refresh restores scroll, theme, and open device detail', () => {
  const app = read('ui', 'src', 'App.tsx');
  assert.match(app, /gemini_gateway_scroll_/);
  assert.match(app, /sessionStorage\.setItem\(scrollStorageKey/);
  assert.match(app, /window\.scrollTo\(0, savedScroll\)/);
  assert.match(app, /gemini_gateway_theme/);
  const devices = read('ui', 'src', 'components', 'DevicesAdminCard.tsx');
  assert.match(devices, /gemini_gateway_open_devices/);
  assert.match(devices, /open=\{openDetails\.has\(device\.id\)\}/);
  assert.match(devices, /onToggle=\{/);
});

test('admin and devices stay readable and tappable on mobile', () => {
  const devices = read('ui', 'src', 'components', 'DevicesAdminCard.tsx');
  // Small action buttons keep a real tap target on phones.
  assert.match(devices, /min-h-\[40px\][^']*items-center justify-center/);
  assert.match(devices, /rounded-2xl border border-slate-200 bg-white p-4 shadow-sm sm:p-6/);
  assert.match(devices, /overflow-x-auto rounded-xl border/);
  const app = read('ui', 'src', 'App.tsx');
  assert.match(app, /rounded-2xl border border-slate-200 bg-white p-4 shadow-sm sm:p-6/);
  const css = read('ui', 'src', 'index.css');
  assert.match(css, /color-scheme: dark/);
  assert.match(css, /-webkit-tap-highlight-color: transparent/);
});

test('device card is tiles and wrapping grids, not a dot-separated text wall', () => {
  const devices = read('ui', 'src', 'components', 'DevicesAdminCard.tsx');
  assert.doesNotMatch(devices, /Bhata account: \{bhataLabel/);
  assert.doesNotMatch(devices, /Sidebar counts \(draft new \//);
  // Compact stat tiles, account grid that wraps long values, and five
  // labelled sidebar tiles each showing now / previous / change.
  assert.match(devices, /\['Work', device\.counts\.work/);
  assert.match(devices, /\['Today', device\.todayWork/);
  assert.match(devices, /grid grid-cols-1 gap-2 @sm:grid-cols-2 @3xl:grid-cols-4/);
  assert.match(devices, /\[overflow-wrap:anywhere\]/);
  assert.match(devices, /SIDEBAR_LABELS\.map\(\(\{ key, label \}\) => \{/);
  assert.match(devices, /Previous \{fmt\(device\.baseline\?\.counts\[key\]\)\}/);
  assert.match(devices, /Change \{fmtSigned\(change\)\}/);
});

test('admin/devices responsive: single-column mobile, wider desktop grid', () => {
  const app = read('ui', 'src', 'App.tsx');
  assert.match(app, /max-w-\[1200px\]/);
  const devices = read('ui', 'src', 'components', 'DevicesAdminCard.tsx');
  assert.match(devices, /sm:grid-cols-2 xl:grid-cols-3/);
  assert.match(devices, /@container/);
  assert.match(devices, /grid grid-cols-1 gap-2 @sm:grid-cols-2 @lg:grid-cols-3 @5xl:grid-cols-5/);
  // Rate/daily data is cards on narrow cards, tables only when they fit.
  assert.match(devices, /@3xl:hidden/);
  assert.match(devices, /hidden overflow-x-auto[^']*@3xl:block/);
  assert.match(devices, /@4xl:hidden/);
  assert.match(devices, /hidden overflow-x-auto[^']*@4xl:block/);
  // Baseline edit collapsed by default with the plain explanation.
  assert.match(devices, /Previous counts before bookmarklet — edit only if wrong/);
  assert.doesNotMatch(devices, /<details[^>]*open[^>]*>\s*<summary[^>]*>\s*Previous counts/);
});

test('admin is locked until auth status loads; sign-out always clears token', () => {
  const app = read('ui', 'src', 'App.tsx');
  // No unlocked Admin flash before /api/auth/status answers, and a failed
  // status check locks Admin instead of leaving it open.
  assert.match(app, /const isAdminLocked = !authLoaded \|\| \(authState\.authRequired && !authState\.authenticated\)/);
  // Sign Out clears the stored token even if /api/logout is unreachable,
  // and keeps the admin-password warning fields for the login screen.
  const logoutAt = app.indexOf('async function handleLogout');
  const logoutBody = app.slice(logoutAt, logoutAt + 700);
  assert.match(logoutBody, /finally/);
  assert.match(logoutBody, /updateAdminToken\(null\)/);
  assert.match(app, /setAuthState\(\(prev\) => \(\{ \.\.\.prev, authRequired: true, authenticated: false \}\)\)/);
});

test('devices list is a collapsed accordion with search/filter', () => {
  const devices = read('ui', 'src', 'components', 'DevicesAdminCard.tsx');
  // One expanded device at a time, collapsed by default; summary row has
  // name, status/online, expiry, today/total work and last seen.
  assert.match(devices, /const \[expandedDeviceId, setExpandedDeviceId\]/);
  assert.match(devices, /aria-expanded=\{expanded\}/);
  assert.ok(devices.includes('setExpandedDeviceId(expanded ? null : deviceId)'));
  assert.match(devices, /Today \{device\.todayWork\} · Total \{device\.counts\.work\}/);
  assert.match(devices, /Expires \{device\.expiresAt \? formatDate\(device\.expiresAt\) : 'never'\}/);
  assert.match(devices, /Last seen \{agoLabel\(device\.lastSeenAgoSeconds\)\}/);
  // Detail content renders only inside the expanded card, which spans
  // the full grid row; summary cards grid on desktop, list on mobile.
  assert.match(devices, /\{expanded && \(/);
  assert.match(devices, /sm:grid-cols-2 xl:grid-cols-3/);
  assert.match(devices, /sm:col-span-2 xl:col-span-3/);
  // Search by name/account + status filter.
  assert.match(devices, /const \[deviceSearch, setDeviceSearch\]/);
  assert.match(devices, /const \[deviceStatusFilter, setDeviceStatusFilter\]/);
  assert.match(devices, /filteredDevices\.map/);
  // Ranking table collapsed by default too.
  assert.match(devices, /Progress ranking \(today\)/);
  assert.doesNotMatch(devices, /<details[^>]*open[^>]*>\s*<summary[^>]*>\s*Progress ranking/);
});

test('expanded device sections are collapsible, closed except summary stats', () => {
  const devices = read('ui', 'src', 'components', 'DevicesAdminCard.tsx');
  for (const label of ['User info', 'Account info', 'Sidebar counts', 'Controls']) {
    assert.ok(devices.includes(`>${label}<`) || devices.includes(label), label);
  }
  // Each section is a closed-by-default details (no open attribute on
  // these summaries); only the stat tiles stay visible when expanded.
  assert.doesNotMatch(devices, /<details[^>]*\bopen\b[^>]*>\s*<summary[^>]*>\s*(User info|Account info|Sidebar counts|Controls)/);
  assert.match(devices, /Compact stat tiles/);
  // Baseline stays its own closed collapsible.
  assert.match(devices, /Previous counts before bookmarklet — edit only if wrong/);
});

test('bhata username/mobile/email are masked by default, reveal only in Account info', () => {
  const devices = read('ui', 'src', 'components', 'DevicesAdminCard.tsx');

  // The mask itself: only the last four alphanumeric characters show;
  // short values reveal nothing.
  const maskSource = devices.match(/function maskSensitiveValue[\s\S]*?\n}\n/);
  assert.ok(maskSource, 'maskSensitiveValue exists');
  const mask = new Function(
    `${maskSource[0].replace('(value: string | null | undefined): string | null', '(value)')}; return maskSensitiveValue;`,
  )();
  assert.equal(mask('1234567890'), '••••7890');
  assert.equal(mask('+8801000000000'), '••••0000');
  assert.equal(mask('person@example.com'), '••••ecom');
  assert.equal(mask('1234'), '••••');
  assert.equal(mask(''), null);
  assert.equal(mask(null), null);

  // Summary/header/ranking/history all share bhataLabel: name, masked
  // username, role and area only — never the raw username or user id.
  const labelSource = devices.match(/function bhataLabel[\s\S]*?\n}\n/);
  assert.ok(labelSource, 'bhataLabel exists');
  assert.match(labelSource[0], /maskSensitiveValue\(user\.username\)/);
  assert.match(labelSource[0], /user\.name \|\| user\.fullName/);
  assert.match(labelSource[0], /user\.role/);
  assert.match(labelSource[0], /user\.area/);
  assert.doesNotMatch(labelSource[0], /user\.id/);
  assert.equal((devices.match(/bhataLabel\(device\.lastBhataUser\)/g) || []).length, 2,
    'ranking + expanded header use the masked label');
  assert.match(devices, /bhataLabel\(entry\)/, 'account history uses the masked label');

  // Search matches name/area/role and masked suffixes only; raw sensitive
  // values are not in the haystack, so search results cannot expose them.
  const haystack = devices.match(/const haystack = \[[\s\S]*?\]\.filter\(Boolean\)/);
  assert.ok(haystack, 'search haystack exists');
  assert.match(haystack[0], /maskSensitiveValue\(device\.lastBhataUser\?\.username\)/);
  assert.match(haystack[0], /maskSensitiveValue\(device\.lastBhataUser\?\.mobile\)/);
  assert.match(haystack[0], /maskSensitiveValue\(device\.lastBhataUser\?\.email\)/);
  assert.doesNotMatch(haystack[0], /^\s*device\.lastBhataUser\?\.(username|mobile|email),$/m);

  // Account info: the three sensitive fields are marked sensitive, shown
  // masked unless explicitly revealed, with a per-field Show/Hide button.
  for (const field of ['username', 'mobile', 'email']) {
    assert.match(devices, new RegExp(`sensitiveField: '${field}'`), field);
  }
  assert.match(devices, /revealed \? value : maskSensitiveValue\(value\)/);
  assert.match(devices, /aria-pressed=\{revealed\}/);
  assert.match(devices, /\{revealed \? 'Hide' : 'Show'\}/);
  assert.match(devices, /toggleRevealedAccountField\(revealKey\)/);
  // Closing Account info or collapsing/changing device hides reveals again.
  assert.match(devices, /hideRevealedAccountFields\(device\.id\)/);
  assert.match(devices, /function toggleExpandedDevice[\s\S]*?hideRevealedAccountFields\(\)/);
  // Name/role/area stay plain visible fields.
  assert.match(devices, /\{ label: 'Full name'/);
  assert.match(devices, /\{ label: 'Role'/);
  assert.match(devices, /\{ label: 'Area'/);
});

test('Refresh Models button gives visible feedback and always fetches fresh', () => {
  const app = read('ui', 'src', 'App.tsx');
  // Forced refresh is never swallowed by the background-fetch dedupe.
  assert.match(app, /modelsFetchInFlight\.current && !forceRefresh/);
  assert.match(app, /\/api\/models\?refresh=1&_=\$\{Date\.now\(\)\}/);
  assert.match(app, /cache: 'no-store'/);
  // Success and failure both surface; errors are not swallowed.
  assert.match(app, /Models refreshed ·/);
  assert.match(app, /Model refresh failed:/);
  assert.match(app, /modelsFeedback/);
  assert.match(app, /primaryActionLoading=\{activeView !== 'admin' && loadingModels\}/);
  const topBar = read('ui', 'src', 'components', 'TopBar.tsx');
  assert.match(topBar, /primaryActionLoading && <RefreshCw className="h-3\.5 w-3\.5 animate-spin" \/>/);
  assert.match(read('ui', 'src', 'components', 'PlaygroundView.tsx'), /Syncing…/);
  assert.match(read('ui', 'src', 'components', 'ModelsView.tsx'), /Refreshing…/);
  // Server marks the models payload uncacheable.
  assert.match(read('server.mjs'), /'Cache-Control': 'no-store'/);
});


test('Admin Devices shows last location with map link and denied state', () => {
  const devices = read('ui', 'src', 'components', 'DevicesAdminCard.tsx');
  assert.match(devices, /Last location/);
  assert.match(devices, /Location denied/);
  assert.match(devices, /Location unavailable/);
  assert.match(devices, /google\.com\/maps\?q=/);
  // Summary coordinates are a clickable Google Maps link outside the
  // expand toggle button (no nested interactive elements).
  assert.match(devices, /aria-label=\{`Open location/);
  assert.match(devices, /locationLabel\(device\.lastLocation\)\.replace\(\/\^Location \/, ''\)/);
  // Expanded card shows a clear map button near location/time/accuracy,
  // before the stat tiles, not buried in collapsible user info.
  assert.match(devices, /Open in Google Maps/);
  assert.ok(devices.indexOf('Open in Google Maps') < devices.indexOf('Compact stat tiles'));
  assert.doesNotMatch(devices, />\s*Open map\s*</);
});

test('Admin Devices expanded card embeds a live location map', () => {
  const devices = read('ui', 'src', 'components', 'DevicesAdminCard.tsx');
  // Google share location style: embedded map (no API key), centred
  // marker dot, accuracy circle scaled to the zoom, last-updated
  // label, and the Open in Google Maps action.
  assert.match(devices, /function DeviceLocationMap/);
  assert.match(devices, /maps\.google\.com\/maps\?q=/);
  assert.match(devices, /output=embed/);
  assert.match(devices, /Live location/);
  assert.match(devices, /Last updated/);
  assert.match(devices, /locationAccuracyDiameterPx/);
  assert.match(devices, /border-blue-500\/70 bg-blue-500\/15/);
  assert.match(devices, /title=\{`Live location map for/);
  // Map sits in the expanded card before the stat tiles, and socket
  // device_updated merges in place so a new location recentres the
  // map without a page reload.
  assert.ok(devices.indexOf('<DeviceLocationMap') < devices.indexOf('Compact stat tiles'));
  assert.match(devices, /message\.type === 'device_updated'/);
  // Denied / not-yet-reported devices get a clear placeholder.
  assert.match(devices, /Location permission denied on this device/);
  // Directions: origin omitted (Admin current location), destination
  // is the device's precise coordinates, driving + walking choices.
  assert.match(devices, /google\.com\/maps\/dir\/\?api=1&destination=\$\{coords\.latitude\},\$\{coords\.longitude\}&travelmode=\$\{travelMode\}/);
  assert.match(devices, /locationDirectionsUrl\(location, 'driving'\)/);
  assert.match(devices, /locationDirectionsUrl\(location, 'walking'\)/);
  assert.match(devices, />\s*Directions\s*</);
  assert.match(devices, />\s*Walk\s*</);
  assert.doesNotMatch(devices, /maps\/dir\/\?api=1&origin=/);
});

test('Admin Device Groups card: groups, Public, DMs, text/voice, auto-accept call, mobile targets', () => {
  const app = read('ui', 'src', 'App.tsx');
  assert.match(app, /DeviceGroupsAdminCard/);
  const card = read('ui', 'src', 'components', 'DeviceGroupsAdminCard.tsx');
  // Group management + call + voice surfaces.
  for (const label of [
    'Device Groups &amp; Voice', 'Create group', 'Delete group',
    'Live voice call', 'Start call', 'Join call', 'Messages',
    'Record voice message', 'Stop &amp; send', 'Speaking', 'Muted',
    'Public room', 'DMs', 'Type a message', 'Incoming call from',
    'Device-to-device DMs are private',
  ]) {
    assert.ok(card.includes(label), label);
  }
  // WebRTC mesh + socket signaling contract.
  assert.match(card, /new RTCPeerConnection/);
  assert.match(card, /getUserMedia/);
  assert.match(card, /MediaRecorder/);
  for (const eventName of [
    'call_join', 'call_leave', 'call_signal', 'call_mute', 'call_speaking',
    'call_joined', 'call_participant_joined', 'call_participant_left',
    'call_participant_state', 'voice_message_created',
    'chat_message_created', 'chat_message_deleted', 'chat_messages_read',
    'call_invite', 'autoAccept', 'suppressedSessionsRef',
  ]) {
    assert.ok(card.includes(eventName), eventName);
  }
  assert.match(card, /\/api\/admin\/device-groups/);
  assert.match(card, /\/api\/admin\/public\/messages/);
  assert.match(card, /\/api\/admin\/dm\//);
  assert.match(card, /navigator\.permissions/);
  assert.match(card, /microphone/);
  assert.match(card, /\/api\/device\/socket/);
  // Mobile: 44px tap targets and the shared card shell.
  assert.match(card, /min-h-\[44px\]/);
  assert.match(card, /rounded-2xl border border-slate-200 bg-white p-4 shadow-sm sm:p-6/);
});

test('Admin Device Groups card: photo/file attachments and shared location', () => {
  const card = read('ui', 'src', 'components', 'DeviceGroupsAdminCard.tsx');
  // Attach photo/file: picker, pending preview chip, caption from the
  // text box, size guard, and the JSON attachment contract on the
  // existing message endpoints.
  for (const label of [
    'Attach photo/file', 'Send attachment', 'Add a caption (optional)',
    'Remove attachment', 'Share current location', 'Getting location',
    'Shared location', 'Directions', 'Walk', 'Open Maps', 'Download',
    'View photo', 'Retry photo', 'Loading photo…',
  ]) {
    assert.ok(card.includes(label), label);
  }
  assert.match(card, /type="file"/);
  assert.match(card, /MAX_ATTACHMENT_BYTES/);
  assert.match(card, /kind: 'attachment'/);
  assert.match(card, /fileName: file\.name/);
  assert.match(card, /mimeType: file\.type \|\| 'application\/octet-stream'/);
  assert.match(card, /size: file\.size/);
  assert.match(card, /dataBase64,/);
  assert.match(card, /caption: textDraft\.trim\(\) \|\| null/);
  assert.match(card, /request\(messagesPath\(key\)/);
  // Photo file card (View photo full view + Download) goes through the authenticated
  // attachment endpoint (Admin bearer header) as a blob object URL,
  // never a bare unauthenticated src.
  assert.match(card, /\$\{messagesPath\(key\)\}\/\$\{encodeURIComponent\(message\.id\)\}\/attachment/);
  assert.match(card, /fetchAttachmentBlob/);
  assert.match(card, /\{ headers: headers\(\) \}/);
  assert.match(card, /URL\.createObjectURL\(blob\)/);
  assert.match(card, /<img/);
  assert.match(card, /link\.download = meta\.fileName/);
  assert.match(card, /isImageAttachment\(message\)/);
  // Location: current position posted with the location contract,
  // permission/timeout errors surfaced.
  assert.match(card, /navigator\.geolocation\.getCurrentPosition/);
  assert.match(card, /enableHighAccuracy: true/);
  assert.match(card, /kind: 'location'/);
  assert.match(card, /latitude: position\.coords\.latitude/);
  assert.match(card, /longitude: position\.coords\.longitude/);
  assert.match(card, /accuracy: position\.coords\.accuracy/);
  assert.match(card, /capturedAt: new Date\(position\.timestamp\)\.toISOString\(\)/);
  assert.match(card, /Location permission denied/);
  // Location message: embedded Google map (no API key) plus
  // Directions (driving) / Walk (walking) / Open Maps actions;
  // directions omit origin so they start from the viewer's location.
  assert.match(card, /maps\.google\.com\/maps\?q=\$\{coords\}&z=17&output=embed/);
  assert.match(card, /google\.com\/maps\/dir\/\?api=1/);
  assert.match(card, /destination=\$\{coords\}&travelmode=driving/);
  assert.match(card, /destination=\$\{coords\}&travelmode=walking/);
  assert.match(card, /google\.com\/maps\?q=\$\{coords\}/);
  assert.doesNotMatch(card, /maps\/dir\/\?api=1&origin=/);
  assert.match(card, /title=\{`Shared location from/);
  // New kinds flow through reply/DM previews and live socket events.
  assert.match(card, /messagePreview/);
  assert.match(card, /attachment_message_created/);
  assert.match(card, /location_message_created/);
  // Existing surfaces preserved: text, voice recording, live call.
  for (const label of [
    'Type a message', 'Record voice message', 'Stop &amp; send',
    'Live voice call', 'Start call', 'Join call',
  ]) {
    assert.ok(card.includes(label), label);
  }
  assert.match(card, /kind: 'text'/);
  assert.match(card, /kind: 'voice'/);
});

test('Admin Device Groups card: incoming call ringtone/vibration/banner', () => {
  const card = read('ui', 'src', 'components', 'DeviceGroupsAdminCard.tsx');
  for (const label of [
    'startRinging', 'stopRinging', 'ringBeep', 'createOscillator',
    'navigator.vibrate?.([400, 200, 400])', 'navigator.vibrate?.(0)',
    'Incoming call from', 'ringing…', 'ringUnlockedRef',
    "document.addEventListener('pointerdown', unlock",
    'stopRinging(true)', '60000',
  ]) {
    assert.ok(card.includes(label), label);
  }
  // Ring/show incoming before auto-accept join; stop on
  // decline / leave / call end.
  assert.match(card, /startRinging\(incoming\.sessionId\);\s+setInvite\(\(prev\) => \(prev\?\.sessionId === incoming\.sessionId/);
  assert.match(card, /suppressedSessionsRef\.current\.add\(invite\.sessionId\);[\s\S]{0,320}type: 'call_decline'[\s\S]{0,320}stopRinging\(\);/);
});

test('Admin Device Groups card: everyone leaves ends call, clears invite/ringing, Start re-enabled', () => {
  const card = read('ui', 'src', 'components', 'DeviceGroupsAdminCard.tsx');
  for (const label of [
    'endedSessionsRef', 'rememberEndedSession', 'clearCallInviteFor',
    'endedStopsLocalCall', 'pendingJoinRef', 'expectedSessionId',
    "type === 'call_ended'", "type === 'call_state'",
  ]) {
    assert.ok(card.includes(label), label);
  }
  // Inactive call_state (last participant left/disconnected/
  // removed) clears invite+ringing and tears down the local
  // call (participants/callKey/joining), so Start call
  // re-enables instead of a stuck Join/Leave panel.
  assert.match(card, /rememberEndedSession\(call\.sessionId\);[\s\S]{0,200}clearCallInviteFor\(key, call\.sessionId\);[\s\S]{0,160}endedStopsLocalCall\(key, call\.sessionId\)[\s\S]{0,80}stopLocalCall\(\)/);
  assert.match(card, /rememberEndedSession\(sessionId\);[\s\S]{0,240}clearCallInviteFor\(key, sessionId\);[\s\S]{0,120}endedStopsLocalCall\(key, sessionId\)\) stopLocalCall\(\)/);
  // stopLocalCall clears every local call field incl. refs.
  assert.match(card, /setCallKey\(null\);[\s\S]{0,200}pendingJoinRef\.current = null;[\s\S]{0,200}setParticipants\(\[\]\);[\s\S]{0,120}setJoining\(false\)/);
  // Start/Join button is disabled only by joining/in-call/
  // socket, all cleared above; label falls back to Start call.
  assert.match(card, /disabled=\{joining \|\| Boolean\(callKey\) \|\| !socketReady\}/);
  assert.match(card, /callActive \? 'Join call' : 'Start call'/);
  // Stale HTTP snapshot cannot resurrect an ended session, and
  // the group Live badge prefers socket state over group.call.
  assert.match(card, /call\.active && call\.sessionId[\s\S]{0,80}endedSessionsRef\.current\.has\(call\.sessionId\)\) return;/);
  assert.match(card, /callStates\[`group:\$\{group\.id\}`\][\s\S]{0,120}callStates\[`group:\$\{group\.id\}`\]\.active[\s\S]{0,80}group\.call\?\.active/);
  assert.ok(!card.includes(
    'callStates[`group:${group.id}`]?.active || group.call?.active'));
  // Invite/auto-accept join carries its session and aborts if
  // that session ended during the mic/permission prompt, so a
  // finished call is never resurrected as a fresh invite.
  assert.match(card, /joinCall\(key, incoming\.sessionId\)/);
  assert.match(card, /joinCall\(inviteKey, invite\.sessionId\)/);
  assert.match(card, /endedSessionsRef\.current\.has\(expectedSessionId\)[\s\S]{0,200}clearCallInviteFor\(key, expectedSessionId\)/);
  assert.match(card, /endedSessionsRef\.current\.has\(incoming\.sessionId\)/);
  // Socket drop clears invite/ringing/local call; a stale
  // socket closing after reconnect clears nothing.
  assert.match(card, /socketRef\.current && socketRef\.current !== socket\) return;/);
  assert.match(card, /clearCallInviteFor\([\s\S]{0,320}stopRinging\(\);[\s\S]{0,80}if \(callKeyRef\.current\) stopLocalCall\(\);/);
  // A bad signal / other-room error does not end the local call.
  assert.match(card, /code !== 'bad_signal'/);
  // call_joined after local teardown leaves at once instead of
  // lingering as a zombie participant in an ended-looking call.
  assert.match(card, /type === 'call_joined'\) \{\s+if \(!callKeyRef\.current\) \{[\s\S]{0,600}type: 'call_leave'/);
});

test('Admin Device Groups card: new-message popup notifications', () => {
  const card = read('ui', 'src', 'components', 'DeviceGroupsAdminCard.tsx');
  for (const label of [
    'showMessageToast', 'Enable notifications',
    'Notification.requestPermission', 'new Notification(',
    'navigator.vibrate?.([80])', 'openConversation',
    'Dismiss notification', 'attachment_message_created',
    'location_message_created',
  ]) {
    assert.ok(card.includes(label), label);
  }
  // Own = sender is Admin (never socket chat.mine, which was
  // sender-relative and suppressed every popup); popup even for
  // the auto-selected conversation, deduped by message id.
  assert.match(card, /const own = chat\.senderKind === 'admin'/);
  assert.match(card, /seenToastIdsRef/);
  assert.ok(!card.includes('else if (!chat.mine)'));
});
