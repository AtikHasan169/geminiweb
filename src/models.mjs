// Model catalog for geminiweb — the same friendly IDs geminiwebapi exposes,
// with the same upstream identities. The Go backend only knows its own
// model ids: canonical entries are sent as-is, but aliases, the auto entry
// and the live-picker pins are friendly names that must be translated to
// the canonical entry sharing their upstream hex id (see binaryModelFor).
// The binary rejects anything else with "unknown model: <id>".
//
// Canonical upstream hex ids are kept for that translation (the Python
// implementation addressed Gemini Web by hex id in a request header; the
// binary takes the friendly name). isAlias entries are compat names that
// deliberately resolve to another model: gemini-2.5-flash -> 3.6 Flash,
// gemini-3.0-flash -> 4 Hydrogen, gemini-2.5-pro -> 4 Neon,
// gemini-3.0-pro -> 4 Carbon. gemini-auto is unpinned by design.

export const THINKING_MODES = [
  { id: 'off', label: 'Off (Direct Fast)', upstreamFlag: 1 },
  { id: 'auto', label: 'Auto (Model Native)', upstreamFlag: 2 },
  { id: 'minimal', label: 'Minimal', upstreamFlag: 1 },
  { id: 'low', label: 'Low', upstreamFlag: 1 },
  { id: 'medium', label: 'Medium', upstreamFlag: 4 },
  { id: 'high', label: 'High', upstreamFlag: 2 },
];

const THINKING_MODE_ALIASES = {
  off: 'off', none: 'off', false: 'off', 0: 'off', disabled: 'off',
  minimal: 'minimal', min: 'minimal',
  low: 'low', fast: 'low', light: 'low',
  medium: 'medium', med: 'medium', standard: 'medium', balanced: 'medium',
  high: 'high', deep: 'high', extended: 'high', max: 'high', true: 'high', 1: 'high', enabled: 'high',
  auto: 'auto', adaptive: 'auto', default: 'auto',
};

export function normalizeThinkingMode(value) {
  if (value === undefined || value === null || value === '') return 'auto';
  if (typeof value === 'boolean') return value ? 'high' : 'off';
  const key = String(value).trim().toLowerCase();
  if (key in THINKING_MODE_ALIASES) return THINKING_MODE_ALIASES[key];
  return 'auto';
}

function categoryFor(id, displayName) {
  const hay = `${id} ${displayName}`.toLowerCase();
  if (hay.includes('carbon') || hay.includes('argon') || hay.includes('research')) return 'research';
  if (hay.includes('thinking') || hay.includes('reasoning')) return 'thinking';
  if (hay.includes('flash') || hay.includes('hydrogen') || hay.includes('lite')) return 'flash';
  if (hay.includes('pro') || hay.includes('neon')) return 'pro';
  return 'other';
}

// [id, displayName, upstreamModelId (hex), modelNumber, aliases, isAlias, description]
const CATALOG_ROWS = [
  ['gemini-3.6-flash', 'Gemini 3.6 Flash', 'fbb127bbb056c959', 1, [], false, 'Fast flagship flash model.'],
  ['gemini-auto', 'Gemini Auto', 'fbb127bbb056c959', 1, ['auto', 'default'], false, 'Automatic model routing.'],
  ['gemini-3.5-flash-lite', 'Gemini 3.5 Flash-Lite', 'cf41b0e0dd7d53e5', 6, ['flash-lite', 'lite'], false, 'Lightweight fast model; used for OCR.'],
  ['gemini-4-hydrogen', 'Gemini 4 Hydrogen (3.8 Flash)', '56fdd199312815e2', 1, ['hydrogen', 'gemini-3.8-flash', '3.8-flash', 'gemini-3.7-flash', 'thinking', 'gemini-thinking'], false, 'Thinking model with extended reasoning.'],
  ['gemini-4-neon', 'Gemini 4 Neon (3.1 Pro)', 'e6fa609c3fa255c0', 3, ['neon', 'pro', 'gemini-3.1-pro', '3.1-pro'], false, 'Pro-class model.'],
  ['gemini-4-carbon', 'Gemini 4 Carbon (4 Argon)', '95a4c0abcba24364', 8, ['carbon', 'argon', 'gemini-4-argon', 'deep-research'], false, 'Deep research model.'],
  ['gemini-2.5-flash', 'Gemini 2.5 Flash (→ 3.6 Flash)', 'fbb127bbb056c959', 1, [], true, 'Compatibility name — answers as Gemini 3.6 Flash by design.'],
  ['gemini-3.0-flash', 'Gemini 3.0 Flash (→ 4 Hydrogen)', '56fdd199312815e2', 1, [], true, 'Compatibility name — answers as Gemini 4 Hydrogen by design.'],
  ['gemini-2.5-pro', 'Gemini 2.5 Pro (→ 4 Neon)', 'e6fa609c3fa255c0', 3, [], true, 'Compatibility name — answers as Gemini 4 Neon by design.'],
  ['gemini-3.0-pro', 'Gemini 3.0 Pro (→ 4 Carbon)', '95a4c0abcba24364', 8, [], true, 'Compatibility name — answers as Gemini 4 Carbon by design.'],
  ['gemini-everyday-help', 'Everyday help', '56fdd199312815e2', 1, [], false, 'Live-picker pin — Everyday help uses Hydrogen.'],
  ['gemini-deeper-analysis-neon', 'Deeper analysis', 'e6fa609c3fa255c0', 3, [], false, 'Live-picker pin — Deeper analysis uses Neon.'],
  ['gemini-code-and-complex-work-carbon', 'Code and complex work', '95a4c0abcba24364', 8, [], false, 'Live-picker pin — Code and complex work uses Carbon.'],
];

export const CATALOG = CATALOG_ROWS.map(([id, displayName, upstreamModelId, modelNumber, aliases, isAlias, description]) => {
  const category = categoryFor(id, displayName);
  return {
    id,
    displayName,
    category,
    supportsThinking: true,
    thinkingModes: THINKING_MODES.map((m) => m.id),
    defaultThinkingMode: (category === 'thinking' || category === 'pro' || category === 'research') ? 'high' : 'off',
    upstreamModelId,
    modelNumber,
    liveDiscovered: false,
    supportsVision: true,
    protocols: ['multipart', 'openai', 'claude', 'gemini'],
    isAvailable: true,
    isAlias,
    aliases,
    description,
  };
});

export const DEFAULT_MODEL_ID = 'gemini-3.6-flash';
export const FALLBACK_MODEL_ID = 'gemini-3.6-flash';

const BY_ID = new Map(CATALOG.map((m) => [m.id.toLowerCase(), m]));
const BY_ALIAS = new Map();
for (const m of CATALOG) {
  for (const a of m.aliases) BY_ALIAS.set(a.toLowerCase(), m);
}

// Naturally-thinking models (used by the `auto` thinking mode).
function isNaturallyThinking(model) {
  const hay = `${model.id} ${model.displayName}`.toLowerCase();
  if (hay.includes('auto')) return false;
  return /(thinking|reasoning|pro|neon|research|carbon|argon)/.test(hay) &&
    !/flash-only/.test(hay);
}

// Resolve a user-supplied model name to a catalog entry.
// Match order (mirrors geminiwebapi): exact id -> alias -> strip -thinking
// suffix / substring -> keyword fallbacks -> default.
export function selectModel(requested, liveModels = []) {
  const pool = [...CATALOG];
  for (const live of liveModels) {
    if (!live || typeof live.id !== 'string') continue;
    if (!BY_ID.has(live.id.toLowerCase()) && !pool.some((m) => m.id === live.id)) {
      pool.push({
        id: live.id,
        displayName: live.displayName || live.id,
        category: categoryFor(live.id, live.displayName || live.id),
        supportsThinking: true,
        thinkingModes: THINKING_MODES.map((m) => m.id),
        defaultThinkingMode: 'off',
        upstreamModelId: '',
        modelNumber: 0,
        liveDiscovered: true,
        supportsVision: true,
        protocols: ['multipart', 'openai', 'claude', 'gemini'],
        isAvailable: true,
        isAlias: false,
        aliases: [],
        description: '',
      });
    }
  }

  const raw = (requested === undefined || requested === null) ? '' : String(requested).trim();
  const lower = raw.toLowerCase();

  if (!lower || lower === 'auto' || lower === 'default' || lower === 'gemini-auto') {
    return pool.find((m) => m.id === 'gemini-auto') || pool[0];
  }
  if (lower === 'gemini-advanced') return selectModel('gemini-pro', liveModels);

  const exact = BY_ID.get(lower);
  if (exact) return exact;
  const alias = BY_ALIAS.get(lower);
  if (alias) return alias;

  const stripped = lower.replace(/-thinking(-medium)?$/, '');
  const strippedExact = BY_ID.get(stripped);
  if (strippedExact) return strippedExact;

  const sub = pool.find((m) =>
    m.id.toLowerCase().includes(lower) ||
    m.displayName.toLowerCase().includes(lower));
  if (sub) return sub;

  if (lower.includes('lite')) {
    const lite = pool.find((m) => m.id === 'gemini-3.5-flash-lite');
    if (lite) return lite;
  }
  if (/(pro|neon|carbon|argon)/.test(lower)) {
    const pro = pool.find((m) => m.category === 'pro' || m.category === 'research');
    if (pro) return pro;
  }
  if (lower.includes('thinking')) {
    const th = pool.find((m) => m.category === 'thinking' || m.category === 'pro');
    if (th) return th;
  }
  if (/(flash|hydrogen)/.test(lower)) {
    const fl = pool.find((m) => m.category === 'flash');
    if (fl) return fl;
  }
  return pool.find((m) => m.id === FALLBACK_MODEL_ID) || pool[0];
}

// Resolve the thinking mode + whether thinking is enabled for a request,
// mirroring geminiwebapi's rules.
export function resolveThinking(model, requestedMode) {
  let mode = normalizeThinkingMode(requestedMode);
  if (mode === 'auto') {
    mode = isNaturallyThinking(model) ? 'high' : 'off';
  }
  const thinkingEnabled = mode !== 'off';
  return { mode, thinkingEnabled };
}

// Map a resolved thinking mode to the OpenAI reasoning_effort the Go binary
// understands, and to the model id the binary expects (magpie twin routing:
// medium -> <model>-thinking-medium, high -> <model>-thinking).
export function binaryModelFor(model, thinkingMode, binaryModelIds = null) {
  // The binary only knows its own model ids (its /v1/models list). Friendly
  // names that are not on that list — gemini-auto, the compat aliases and
  // the live-picker pins — share an upstream hex id with the canonical
  // model they stand for, so translate to that canonical entry first.
  // Without this the binary answers "unknown model: gemini-auto".
  let id = model.id;
  if (model.upstreamModelId) {
    const canonical = CATALOG.find((m) =>
      m.upstreamModelId === model.upstreamModelId && !m.isAlias && m.id !== 'gemini-auto');
    if (canonical) id = canonical.id;
  }
  let reasoningEffort = 'none';
  if (thinkingMode === 'minimal') reasoningEffort = 'minimal';
  else if (thinkingMode === 'low') reasoningEffort = 'low';
  else if (thinkingMode === 'medium') {
    reasoningEffort = 'medium';
    const twin = `${id}-thinking-medium`;
    if (!binaryModelIds || binaryModelIds.includes(twin)) id = twin;
  } else if (thinkingMode === 'high') {
    reasoningEffort = 'high';
    const twin = `${id}-thinking`;
    if (!binaryModelIds || binaryModelIds.includes(twin)) id = twin;
  }
  return { id, reasoningEffort };
}

// Public model object for /api/models (drops internal fields).
export function publicModel(model, usage = undefined) {
  const { aliases, ...rest } = model;
  const out = { ...rest };
  if (usage) out.usage = usage;
  return out;
}

// Merge the binary's live model list into the catalog for /api/models.
// Hides thinking twins from the listing (they surface as variants).
export function mergeLiveModels(binaryIds) {
  const live = [];
  const seen = new Set();
  for (const rawId of binaryIds || []) {
    if (typeof rawId !== 'string' || !rawId.startsWith('gemini-')) continue;
    if (/-thinking(-medium)?$/.test(rawId)) continue;
    if (seen.has(rawId)) continue;
    seen.add(rawId);
    live.push(rawId);
  }
  const models = CATALOG.map((m) => ({
    ...m,
    liveDiscovered: live.includes(m.id),
  }));
  for (const id of live) {
    if (!BY_ID.has(id.toLowerCase())) {
      models.push({
        id,
        displayName: id,
        category: categoryFor(id, id),
        supportsThinking: true,
        thinkingModes: THINKING_MODES.map((m) => m.id),
        defaultThinkingMode: 'off',
        upstreamModelId: '',
        modelNumber: 0,
        liveDiscovered: true,
        supportsVision: true,
        protocols: ['multipart', 'openai', 'claude', 'gemini'],
        isAvailable: true,
        isAlias: false,
        description: '',
      });
    }
  }
  return models;
}
