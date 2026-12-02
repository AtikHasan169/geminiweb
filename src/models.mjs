// Model catalog for geminiweb — identical ids, aliases, descriptions and
// selection rules to geminiwebapi's REAL_GEMINI_WEB_MODELS /
// _select_target_model. The Go backend only knows its own model ids:
// aliases, the auto entry and the live-picker pins are friendly names that
// must be translated to the canonical entry sharing their upstream hex id
// (see binaryModelFor). The binary rejects anything else.

export const THINKING_MODES = [
  { id: 'off', label: 'Off (Direct Fast)', description: 'Low/off reasoning effort (upstream wire level 1) for lowest latency.', upstreamFlag: 1 },
  { id: 'auto', label: 'Auto (Model Native)', description: "Uses each model's native Gemini Web reasoning mode (level 2 for Thinking/Pro, level 1 for Flash).", upstreamFlag: 2 },
  { id: 'minimal', label: 'Minimal (Quick Check)', description: 'Uses fast reasoning effort (upstream wire level 1) with concise verification.', upstreamFlag: 1 },
  { id: 'low', label: 'Low (Fast Thinking)', description: 'Maps to ntthanh2603 low effort (upstream wire level 1).', upstreamFlag: 1 },
  { id: 'medium', label: 'Medium (Standard Thinking)', description: 'Maps to ntthanh2603 medium effort (upstream wire level 4).', upstreamFlag: 4 },
  { id: 'high', label: 'High (Deep Think)', description: 'Maps to ntthanh2603 high effort (upstream wire level 2) with full thought summary extraction.', upstreamFlag: 2 },
];

const ALL_THINKING_MODE_IDS = THINKING_MODES.map((m) => m.id);
const ALL_PROTOCOLS = ['multipart', 'openai', 'claude', 'gemini'];

const THINKING_MODE_ALIASES = {
  off: 'off', none: 'off', false: 'off', 0: 'off', disabled: 'off',
  minimal: 'minimal', min: 'minimal',
  low: 'low', fast: 'low', light: 'low',
  medium: 'medium', med: 'medium', standard: 'medium', balanced: 'medium',
  high: 'high', deep: 'high', extended: 'high', max: 'high', true: 'high', 1: 'high', enabled: 'high',
  auto: 'auto', adaptive: 'auto', default: 'auto',
};

// geminiwebapi normalize_thinking_mode(raw, fallback_boolean)
export function normalizeThinkingMode(value, fallbackBoolean = null) {
  if (typeof value === 'boolean') return value ? 'high' : 'off';
  const key = String(value ?? '').trim().toLowerCase();
  if (key in THINKING_MODE_ALIASES) return THINKING_MODE_ALIASES[key];
  if (fallbackBoolean !== null && fallbackBoolean !== undefined) {
    return fallbackBoolean ? 'high' : 'off';
  }
  return 'auto';
}

export function classifyCategory(name) {
  const lower = String(name || '').toLowerCase();
  if (lower.includes('research') || lower.includes('carbon') || lower.includes('argon')) return 'research';
  if (lower.includes('thinking') || lower.includes('reasoning')) return 'thinking';
  if (lower.includes('flash') || lower.includes('hydrogen') || lower.includes('lite')) return 'flash';
  if (lower.includes('pro') || lower.includes('neon') || lower.includes('advanced') || lower.includes('ultra')) return 'pro';
  return 'other';
}

function defaultThinkingModeForCategory(category) {
  return ['thinking', 'pro', 'research'].includes(category) ? 'high' : 'off';
}

// [id, displayName, upstreamModelId, modelNumber, aliases, description]
const CATALOG_ROWS = [
  ['gemini-3.6-flash', 'Gemini 3.6 Flash', 'fbb127bbb056c959', 1,
    ['fbb127bbb056c959', 'gemini-3.6-flash', '3.6-flash', 'flash', 'gemini-flash'],
    'Fallback Flash model profile (live otAQ7b account models take priority when cookies are connected).'],
  ['gemini-auto', 'Gemini Auto', 'fbb127bbb056c959', 1,
    ['gemini-auto', 'auto', 'default'],
    'Adaptive Gemini Web router (fast direct mode by default; uses account Auto model when available via otAQ7b).'],
  ['gemini-3.5-flash-lite', 'Gemini 3.5 Flash-Lite', 'cf41b0e0dd7d53e5', 6,
    ['cf41b0e0dd7d53e5', 'gemini-3.5-flash-lite', '3.5-flash-lite', 'flash-lite', 'gemini-flash-lite', 'lite'],
    'Ultra-fast ~1s lightweight multimodal & captcha OCR model on Gemini Web (zexadev Nov 2026 upstream ID cf41b0e0dd7d53e5, mode #6).'],
  ['gemini-4-hydrogen', 'Gemini 4 Hydrogen (3.8 Flash)', '56fdd199312815e2', 1,
    ['56fdd199312815e2', 'gemini-4-hydrogen', '4-hydrogen', 'hydrogen', 'gemini-3.8-flash', '3.8-flash', 'gemini-3.7-flash', '3.7-flash', 'thinking', 'gemini-thinking'],
    'High-speed signed-in multimodal & reasoning model on Gemini Web (zexadev Nov 2026 upstream ID 56fdd199312815e2, mode #1).'],
  ['gemini-4-neon', 'Gemini 4 Neon (3.1 Pro)', 'e6fa609c3fa255c0', 3,
    ['e6fa609c3fa255c0', 'gemini-4-neon', '4-neon', 'neon', 'gemini-3.1-pro', '3.1-pro', 'pro', 'gemini-pro', 'gemini-3.0-flash-thinking', '3.0-flash-thinking', 'gemini-3-thinking'],
    'Deeper multi-step analysis, coding, and reasoning model replacing 3.1 Pro (zexadev Nov 2026 upstream ID e6fa609c3fa255c0, mode #3).'],
  ['gemini-4-carbon', 'Gemini 4 Carbon (4 Argon)', '95a4c0abcba24364', 8,
    ['95a4c0abcba24364', 'gemini-4-carbon', '4-carbon', 'carbon', 'gemini-4-argon', '4-argon', 'argon', 'gemini-deep-research', 'deep-research'],
    'Flagship complex reasoning, deep research, and architecture model (zexadev Nov 2026 upstream ID 95a4c0abcba24364, mode #8).'],
  ['gemini-2.5-flash', 'Gemini 2.5 Flash (→ 3.6 Flash)', 'fbb127bbb056c959', 1,
    ['gemini-2.5-flash', '2.5-flash'],
    'Compatible alias routed to live Gemini 3.6 Flash (upstream ID fbb127bbb056c959, mode #1).'],
  ['gemini-3.0-flash', 'Gemini 3.0 Flash (→ 4 Hydrogen)', '56fdd199312815e2', 1,
    ['gemini-3.0-flash', '3.0-flash', 'gemini-3-flash'],
    'Compatible alias routed to live Gemini 4 Hydrogen / 3.8 Flash (upstream ID 56fdd199312815e2, mode #1).'],
  ['gemini-2.5-pro', 'Gemini 2.5 Pro (→ 4 Neon)', 'e6fa609c3fa255c0', 3,
    ['gemini-2.5-pro', '2.5-pro'],
    'Compatible alias routed to live Gemini 4 Neon / 3.1 Pro (upstream ID e6fa609c3fa255c0, mode #3).'],
  ['gemini-3.0-pro', 'Gemini 3.0 Pro (→ 4 Carbon)', '95a4c0abcba24364', 8,
    ['gemini-3.0-pro', '3.0-pro', 'gemini-3-pro'],
    'Compatible alias routed to live Gemini 4 Carbon / 4 Argon (upstream ID 95a4c0abcba24364, mode #8).'],
  ['gemini-everyday-help', 'Everyday help', '56fdd199312815e2', 1,
    ['gemini-everyday-help'],
    'Live Gemini Web picker entry (upstream ID 56fdd199312815e2, mode #1).'],
  ['gemini-deeper-analysis-neon', 'Deeper analysis', 'e6fa609c3fa255c0', 3,
    ['gemini-deeper-analysis-neon'],
    'Live Gemini Web picker entry (upstream ID e6fa609c3fa255c0, mode #3).'],
  ['gemini-code-and-complex-work-carbon', 'Code and complex work', '95a4c0abcba24364', 8,
    ['gemini-code-and-complex-work-carbon'],
    'Live Gemini Web picker entry (upstream ID 95a4c0abcba24364, mode #8).'],
];

export const CATALOG = CATALOG_ROWS.map(([id, displayName, upstreamModelId, modelNumber, aliases, description]) => {
  const category = classifyCategory(`${id} ${displayName} ${description}`);
  return {
    id,
    displayName,
    category,
    supportsThinking: true,
    thinkingModes: [...ALL_THINKING_MODE_IDS],
    defaultThinkingMode: defaultThinkingModeForCategory(category),
    upstreamModelId,
    modelNumber,
    liveDiscovered: false,
    supportsVision: true,
    protocols: [...ALL_PROTOCOLS],
    isAvailable: true,
    isAlias: displayName.includes('→'),
    aliases,
    description,
  };
});

export const DEFAULT_MODEL_ID = 'gemini-3.6-flash';
export const FALLBACK_MODEL_ID = 'gemini-3.6-flash';

function liveEntry(live) {
  const id = typeof live === 'string' ? live : live.id;
  const known = CATALOG.find((m) => m.id.toLowerCase() === String(id).toLowerCase());
  if (known) return { ...known, liveDiscovered: true };
  const displayName = (typeof live === 'object' && live.displayName) || id;
  const description = (typeof live === 'object' && live.description) || '';
  const category = classifyCategory(`${id} ${displayName} ${description}`);
  return {
    id,
    displayName,
    category,
    supportsThinking: true,
    thinkingModes: [...ALL_THINKING_MODE_IDS],
    defaultThinkingMode: defaultThinkingModeForCategory(category),
    upstreamModelId: (typeof live === 'object' && live.upstreamModelId) || '',
    modelNumber: (typeof live === 'object' && live.modelNumber) || 1,
    liveDiscovered: true,
    supportsVision: true,
    protocols: [...ALL_PROTOCOLS],
    isAvailable: true,
    isAlias: false,
    aliases: [],
    description: description ||
      `Live Google account model (upstream ID ${(typeof live === 'object' && live.upstreamModelId) || id}, mode #${(typeof live === 'object' && live.modelNumber) || 1}).`,
  };
}

function candidatePool(liveModels = []) {
  const pool = [...CATALOG];
  const seenIds = new Set(pool.map((m) => m.upstreamModelId.toLowerCase()).filter(Boolean));
  const seenNames = new Set(pool.map((m) => m.id.toLowerCase()));
  for (const live of liveModels || []) {
    if (!live) continue;
    const entry = liveEntry(live);
    const lid = String(entry.upstreamModelId || '').toLowerCase();
    const lname = entry.id.toLowerCase();
    if (lid && !seenIds.has(lid) && !seenNames.has(lname)) {
      pool.push(entry);
      seenIds.add(lid);
      seenNames.add(lname);
    } else if (!lid && !seenNames.has(lname)) {
      pool.push(entry);
      seenNames.add(lname);
    }
  }
  return pool;
}

function hayOf(model) {
  return `${model.id} ${model.displayName}`.toLowerCase();
}

// geminiwebapi _select_target_model, returning the same tuple fields.
export function selectTargetModel(requested, thinkingModeInput = null, legacyThinkingFlag = null, liveModels = []) {
  const candidates = candidatePool(liveModels);
  const reqRaw = String(requested ?? '').trim().toLowerCase();
  const lookup = reqRaw === 'gemini-advanced' ? 'gemini-pro' : reqRaw;
  const resolvedMode = normalizeThinkingMode(thinkingModeInput, legacyThinkingFlag);

  let matched = null;
  if (!lookup || ['default', 'auto', 'gemini-auto'].includes(lookup)) {
    matched = candidates.find((m) => m.id.toLowerCase() === 'gemini-auto') || candidates[0] || null;
  } else {
    matched = candidates.find((m) =>
      lookup === m.id.toLowerCase() || lookup === String(m.upstreamModelId || '').toLowerCase()) || null;
    if (!matched) {
      matched = candidates.find((m) =>
        (m.aliases || []).map((a) => a.toLowerCase()).includes(lookup)) || null;
    }
    if (!matched) {
      const norm = lookup.endsWith('-thinking') ? lookup.slice(0, -9) : lookup;
      matched = candidates.find((m) => {
        const aliases = (m.aliases || []).map((a) => a.toLowerCase());
        return m.id.toLowerCase() === norm || aliases.includes(norm) || hayOf(m).includes(lookup);
      }) || null;
      if (!matched) {
        matched = candidates.find((m) => hayOf(m).includes(norm)) || null;
      }
    }
    if (!matched) {
      if (lookup.includes('lite')) {
        matched = candidates.find((m) => hayOf(m).includes('lite')) || null;
      } else if (['pro', 'neon', 'carbon', 'argon'].some((k) => lookup.includes(k))) {
        matched = candidates.find((m) =>
          ['pro', 'research'].includes(classifyCategory(hayOf(m)))) || null;
      } else if (lookup.includes('thinking')) {
        matched = candidates.find((m) =>
          ['thinking', 'pro'].includes(classifyCategory(hayOf(m)))) || null;
      } else if (lookup.includes('flash') || lookup.includes('hydrogen')) {
        matched = candidates.find((m) => classifyCategory(hayOf(m)) === 'flash') || candidates[0] || null;
      }
    }
  }

  let selected = matched || candidates[0] || CATALOG[0];
  const hay = hayOf(selected);
  const isAutoModel = hay.includes('auto');
  const isFlashWithoutThinking = hay.includes('flash') && !hay.includes('thinking');
  const isNaturallyThinking = !isFlashWithoutThinking && !isAutoModel &&
    ['thinking', 'reasoning', 'pro', 'neon', 'research', 'carbon', 'argon']
      .some((k) => hay.includes(k));

  if (['minimal', 'low'].includes(resolvedMode)) {
    if (!lookup || ['auto', 'gemini-auto'].includes(lookup)) {
      const deep = candidates.find((m) => {
        const h = hayOf(m);
        return h.includes('flash') && h.includes('thinking');
      });
      if (deep) selected = deep;
    }
  } else if (resolvedMode === 'high') {
    if (!lookup || ['auto', 'gemini-auto', 'thinking', 'gemini-thinking'].includes(lookup)) {
      const deep = candidates.find((m) => hayOf(m).includes('thinking')) ||
        candidates.find((m) => hayOf(m).includes('pro'));
      if (deep) selected = deep;
    }
  }

  let wire;
  if (['off', 'low', 'minimal'].includes(resolvedMode)) wire = 1;
  else if (resolvedMode === 'medium') wire = 4;
  else if (resolvedMode === 'high') wire = 2;
  else wire = (isNaturallyThinking || lookup.includes('thinking')) ? 2 : 1;

  return {
    model: selected,
    activeModel: selected.id || 'gemini-2.5-flash',
    thinkingEnabled: wire !== 1,
    mode: resolvedMode,
    wire,
    lookup,
  };
}

export function selectModel(requested, liveModels = []) {
  return selectTargetModel(requested, null, null, liveModels).model;
}

// Thinking resolution for an already-selected model (identity OCR path).
export function resolveThinking(model, requestedMode, lookup = '') {
  const mode = normalizeThinkingMode(requestedMode);
  const hay = hayOf(model);
  const isAutoModel = hay.includes('auto');
  const isFlashWithoutThinking = hay.includes('flash') && !hay.includes('thinking');
  const isNaturallyThinking = !isFlashWithoutThinking && !isAutoModel &&
    ['thinking', 'reasoning', 'pro', 'neon', 'research', 'carbon', 'argon']
      .some((k) => hay.includes(k));
  let wire;
  if (['off', 'low', 'minimal'].includes(mode)) wire = 1;
  else if (mode === 'medium') wire = 4;
  else if (mode === 'high') wire = 2;
  else wire = (isNaturallyThinking || String(lookup).includes('thinking')) ? 2 : 1;
  return { mode, thinkingEnabled: wire !== 1, wire };
}

// Map a resolved thinking mode to the binary's model id + reasoning_effort
// (magpie twin routing: medium -> <model>-thinking-medium,
// high/auto-with-thinking -> <model>-thinking).
export function binaryModelFor(model, thinkingMode, binaryModelIds = null, thinkingEnabled = null) {
  let id = model.id;
  if (model.upstreamModelId) {
    const canonical = CATALOG.find((m) =>
      m.upstreamModelId === model.upstreamModelId && !m.isAlias && m.id !== 'gemini-auto');
    if (canonical) id = canonical.id;
  }
  let effective = thinkingMode;
  if (effective === 'auto') effective = thinkingEnabled ? 'high' : 'off';
  let reasoningEffort = 'none';
  if (effective === 'minimal') reasoningEffort = 'minimal';
  else if (effective === 'low') reasoningEffort = 'low';
  else if (effective === 'medium') {
    reasoningEffort = 'medium';
    const twin = `${id}-thinking-medium`;
    if (!binaryModelIds || binaryModelIds.includes(twin)) id = twin;
  } else if (effective === 'high') {
    reasoningEffort = 'high';
    const twin = `${id}-thinking`;
    if (!binaryModelIds || binaryModelIds.includes(twin)) id = twin;
  }
  return { id, reasoningEffort };
}

// Public model object for /api/models (exact geminiwebapi key set/order).
export function publicModel(model, usage = undefined) {
  const out = {
    id: model.id,
    displayName: model.displayName,
    category: model.category,
    supportsThinking: true,
    thinkingModes: [...ALL_THINKING_MODE_IDS],
    defaultThinkingMode: model.defaultThinkingMode,
    upstreamModelId: model.upstreamModelId,
    modelNumber: model.modelNumber,
    liveDiscovered: Boolean(model.liveDiscovered),
    supportsVision: true,
    protocols: [...ALL_PROTOCOLS],
    isAvailable: model.isAvailable !== false,
    isAlias: Boolean(model.isAlias),
    description: model.description || '',
  };
  if (usage) out.usage = usage;
  return out;
}

// geminiwebapi _build_public_models_from_client: when live discovery
// returns models, the list is ONLY those (+ gemini-auto appended);
// otherwise the static catalog. Binary thinking twins are hidden.
export function buildPublicModels(binaryIds) {
  const live = [];
  const seen = new Set();
  for (const rawId of binaryIds || []) {
    if (typeof rawId !== 'string' || !rawId.startsWith('gemini-')) continue;
    if (/-thinking(-medium)?$/.test(rawId)) continue;
    if (seen.has(rawId.toLowerCase())) continue;
    seen.add(rawId.toLowerCase());
    live.push(rawId);
  }
  if (!live.length) return CATALOG.map((m) => ({ ...m }));
  const models = live.map((id) => liveEntry(id));
  if (!seen.has('gemini-auto')) {
    const primary = models[0];
    models.push({
      id: 'gemini-auto',
      displayName: 'Gemini Auto (Fast Router)',
      category: 'other',
      supportsThinking: true,
      thinkingModes: [...ALL_THINKING_MODE_IDS],
      defaultThinkingMode: 'off',
      upstreamModelId: primary.upstreamModelId,
      modelNumber: primary.modelNumber,
      liveDiscovered: primary.liveDiscovered,
      supportsVision: true,
      protocols: [...ALL_PROTOCOLS],
      isAvailable: primary.isAvailable,
      isAlias: true,
      aliases: ['gemini-auto', 'auto', 'default'],
      description: `Routes automatically via ${primary.displayName} (fast direct mode unless deeper thinking is requested).`,
    });
  }
  return models;
}

export const mergeLiveModels = buildPublicModels;
