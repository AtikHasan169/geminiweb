// Usage tracking + rate limits for geminiweb.
// In-memory counters persisted to data/usage.json (storageBackend "file").
// Shape mirrors geminiwebapi's usage snapshot so the playground and clients
// see the same fields.
import fs from 'node:fs';
import { dataPath, RATE_LIMITS, MODEL_RATE_DEFAULTS } from './config.mjs';

const DAY_MS = 24 * 60 * 60 * 1000;

function defaultModelLimits(modelId) {
  for (const [re, [rpm, rpd]] of MODEL_RATE_DEFAULTS) {
    if (re.test(modelId)) return { rpmLimit: rpm, rpdLimit: rpd };
  }
  return { rpmLimit: 30, rpdLimit: 500 };
}

function emptyState() {
  return {
    config: {
      enabled: true,
      rpmLimit: RATE_LIMITS.rpm,
      rpdLimit: RATE_LIMITS.rpd,
      tpmLimit: RATE_LIMITS.tpm,
      tpdLimit: RATE_LIMITS.tpd,
      modelLimits: {},
    },
    updatedAt: new Date().toISOString(),
    currentDayUtc: utcDay(new Date()),
    minuteStart: minuteStart(new Date()),
    global: {
      requestsThisMinute: 0,
      requestsToday: 0,
      tokensThisMinute: 0,
      tokensToday: 0,
      totalRequestsAllTime: 0,
    },
    models: {},
  };
}

function utcDay(d) {
  return d.toISOString().slice(0, 10);
}

function minuteStart(d) {
  const m = new Date(d);
  m.setSeconds(0, 0);
  return m.getTime();
}

class Usage {
  constructor() {
    this.file = dataPath('usage.json');
    this.state = this.load();
  }

  load() {
    try {
      const raw = fs.readFileSync(this.file, 'utf8');
      const parsed = JSON.parse(raw);
      if (parsed && parsed.global && parsed.config) return parsed;
    } catch {
      // missing/corrupt -> fresh state
    }
    return emptyState();
  }

  save() {
    try {
      this.state.updatedAt = new Date().toISOString();
      fs.mkdirSync(dataPath('.'), { recursive: true });
      fs.writeFileSync(this.file, JSON.stringify(this.state));
    } catch {
      // persistence is best-effort; counters still work in memory
    }
  }

  rollover(now = new Date()) {
    const day = utcDay(now);
    if (this.state.currentDayUtc !== day) {
      this.state.currentDayUtc = day;
      this.state.global.requestsToday = 0;
      this.state.global.tokensToday = 0;
      for (const m of Object.values(this.state.models)) {
        m.requestsToday = 0;
        m.promptTokensToday = 0;
        m.completionTokensToday = 0;
        m.reasoningTokensToday = 0;
        m.totalTokensToday = 0;
      }
    }
    const minute = minuteStart(now);
    if (this.state.minuteStart !== minute) {
      this.state.minuteStart = minute;
      this.state.global.requestsThisMinute = 0;
      this.state.global.tokensThisMinute = 0;
      for (const m of Object.values(this.state.models)) {
        m.requestsThisMinute = 0;
      }
    }
  }

  modelEntry(modelId) {
    if (!this.state.models[modelId]) {
      const limits = defaultModelLimits(modelId);
      this.state.models[modelId] = {
        modelId,
        requestsThisMinute: 0,
        requestsToday: 0,
        rpmLimit: limits.rpmLimit,
        rpdLimit: limits.rpdLimit,
        promptTokensToday: 0,
        completionTokensToday: 0,
        reasoningTokensToday: 0,
        totalTokensToday: 0,
        totalRequestsAllTime: 0,
        lastUsedAt: null,
      };
    }
    return this.state.models[modelId];
  }

  // Returns null when allowed, or { scope, retryAfter, detail } when limited.
  checkAndReserve(modelId, promptTokens = 0) {
    if (!this.state.config.enabled) return null;
    this.rollover();
    const cfg = this.state.config;
    const g = this.state.global;
    const now = Date.now();
    const minuteResetSeconds = Math.max(1, Math.ceil((this.state.minuteStart + 60_000 - now) / 1000));
    const dayResetSeconds = Math.max(1, Math.ceil((Date.parse(this.state.currentDayUtc + 'T00:00:00Z') + DAY_MS - now) / 1000));

    const fail = (scope, retryAfter, detail) => ({ scope, retryAfter, detail, minuteResetSeconds, dayResetSeconds });

    if (g.requestsThisMinute + 1 > cfg.rpmLimit) {
      return fail('global-rpm', minuteResetSeconds, `Global requests per minute limit (${cfg.rpmLimit}) exceeded.`);
    }
    if (g.requestsToday + 1 > cfg.rpdLimit) {
      return fail('global-rpd', dayResetSeconds, `Global requests per day limit (${cfg.rpdLimit}) exceeded.`);
    }
    if (g.tokensThisMinute + promptTokens > cfg.tpmLimit) {
      return fail('global-tpm', minuteResetSeconds, `Global tokens per minute limit (${cfg.tpmLimit}) exceeded.`);
    }
    if (g.tokensToday + promptTokens > cfg.tpdLimit) {
      return fail('global-tpd', dayResetSeconds, `Global tokens per day limit (${cfg.tpdLimit}) exceeded.`);
    }
    const entry = this.modelEntry(modelId);
    const custom = cfg.modelLimits[modelId] || {};
    const rpmLimit = custom.rpmLimit ?? entry.rpmLimit;
    const rpdLimit = custom.rpdLimit ?? entry.rpdLimit;
    if (entry.requestsThisMinute + 1 > rpmLimit) {
      return fail('model-rpm', minuteResetSeconds, `Model ${modelId} requests per minute limit (${rpmLimit}) exceeded.`);
    }
    if (entry.requestsToday + 1 > rpdLimit) {
      return fail('model-rpd', dayResetSeconds, `Model ${modelId} requests per day limit (${rpdLimit}) exceeded.`);
    }

    g.requestsThisMinute += 1;
    g.requestsToday += 1;
    g.tokensThisMinute += promptTokens;
    g.tokensToday += promptTokens;
    g.totalRequestsAllTime += 1;
    entry.requestsThisMinute += 1;
    entry.requestsToday += 1;
    entry.promptTokensToday += promptTokens;
    entry.totalTokensToday += promptTokens;
    entry.totalRequestsAllTime += 1;
    entry.lastUsedAt = new Date().toISOString();
    this.save();
    return null;
  }

  recordCompleted(modelId, completionTokens = 0, reasoningTokens = 0) {
    this.rollover();
    const entry = this.modelEntry(modelId);
    entry.completionTokensToday += completionTokens;
    entry.reasoningTokensToday += reasoningTokens;
    entry.totalTokensToday += completionTokens + reasoningTokens;
    this.state.global.tokensToday += completionTokens + reasoningTokens;
    this.state.global.tokensThisMinute += completionTokens + reasoningTokens;
    this.save();
  }

  snapshot() {
    this.rollover();
    const now = Date.now();
    return {
      config: this.state.config,
      storageBackend: 'file',
      updatedAt: this.state.updatedAt,
      window: {
        currentDayUtc: this.state.currentDayUtc,
        minuteResetSeconds: Math.max(1, Math.ceil((this.state.minuteStart + 60_000 - now) / 1000)),
        dayResetSeconds: Math.max(1, Math.ceil((Date.parse(this.state.currentDayUtc + 'T00:00:00Z') + DAY_MS - now) / 1000)),
      },
      global: { ...this.state.global },
      models: Object.fromEntries(
        Object.entries(this.state.models).map(([id, m]) => [id, { ...m }]),
      ),
    };
  }

  updateConfig(patch) {
    const cfg = this.state.config;
    for (const key of ['enabled', 'rpmLimit', 'rpdLimit', 'tpmLimit', 'tpdLimit']) {
      if (patch[key] !== undefined) cfg[key] = patch[key];
    }
    if (patch.modelLimits && typeof patch.modelLimits === 'object') {
      for (const [id, limits] of Object.entries(patch.modelLimits)) {
        cfg.modelLimits[id] = { ...(cfg.modelLimits[id] || {}), ...limits };
      }
    }
    this.save();
    return this.snapshot();
  }

  reset() {
    this.state = emptyState();
    this.save();
    return this.snapshot();
  }
}

// Estimate tokens the same way geminiwebapi does: (len + 3) // 4, min 1.
export function estimateTokens(text) {
  if (!text) return 1;
  return Math.max(1, Math.floor((String(text).length + 3) / 4));
}

export const usage = new Usage();
