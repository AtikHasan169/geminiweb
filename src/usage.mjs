// Usage tracking + rate limits for geminiweb.
// Mirrors geminiwebapi's api/cookie_store.py usage semantics exactly:
// checkAndReserve counts request+prompt (original), recordCompleted adds completion
// the request + prompt/completion/reasoning tokens, snapshot always lists
// the default-limit models, reset zeroes counters but keeps config and
// all-time totals. State lives in MongoDB (usage_limits/
// gateway_usage_state): cold-start loaded once into memory, served from
// cache on the hot path, written back debounced in the background on
// counter changes and awaited on admin config/reset. Without MongoDB it
// falls back to data/usage.json; an existing file state is migrated to
// MongoDB on first cold load.
import fs from 'node:fs';
import { dataPath, RATE_LIMITS } from './config.mjs';
import {
  getDocStore,
  mongoConfigured as sharedMongoConfigured,
  mongoErrorMessage,
} from './mongo.mjs';

const USAGE_COLLECTION = 'usage_limits';
const USAGE_DOC_ID = 'gateway_usage_state';
const DEFAULT_DEBOUNCE_MS = 3000;

export const DEFAULT_MODEL_LIMITS = {
  'gemini-3.6-flash': { rpmLimit: 30, rpdLimit: 500 },
  'gemini-3.5-flash-lite': { rpmLimit: 60, rpdLimit: 1000 },
  'gemini-4-hydrogen': { rpmLimit: 30, rpdLimit: 500 },
  'gemini-4-neon': { rpmLimit: 15, rpdLimit: 150 },
  'gemini-4-carbon': { rpmLimit: 10, rpdLimit: 100 },
  'gemini-2.5-flash': { rpmLimit: 30, rpdLimit: 500 },
  'gemini-2.5-pro': { rpmLimit: 15, rpdLimit: 150 },
  'gemini-2.5-flash-thinking': { rpmLimit: 15, rpdLimit: 200 },
  'gemini-3.0-flash': { rpmLimit: 30, rpdLimit: 500 },
  'gemini-3.0-pro': { rpmLimit: 15, rpdLimit: 150 },
  'gemini-3.0-flash-thinking': { rpmLimit: 15, rpdLimit: 200 },
  'gemini-deep-research': { rpmLimit: 5, rpdLimit: 50 },
};

function defaultModelLimits(modelId) {
  const key = String(modelId || '').trim().toLowerCase();
  if (DEFAULT_MODEL_LIMITS[key]) return { ...DEFAULT_MODEL_LIMITS[key] };
  if (key.includes('research') || key.includes('deep')) return { rpmLimit: 5, rpdLimit: 50 };
  if (key.includes('pro') || key.includes('thinking')) return { rpmLimit: 15, rpdLimit: 150 };
  return { rpmLimit: 30, rpdLimit: 500 };
}

function utcDay(d = new Date()) {
  return d.toISOString().slice(0, 10);
}

function minuteSlot(now = Date.now()) {
  return Math.floor(now / 60000);
}

function emptyState() {
  return {
    config: {
      enabled: true,
      rpmLimit: RATE_LIMITS.rpm,
      rpdLimit: RATE_LIMITS.rpd,
      tpmLimit: RATE_LIMITS.tpm,
      tpdLimit: RATE_LIMITS.tpd,
      modelLimits: Object.fromEntries(
        Object.entries(DEFAULT_MODEL_LIMITS).map(([k, v]) => [k, { ...v }]),
      ),
    },
    updatedAt: null,
    dayUtc: utcDay(),
    minuteSlot: minuteSlot(),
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

function intOr(value, fallback) {
  const n = Number.parseInt(value, 10);
  return Number.isFinite(n) ? n : fallback;
}

export class Usage {
  constructor(options = {}) {
    this.env = options.env || process.env;
    this.storeOptions = options;
    this.file = options.file || dataPath('usage.json');
    this.debounceMs = Number.isFinite(options.debounceMs)
      ? Math.max(0, options.debounceMs) : DEFAULT_DEBOUNCE_MS;
    const fileState = this.loadFileState();
    this.fileExisted = fileState.existed;
    this.state = fileState.state;
    this.storageBackend = 'file';
    this.mongoConnected = false;
    this.mongoError = null;
    this.loaded = false;
    this.loadPromise = null;
    this.persistTimer = null;
    this.writeChain = Promise.resolve();
    this.rollover();
  }

  loadFileState() {
    try {
      const parsed = JSON.parse(fs.readFileSync(this.file, 'utf8'));
      if (parsed && parsed.global && parsed.config) {
        if (!parsed.dayUtc && parsed.currentDayUtc) parsed.dayUtc = parsed.currentDayUtc;
        if (!parsed.minuteSlot && parsed.minuteStart) {
          parsed.minuteSlot = Math.floor(parsed.minuteStart / 60000);
        }
        return { state: parsed, existed: true };
      }
    } catch {
      // missing/corrupt -> fresh state
    }
    return { state: emptyState(), existed: false };
  }

  load() {
    return this.loadFileState().state;
  }

  mongoWanted() {
    return Boolean(this.storeOptions.store || this.storeOptions.collection
      || sharedMongoConfigured(this.env));
  }

  // Cold-start load from MongoDB into memory. Safe to call repeatedly;
  // concurrent callers share one load. Never throws: on MongoDB failure
  // the file state stays in service and the error is reported in status.
  async init(options = {}) {
    if (options.store || options.collection || options.env) {
      this.storeOptions = { ...this.storeOptions, ...options };
      if (options.env) this.env = options.env;
      this.loaded = false;
    }
    if (this.loaded && !options.force) return this.snapshot();
    if (this.loadPromise && !options.force) return this.loadPromise;
    this.loadPromise = (async () => {
      if (!this.mongoWanted()) {
        this.storageBackend = 'file';
        this.mongoConnected = false;
        this.loaded = true;
        return this.snapshot();
      }
      try {
        const store = await getDocStore(USAGE_COLLECTION, this.env, this.storeOptions);
        if (!store) throw new Error('MongoDB is not configured.');
        const doc = await store.loadDoc(USAGE_DOC_ID);
        const mongoState = doc && typeof doc === 'object'
          ? (doc.state && typeof doc.state === 'object' ? doc.state
            : (doc.config && doc.global ? doc : null))
          : null;
        this.mongoConnected = true;
        this.mongoError = null;
        this.storageBackend = 'mongodb';
        if (mongoState && mongoState.global && mongoState.config) {
          this.state = mongoState;
          if (!this.state.dayUtc && this.state.currentDayUtc) {
            this.state.dayUtc = this.state.currentDayUtc;
          }
          this.rollover();
          this.saveFile();
        } else if (this.fileExisted) {
          this.rollover();
          await this.persistNow({ awaitWrite: false });
          console.log('[usage] migrated usage state from file store to MongoDB');
        } else {
          this.rollover();
        }
      } catch (err) {
        this.storageBackend = 'file';
        this.mongoConnected = false;
        this.mongoError = mongoErrorMessage(err);
        console.error('[usage] MongoDB cold load failed, using file store:', this.mongoError);
      }
      this.loaded = true;
      return this.snapshot();
    })();
    try {
      return await this.loadPromise;
    } finally {
      this.loadPromise = null;
    }
  }

  saveFile() {
    try {
      fs.mkdirSync(dataPath('.'), { recursive: true });
      fs.writeFileSync(this.file, JSON.stringify(this.state));
    } catch {
      // persistence is best-effort; counters still work in memory
    }
  }

  async persistNow({ awaitWrite = false } = {}) {
    this.saveFile();
    if (!this.mongoWanted()) {
      this.storageBackend = 'file';
      return this.snapshot();
    }
    const stateSnapshot = JSON.parse(JSON.stringify(this.state));
    const write = async () => {
      const store = await getDocStore(USAGE_COLLECTION, this.env, this.storeOptions);
      if (!store) throw new Error('MongoDB is not configured.');
      await store.saveDoc(USAGE_DOC_ID, {
        _id: USAGE_DOC_ID,
        state: stateSnapshot,
        updated_at: new Date().toISOString(),
      });
    };
    const run = this.writeChain.then(write, write);
    this.writeChain = run.catch(() => {});
    try {
      await run;
      this.storageBackend = 'mongodb';
      this.mongoConnected = true;
      this.mongoError = null;
    } catch (err) {
      this.storageBackend = 'file';
      this.mongoConnected = false;
      this.mongoError = mongoErrorMessage(err);
      if (awaitWrite) {
        throw Object.assign(
          new Error(`Usage change was applied but saving it to MongoDB failed: ${this.mongoError}`),
          { status: 502, code: 'MONGO_WRITE_FAILED' },
        );
      }
    }
    return this.snapshot();
  }

  schedulePersist() {
    if (!this.mongoWanted()) return;
    if (this.persistTimer) clearTimeout(this.persistTimer);
    this.persistTimer = setTimeout(() => {
      this.persistTimer = null;
      void this.persistNow({ awaitWrite: false }).catch(() => {});
    }, this.debounceMs);
    if (typeof this.persistTimer.unref === 'function') this.persistTimer.unref();
  }

  async flushPersist() {
    if (this.persistTimer) {
      clearTimeout(this.persistTimer);
      this.persistTimer = null;
      await this.persistNow({ awaitWrite: false });
    }
    await this.writeChain;
  }

  save() {
    this.saveFile();
    this.schedulePersist();
  }

  rollover() {
    const state = this.state;
    const cfg = state.config || (state.config = {});
    if (cfg.enabled === undefined) cfg.enabled = true;
    if (cfg.rpmLimit === undefined) cfg.rpmLimit = 60;
    if (cfg.rpdLimit === undefined) cfg.rpdLimit = 1500;
    if (cfg.tpmLimit === undefined) cfg.tpmLimit = 250000;
    if (cfg.tpdLimit === undefined) cfg.tpdLimit = 2000000;
    const modelLimits = cfg.modelLimits || (cfg.modelLimits = {});
    for (const [mid, mdef] of Object.entries(DEFAULT_MODEL_LIMITS)) {
      if (!modelLimits[mid] || typeof modelLimits[mid] !== 'object') {
        modelLimits[mid] = { ...mdef };
      }
    }
    const g = state.global || (state.global = {});
    for (const k of ['requestsThisMinute', 'requestsToday', 'tokensThisMinute', 'tokensToday', 'totalRequestsAllTime']) {
      if (g[k] === undefined) g[k] = 0;
    }
    const models = state.models || (state.models = {});
    const day = utcDay();
    const slot = minuteSlot();
    if (state.dayUtc !== day) {
      state.dayUtc = day;
      state.minuteSlot = slot;
      g.requestsToday = 0;
      g.tokensToday = 0;
      g.requestsThisMinute = 0;
      g.tokensThisMinute = 0;
      for (const m of Object.values(models)) {
        if (!m || typeof m !== 'object') continue;
        m.requestsToday = 0;
        m.requestsThisMinute = 0;
        m.promptTokensToday = 0;
        m.completionTokensToday = 0;
        m.reasoningTokensToday = 0;
        m.totalTokensToday = 0;
      }
    } else if (state.minuteSlot !== slot) {
      state.minuteSlot = slot;
      g.requestsThisMinute = 0;
      g.tokensThisMinute = 0;
      for (const m of Object.values(models)) {
        if (m && typeof m === 'object') m.requestsThisMinute = 0;
      }
    }
  }

  modelEntry(modelId) {
    const mid = String(modelId || 'gemini-2.5-flash').trim() || 'gemini-2.5-flash';
    const cfg = this.state.config;
    if (!cfg.modelLimits[mid] || typeof cfg.modelLimits[mid] !== 'object') {
      cfg.modelLimits[mid] = defaultModelLimits(mid);
    }
    const rule = cfg.modelLimits[mid];
    const limits = {
      rpmLimit: Math.max(0, intOr(rule.rpmLimit, 30)),
      rpdLimit: Math.max(0, intOr(rule.rpdLimit, 500)),
    };
    if (!this.state.models[mid] || typeof this.state.models[mid] !== 'object') {
      this.state.models[mid] = {
        modelId: mid,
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
    return { entry: this.state.models[mid], limits, modelId: mid };
  }

  windowTimers() {
    const now = Date.now();
    const d = new Date(now);
    const minuteResetSeconds = Math.max(1, 60 - Math.floor(now / 1000) % 60);
    const secondsSinceMidnight =
      d.getUTCHours() * 3600 + d.getUTCMinutes() * 60 + d.getUTCSeconds();
    const dayResetSeconds = Math.max(1, 86400 - secondsSinceMidnight);
    return { minuteResetSeconds, dayResetSeconds, currentDayUtc: utcDay(d) };
  }

  buildRateLimitHeaders(modelId, retryAfter = null) {
    this.rollover();
    const { entry, limits } = this.modelEntry(modelId);
    const { minuteResetSeconds, dayResetSeconds } = this.windowTimers();
    const cfg = this.state.config;
    const g = this.state.global;
    const gRpd = Math.max(0, intOr(cfg.rpdLimit, 1500));
    const gRpm = Math.max(0, intOr(cfg.rpmLimit, 60));
    const gTpd = Math.max(0, intOr(cfg.tpdLimit, 2000000));
    const remGDay = gRpd > 0 ? Math.max(0, gRpd - (g.requestsToday || 0)) : 999999;
    const remGMin = gRpm > 0 ? Math.max(0, gRpm - (g.requestsThisMinute || 0)) : 999999;
    const remMDay = limits.rpdLimit > 0
      ? Math.max(0, limits.rpdLimit - (entry.requestsToday || 0)) : 999999;
    const remMMin = limits.rpmLimit > 0
      ? Math.max(0, limits.rpmLimit - (entry.requestsThisMinute || 0)) : 999999;
    const remTok = gTpd > 0 ? Math.max(0, gTpd - (g.tokensToday || 0)) : 999999;
    const effLimitReq = limits.rpdLimit > 0 ? limits.rpdLimit : gRpd;
    const effRemReq = Math.min(remGDay, remMDay, remGMin, remMMin);
    const headers = {
      'X-RateLimit-Limit-Requests': String(effLimitReq),
      'X-RateLimit-Remaining-Requests': String(Math.max(0, effRemReq)),
      'X-RateLimit-Reset-Requests': `${minuteResetSeconds}s`,
      'X-RateLimit-Limit-Tokens': String(gTpd),
      'X-RateLimit-Remaining-Tokens': String(Math.max(0, remTok)),
      'X-RateLimit-Reset-Tokens': `${dayResetSeconds}s`,
      'X-RateLimit-Model': String(modelId || ''),
      'X-RateLimit-Model-Limit-Day': String(limits.rpdLimit),
      'X-RateLimit-Model-Remaining-Day': String(Math.max(0, remMDay)),
      'X-RateLimit-Model-Limit-RPM': String(limits.rpmLimit),
      'X-RateLimit-Model-Remaining-RPM': String(Math.max(0, remMMin)),
    };
    if (retryAfter !== null && retryAfter > 0) headers['Retry-After'] = String(retryAfter);
    return headers;
  }

  checkAndReserve(modelId, promptTokens = 0) {
    this.rollover();
    const { entry, limits } = this.modelEntry(modelId);
    const cfg = this.state.config;
    const g = this.state.global;
    const { minuteResetSeconds: minReset, dayResetSeconds: dayReset } = this.windowTimers();
    if (!cfg.enabled) return null;
    const gRpm = intOr(cfg.rpmLimit, 60);
    const gRpd = intOr(cfg.rpdLimit, 1500);
    const gTpm = intOr(cfg.tpmLimit, 250000);
    const gTpd = intOr(cfg.tpdLimit, 2000000);
    const fail = (scope, retryAfter, message) => ({
      message,
      detail: message,
      retryAfter,
      scope,
      headers: this.buildRateLimitHeaders(modelId, retryAfter),
    });
    if (gRpm > 0 && (g.requestsThisMinute || 0) >= gRpm) {
      return fail('global-rpm', minReset,
        `Gateway RPM rate limit exceeded (${gRpm} requests/min). Retry in ${minReset}s.`);
    }
    if (gRpd > 0 && (g.requestsToday || 0) >= gRpd) {
      return fail('global-rpd', dayReset,
        `Gateway daily request quota exceeded (${gRpd} requests/day). Resets in ${dayReset}s.`);
    }
    if (limits.rpmLimit > 0 && (entry.requestsThisMinute || 0) >= limits.rpmLimit) {
      return fail('model-rpm', minReset,
        `Model '${modelId}' RPM limit exceeded (${limits.rpmLimit} requests/min). Retry in ${minReset}s.`);
    }
    if (limits.rpdLimit > 0 && (entry.requestsToday || 0) >= limits.rpdLimit) {
      return fail('model-rpd', dayReset,
        `Model '${modelId}' daily quota exceeded (${limits.rpdLimit} requests/day). Resets in ${dayReset}s.`);
    }
    if (gTpm > 0 && (g.tokensThisMinute || 0) + promptTokens > gTpm) {
      return fail('global-tpm', minReset,
        `Gateway TPM token limit exceeded (${gTpm} tokens/min). Retry in ${minReset}s.`);
    }
    if (gTpd > 0 && (g.tokensToday || 0) + promptTokens > gTpd) {
      return fail('global-tpd', dayReset,
        `Gateway daily token quota exceeded (${gTpd} tokens/day). Resets in ${dayReset}s.`);
    }
    const pTok = Math.max(0, intOr(promptTokens, 0));
    g.requestsThisMinute = (g.requestsThisMinute || 0) + 1;
    g.requestsToday = (g.requestsToday || 0) + 1;
    g.tokensThisMinute = (g.tokensThisMinute || 0) + pTok;
    g.tokensToday = (g.tokensToday || 0) + pTok;
    g.totalRequestsAllTime = (g.totalRequestsAllTime || 0) + 1;
    entry.requestsThisMinute = (entry.requestsThisMinute || 0) + 1;
    entry.requestsToday = (entry.requestsToday || 0) + 1;
    entry.promptTokensToday = (entry.promptTokensToday || 0) + pTok;
    entry.totalTokensToday = (entry.totalTokensToday || 0) + pTok;
    entry.totalRequestsAllTime = (entry.totalRequestsAllTime || 0) + 1;
    entry.lastUsedAt = new Date().toISOString();
    this.save();
    return null;
  }

  recordCompleted(modelId, promptTokens = 0, completionTokens = 0, reasoningTokens = 0) {
    this.rollover();
    const { entry } = this.modelEntry(modelId);
    const g = this.state.global;
    const cTok = Math.max(0, intOr(completionTokens, 0));
    const rTok = Math.max(0, intOr(reasoningTokens, 0));
    const totalTok = cTok + rTok;
    g.tokensThisMinute = (g.tokensThisMinute || 0) + totalTok;
    g.tokensToday = (g.tokensToday || 0) + totalTok;
    entry.completionTokensToday = (entry.completionTokensToday || 0) + cTok;
    entry.reasoningTokensToday = (entry.reasoningTokensToday || 0) + rTok;
    entry.totalTokensToday = (entry.totalTokensToday || 0) + totalTok;
    entry.lastUsedAt = new Date().toISOString();
    this.save();
    return this.buildRateLimitHeaders(modelId);
  }

  snapshot(modelIds = null) {
    this.rollover();
    const knownIds = Object.keys(DEFAULT_MODEL_LIMITS);
    if (modelIds) {
      for (const mid of modelIds) {
        if (mid && !knownIds.includes(mid)) knownIds.push(mid);
      }
    }
    for (const mid of Object.keys(this.state.models)) {
      if (!knownIds.includes(mid)) knownIds.push(mid);
    }
    const modelsOut = {};
    for (const mid of knownIds) {
      const { entry, limits } = this.modelEntry(mid);
      modelsOut[mid] = {
        modelId: mid,
        requestsThisMinute: intOr(entry.requestsThisMinute, 0),
        requestsToday: intOr(entry.requestsToday, 0),
        rpmLimit: limits.rpmLimit,
        rpdLimit: limits.rpdLimit,
        promptTokensToday: intOr(entry.promptTokensToday, 0),
        completionTokensToday: intOr(entry.completionTokensToday, 0),
        reasoningTokensToday: intOr(entry.reasoningTokensToday, 0),
        totalTokensToday: intOr(entry.totalTokensToday, 0),
        totalRequestsAllTime: intOr(entry.totalRequestsAllTime, 0),
        lastUsedAt: entry.lastUsedAt ?? null,
      };
    }
    const { minuteResetSeconds, dayResetSeconds, currentDayUtc } = this.windowTimers();
    const g = this.state.global;
    const cfg = this.state.config;
    return {
      config: {
        enabled: Boolean(cfg.enabled ?? true),
        rpmLimit: intOr(cfg.rpmLimit, 60),
        rpdLimit: intOr(cfg.rpdLimit, 1500),
        tpmLimit: intOr(cfg.tpmLimit, 250000),
        tpdLimit: intOr(cfg.tpdLimit, 2000000),
        modelLimits: Object.fromEntries(
          Object.entries(modelsOut).map(([mid, m]) => [
            mid,
            { rpmLimit: m.rpmLimit, rpdLimit: m.rpdLimit },
          ]),
        ),
      },
      storageBackend: this.storageBackend,
      mongoConfigured: sharedMongoConfigured(this.env)
        || Boolean(this.storeOptions.store || this.storeOptions.collection),
      mongoConnected: this.mongoConnected,
      mongoError: this.mongoError,
      updatedAt: this.state.updatedAt ?? null,
      window: { currentDayUtc, minuteResetSeconds, dayResetSeconds },
      global: {
        requestsThisMinute: intOr(g.requestsThisMinute, 0),
        requestsToday: intOr(g.requestsToday, 0),
        tokensThisMinute: intOr(g.tokensThisMinute, 0),
        tokensToday: intOr(g.tokensToday, 0),
        totalRequestsAllTime: intOr(g.totalRequestsAllTime, 0),
      },
      models: modelsOut,
    };
  }

  async updateConfig(patch) {
    this.rollover();
    const cfg = this.state.config;
    if (patch.enabled !== undefined && patch.enabled !== null) {
      cfg.enabled = Boolean(patch.enabled);
    }
    for (const key of ['rpmLimit', 'rpdLimit', 'tpmLimit', 'tpdLimit']) {
      if (patch[key] !== undefined && patch[key] !== null) {
        const n = Number.parseInt(patch[key], 10);
        if (Number.isFinite(n)) cfg[key] = Math.max(0, n);
      }
    }
    if (patch.modelLimits && typeof patch.modelLimits === 'object') {
      for (const [id, limits] of Object.entries(patch.modelLimits)) {
        if (!limits || typeof limits !== 'object') continue;
        const cur = cfg.modelLimits[id] || defaultModelLimits(id);
        const rpm = Number.parseInt(limits.rpmLimit ?? cur.rpmLimit, 10);
        const rpd = Number.parseInt(limits.rpdLimit ?? cur.rpdLimit, 10);
        cfg.modelLimits[String(id).trim()] = {
          rpmLimit: Number.isFinite(rpm) ? Math.max(0, rpm) : cur.rpmLimit,
          rpdLimit: Number.isFinite(rpd) ? Math.max(0, rpd) : cur.rpdLimit,
        };
      }
    }
    this.state.updatedAt = new Date().toISOString();
    if (this.persistTimer) { clearTimeout(this.persistTimer); this.persistTimer = null; }
    return this.persistNow({ awaitWrite: true });
  }

  async reset() {
    this.rollover();
    const g = this.state.global;
    g.requestsThisMinute = 0;
    g.requestsToday = 0;
    g.tokensThisMinute = 0;
    g.tokensToday = 0;
    for (const entry of Object.values(this.state.models)) {
      if (!entry || typeof entry !== 'object') continue;
      entry.requestsThisMinute = 0;
      entry.requestsToday = 0;
      entry.promptTokensToday = 0;
      entry.completionTokensToday = 0;
      entry.reasoningTokensToday = 0;
      entry.totalTokensToday = 0;
    }
    this.state.updatedAt = new Date().toISOString();
    if (this.persistTimer) { clearTimeout(this.persistTimer); this.persistTimer = null; }
    return this.persistNow({ awaitWrite: true });
  }
}

export function estimateTokens(text) {
  return Math.max(1, Math.floor((String(text || '').length + 3) / 4));
}

export const usage = new Usage();
