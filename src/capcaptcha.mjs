// Cap (trycap.dev) format-2 invisible captcha solver, server-side.
//
// Income Tax login is gated by a self-hosted Cap endpoint:
//   POST /checkhomosepense/challenge  -> {token, format:2, challenges, behavior}
//   challenges: hashwx x4 {c,d,n} + instrumentation {blob}
//   POST /checkhomosepense/redeem {token, solutions:[{nonce}... ,{instr}]}
//        -> {success, token, expires}
//   login then carries header X-Cap-Token: <token>
//
// HashWX is solved with the upstream HashWX wasm (LGPL-3.0, see
// hashwx-LICENSE.txt; source https://github.com/tevador/hashwx) in
// interpreted mode, exactly as capjs-core verifies it:
// seed = sha256(challengeBytes || block uint64 LE), nonce in
// [block*n, (block+1)*n), hash <= (2^64-1)/d.
//
// The instrumentation blob is deflate+base64 JavaScript generated per
// challenge. It is executed in a node:vm context with a minimal
// Android-Chrome browser shim (no network, no Node globals), mirroring
// the widget's sandboxed iframe: the script posts cap:ready / early
// cap:instr to parent, the host answers cap:finalize, and the final
// cap:instr result {i,state,d} is the solution. Nothing secret is
// logged; challenge/redeem tokens never leave this module's caller.
import crypto from 'node:crypto';
import vm from 'node:vm';
import zlib from 'node:zlib';
import { HASHWX_WASM_BASE64 } from './hashwx-wasm.mjs';

const U64_MAX = (1n << 64n) - 1n;
let hashwxStatePromise = null;

async function hashwxState() {
  if (!hashwxStatePromise) {
    hashwxStatePromise = (async () => {
      const bytes = Buffer.from(HASHWX_WASM_BASE64, 'base64');
      const mod = await WebAssembly.compile(bytes);
      const instance = new WebAssembly.Instance(mod, {});
      const exports = instance.exports;
      if (typeof exports._initialize === 'function') exports._initialize();
      const ctx = exports.hashwx_alloc(0); // interpreted
      if (ctx <= 0) throw new Error('hashwx_alloc failed');
      return { exports, ctx, seedPtr: exports.hashwx_seed(ctx) };
    })().catch((err) => { hashwxStatePromise = null; throw err; });
  }
  return hashwxStatePromise;
}

export async function hashwxReady() {
  await hashwxState();
  return true;
}

// --- Overall deadline / cancellation plumbing -------------------------
// Every stage honours the same absolute deadline: an explicit
// deadlineAt (epoch ms) and a relative timeoutMs are both constraints
// and the earlier one wins, so a caller passing the overall cap
// deadline plus a smaller per-stage cap gets both. An AbortSignal
// cancels work in flight (worker terminate, instrumentation timers,
// sequential hashing) instead of merely abandoning the promise.
export function capTimeoutError(message) {
  return Object.assign(new Error(message),
    { name: 'TimeoutError', code: 'CAP_TIMEOUT' });
}

function capCancelledError(stage) {
  return Object.assign(new Error(`${stage} cancelled`),
    { name: 'AbortError', code: 'CAP_CANCELLED' });
}

function deadlineAtFrom(options = {}, defaultMs) {
  const now = Date.now();
  const candidates = [];
  if (Number.isFinite(options.deadlineAt)) candidates.push(options.deadlineAt);
  const timeoutMs = Number(options.timeoutMs);
  if (Number.isFinite(timeoutMs) && timeoutMs > 0) candidates.push(now + timeoutMs);
  if (candidates.length === 0 && defaultMs) candidates.push(now + defaultMs);
  return candidates.length ? Math.min(...candidates) : null;
}

function abortReasonError(signal, stage) {
  const reason = signal?.reason;
  if (reason && (reason.code === 'CAP_TIMEOUT' || reason.code === 'CAP_CANCELLED')) {
    return reason;
  }
  return capCancelledError(stage);
}

// Throws CAP_TIMEOUT when the deadline has passed, CAP_CANCELLED (or
// the signal's own CAP_* reason) when aborted; otherwise returns the
// milliseconds left (Infinity when unbounded).
function throwIfCapStopped(options, deadlineAt, stage) {
  if (options?.signal?.aborted) throw abortReasonError(options.signal, stage);
  if (deadlineAt != null) {
    const remaining = deadlineAt - Date.now();
    if (remaining <= 0) throw capTimeoutError(`${stage} timed out: deadline exceeded`);
    return remaining;
  }
  return Infinity;
}

// One hashwx sub-challenge -> {nonce: string}. Bounded: expected d
// hashes; hard cap keeps a hostile difficulty from hanging login, and
// a deadlineAt/timeoutMs/signal stops hashing at the overall deadline
// instead of running to maxHashes. Sequential solves share one wasm
// context, so they are serialized; a queued solve whose deadline or
// signal fires while waiting throws before hashing anything.
let hashwxSequentialChain = Promise.resolve();

export function solveHashwx(payload, options = {}) {
  // Resolve the deadline at call time, not when the queued solve
  // finally starts hashing, so queue wait counts against it.
  const deadlineAt = deadlineAtFrom(options, null);
  const queuedOptions = deadlineAt == null ? options : { ...options, deadlineAt };
  const run = hashwxSequentialChain.then(
    () => solveHashwxSequential(payload, queuedOptions));
  hashwxSequentialChain = run.catch(() => {});
  return run;
}

async function solveHashwxSequential(payload, options = {}) {
  const { c, d, n } = payload || {};
  if (typeof c !== 'string' || !/^[0-9a-f]{64}$/i.test(c)
    || !Number.isInteger(d) || d < 1 || d > 1_000_000_000
    || !Number.isInteger(n) || n < 1 || n > 1_048_576) {
    throw new Error('malformed hashwx challenge payload');
  }
  const deadlineAt = deadlineAtFrom(options, null);
  throwIfCapStopped(options, deadlineAt, 'hashwx solve');
  const maxHashes = options.maxHashes || Math.max(4_000_000, d * 40);
  const target = U64_MAX / BigInt(d);
  const challenge = Buffer.from(c, 'hex');
  const { exports, ctx, seedPtr } = await hashwxState();
  throwIfCapStopped(options, deadlineAt, 'hashwx solve');
  let hashes = 0;
  for (let block = 0; ; block += 1) {
    throwIfCapStopped(options, deadlineAt, 'hashwx solve');
    const seedInput = Buffer.alloc(40);
    challenge.copy(seedInput, 0);
    seedInput.writeBigUInt64LE(BigInt(block), 32);
    const seed = crypto.createHash('sha256').update(seedInput).digest();
    new Uint8Array(exports.memory.buffer, seedPtr, 32).set(seed);
    exports.hashwx_make(ctx, seedPtr);
    const base = BigInt(block) * BigInt(n);
    for (let k = 0; k < n; k += 1) {
      const nonce = base + BigInt(k);
      const hash = BigInt.asUintN(64, exports.hashwx_exec(ctx, nonce));
      hashes += 1;
      if (hash <= target) return { nonce: nonce.toString(), hashes };
      if (hashes >= maxHashes) {
        throw new Error(`hashwx solve exceeded ${maxHashes} hashes (difficulty ${d})`);
      }
      // A block can hold ~1M hashes; check the deadline inside it too,
      // and yield periodically so an abort timer can actually fire
      // (a purely synchronous block would starve it until block end).
      if ((hashes & 511) === 0) {
        throwIfCapStopped(options, deadlineAt, 'hashwx solve');
        if ((hashes & 2047) === 0) {
          await new Promise((resolve) => setImmediate(resolve));
          throwIfCapStopped(options, deadlineAt, 'hashwx solve');
        }
      }
    }
    // Yield between blocks so login never starves the event loop.
    await new Promise((resolve) => setImmediate(resolve));
  }
}

// --- Instrumentation browser shim -------------------------------------

class PerformanceShim {
  now() { return performance.now(); }
}
PerformanceShim.prototype.now = new Proxy(PerformanceShim.prototype.now, {});

class EventShim {
  constructor(type, init = {}) {
    this.type = type;
    this.isTrusted = false;
    this.detail = init.detail;
    this._timeStamp = performance.now();
  }

  get timeStamp() { return this._timeStamp; }

  set timeStamp(value) { this._timeStamp = value; }
}
{
  const desc = Object.getOwnPropertyDescriptor(EventShim.prototype, 'timeStamp');
  Object.defineProperty(EventShim.prototype, 'timeStamp', {
    get: new Proxy(desc.get, {}), set: desc.set, configurable: true,
  });
}
class CustomEventShim extends EventShim {}
const listenerRegistry = new WeakMap();
class EventTargetShim {
  addEventListener(type, listener) {
    if (typeof listener !== 'function') return;
    const map = listenerRegistry.get(this) || new Map();
    listenerRegistry.set(this, map);
    const list = map.get(type) || [];
    if (!list.includes(listener)) list.push(listener);
    map.set(type, list);
  }

  removeEventListener(type, listener) {
    const map = listenerRegistry.get(this);
    if (!map) return;
    map.set(type, (map.get(type) || []).filter((fn) => fn !== listener));
  }

  dispatchEvent(event) {
    event.target = this;
    event.currentTarget = this;
    const list = listenerRegistry.get(this)?.get(event.type) || [];
    for (const listener of [...list]) listener.call(this, event);
    return true;
  }
}
EventTargetShim.prototype.addEventListener =
  new Proxy(EventTargetShim.prototype.addEventListener, {});

class NodeShim extends EventTargetShim {}
class ElementShim extends NodeShim {
  attachShadow() { return {}; }
}
ElementShim.prototype.attachShadow =
  new Proxy(ElementShim.prototype.attachShadow, {});
class HTMLElementShim extends ElementShim {}
class WindowShim extends EventTargetShim {}
class DocumentShim extends NodeShim {}
class NavigatorShim {}
Object.defineProperty(WindowShim.prototype, Symbol.toStringTag, { value: 'Window' });
Object.defineProperty(DocumentShim.prototype, Symbol.toStringTag, { value: 'HTMLDocument' });
Object.defineProperty(NavigatorShim.prototype, Symbol.toStringTag, { value: 'Navigator' });

class El extends HTMLElementShim {
  constructor(tag) {
    super();
    this.tagName = String(tag || 'div').toUpperCase();
    this.children = [];
    this.style = {};
    this.parentNode = null;
    this.textContent = '';
    this.attributes = {};
    this.id = '';
    this.className = '';
  }

  appendChild(child) { child.parentNode = this; this.children.push(child); return child; }

  removeChild(child) {
    this.children = this.children.filter((x) => x !== child);
    child.parentNode = null;
    return child;
  }

  remove() { if (this.parentNode) this.parentNode.removeChild(this); }

  get lastElementChild() { return this.children[this.children.length - 1] || null; }

  setAttribute(name, value) { this.attributes[name] = String(value); }

  getAttribute(name) { return this.attributes[name] ?? null; }

  getContext() { return null; }

  querySelector() { return null; }

  querySelectorAll() { return []; }

  getBoundingClientRect() {
    return {
      x: 0, y: 0, width: 100, height: 20, top: 0, left: 0, right: 100, bottom: 20,
    };
  }
}

const USER_AGENT = 'Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 '
  + '(KHTML, like Gecko) Chrome/159.0.0.0 Mobile Safari/537.36';

// timers: optional {setTimeout, clearTimeout, setInterval,
// clearInterval} so the host can cancel every script timer when the
// instrumentation settles, times out, or is cancelled as a sibling.
export function browserSandbox(onParentMessage, origin, timers = null) {
  const body = new El('body');
  const document = Object.assign(new DocumentShim(), {
    nodeType: 9,
    body,
    head: new El('head'),
    documentElement: new El('html'),
    createElement: (tag) => new El(tag),
    createElementNS: (_ns, tag) => new El(tag),
    querySelector: () => null,
    querySelectorAll: () => [],
    getElementById: () => null,
    fonts: { check: () => false, ready: Promise.resolve() },
    cookie: '',
    title: '',
    hidden: false,
    visibilityState: 'visible',
    hasFocus: () => true,
    activeElement: body,
    defaultView: null,
    readyState: 'complete',
  });
  const navigator = new NavigatorShim();
  if (!Object.getOwnPropertyDescriptor(NavigatorShim.prototype, 'userAgent')) {
    Object.assign(navigator, {
      userAgent: USER_AGENT,
      appVersion: USER_AGENT.slice('Mozilla/'.length),
      language: 'en-US',
      languages: ['en-US', 'en'],
      platform: 'Linux armv8l',
      hardwareConcurrency: 8,
      deviceMemory: 8,
      maxTouchPoints: 5,
      vendor: 'Google Inc.',
      product: 'Gecko',
      productSub: '20030107',
      webdriver: false,
      plugins: { length: 0 },
      mimeTypes: { length: 0 },
      pdfViewerEnabled: true,
      cookieEnabled: true,
      userAgentData: {
        brands: [
          { brand: 'Chromium', version: '159' },
          { brand: 'Google Chrome', version: '159' },
          { brand: 'Not-A.Brand', version: '24' },
        ],
        mobile: true,
        platform: 'Android',
        getHighEntropyValues: async () => ({
          platformVersion: '10',
          architecture: '',
          uaFullVersion: '159.0.0.0',
          bitness: '64',
          fullVersionList: [
            { brand: 'Chromium', version: '159.0.0.0' },
            { brand: 'Google Chrome', version: '159.0.0.0' },
          ],
        }),
      },
    });
    for (const key of Object.keys(navigator)) {
      const value = navigator[key];
      delete navigator[key];
      Object.defineProperty(NavigatorShim.prototype, key, {
        get() { return value; }, configurable: true, enumerable: true,
      });
    }
  }
  const host = new WindowShim();
  const trigger = new El('button');
  trigger.getBoundingClientRect = () => ({
    x: 56, y: 640, width: 300, height: 56, top: 640, left: 56, right: 356, bottom: 696,
  });
  Object.assign(host, {
    innerWidth: 412,
    innerHeight: 915,
    outerWidth: 412,
    outerHeight: 915,
    devicePixelRatio: 2.625,
    screenX: 0,
    screenY: 0,
    scrollX: 0,
    scrollY: 0,
    navigator,
    screen: {
      width: 412, height: 915, availWidth: 412, availHeight: 915,
      colorDepth: 24, pixelDepth: 24,
    },
    location: { href: `${origin}/`, origin },
    matchMedia: (query) => ({
      matches: query.includes('pointer: coarse'), media: query,
      addEventListener: () => {}, removeEventListener: () => {},
    }),
    getComputedStyle: () => ({ zIndex: 'auto', minHeight: '0px' }),
    MutationObserver: class { observe() {} disconnect() {} },
    IntersectionObserver: class {
      constructor(callback) { this.callback = callback; }

      observe() {
        setTimeout(() => this.callback([{ isIntersecting: true, time: performance.now() }]), 30);
      }

      disconnect() {}
    },
    document: Object.assign(new DocumentShim(), {
      nodeType: 9,
      body: new El('body'),
      documentElement: new El('html'),
      createElement: (tag) => new El(tag),
      querySelector: () => null,
      querySelectorAll: () => [],
      visibilityState: 'visible',
      styleSheets: [],
      fullscreenElement: null,
    }),
    postMessage: (message) => onParentMessage(message),
  });
  host.document.documentElement.attributes = [];
  host.document.documentElement.getAttributeNames = () => [];
  host.__trigger = trigger;
  const sandbox = {
    console,
    setTimeout: timers?.setTimeout || setTimeout,
    clearTimeout: timers?.clearTimeout || clearTimeout,
    setInterval: timers?.setInterval || setInterval,
    clearInterval: timers?.clearInterval || clearInterval,
    TextEncoder,
    TextDecoder,
    atob,
    btoa,
    URL,
    Blob: class Blob {},
    Worker: class Worker { constructor() { throw new Error('worker unavailable'); } },
    navigator,
    document,
    location: {
      href: `${origin}/`,
      origin,
      protocol: 'https:',
      host: new URL(origin).host,
      hostname: new URL(origin).hostname,
      pathname: '/',
    },
    screen: {
      width: 412, height: 915, availWidth: 412, availHeight: 915,
      colorDepth: 24, pixelDepth: 24,
      orientation: { type: 'portrait-primary', angle: 0 },
    },
    innerWidth: 412,
    innerHeight: 915,
    outerWidth: 412,
    outerHeight: 915,
    devicePixelRatio: 2.625,
    matchMedia: (query) => ({
      matches: false, media: query, addEventListener: () => {}, removeEventListener: () => {},
    }),
    getComputedStyle: () => ({
      getPropertyValue: () => '', fontFamily: 'Roboto, sans-serif',
      zIndex: 'auto', minHeight: '0px',
    }),
    requestAnimationFrame: (fn) => (timers?.setTimeout || setTimeout)(
      () => fn(performance.now()), 16),
    cancelAnimationFrame: timers?.clearTimeout || clearTimeout,
    performance,
    Performance: PerformanceShim,
    Event: EventShim,
    CustomEvent: CustomEventShim,
    EventTarget: EventTargetShim,
    HTMLElement: HTMLElementShim,
    Element: ElementShim,
    Node: NodeShim,
    Window: WindowShim,
    Document: DocumentShim,
    Navigator: NavigatorShim,
    MutationObserver: class { observe() {} disconnect() {} },
    IntersectionObserver: class { observe() {} disconnect() {} },
    ResizeObserver: class { observe() {} disconnect() {} },
    crypto: globalThis.crypto,
    fetch: async () => { throw new Error('network unavailable in instrumentation'); },
    localStorage: { getItem: () => null, setItem: () => {}, removeItem: () => {} },
    sessionStorage: { getItem: () => null, setItem: () => {}, removeItem: () => {} },
    history: { length: 1 },
    parent: host,
    top: host,
    origin,
    visualViewport: {
      width: 412, height: 915, scale: 1, addEventListener: () => {},
    },
    speechSynthesis: { getVoices: () => [] },
    Image: class Image {},
    CSS: { supports: () => false },
    Notification: { permission: 'default' },
    scrollX: 0,
    scrollY: 0,
    pageXOffset: 0,
    pageYOffset: 0,
    closed: false,
    getSelection: () => null,
    frameElement: null,
  };
  sandbox.frameElement = new El('cap-widget');
  sandbox.frameElement.getRootNode = () => ({
    querySelector: () => host.__trigger,
  });
  Object.setPrototypeOf(sandbox, WindowShim.prototype);
  sandbox.window = sandbox;
  sandbox.self = sandbox;
  document.defaultView = sandbox;
  return { sandbox, host };
}

// Run one instrumentation blob -> {i,state,d}. Throws with exact stage
// on timeout/blocked/script error; never returns partial data. The
// overall deadline (deadlineAt/timeoutMs, default 20 s) and an abort
// signal both stop it: script timers/intervals and the finalize timer
// are cleared, and synchronous vm runs are capped at the time left.
export async function runInstrumentation(blob, options = {}) {
  if (typeof blob !== 'string' || !blob) throw new Error('instrumentation blob missing');
  if (blob.length > 2_000_000) throw new Error('instrumentation blob too large');
  const origin = options.origin || 'https://incometax.gov.bd';
  const deadlineAt = deadlineAtFrom(options, 20_000);
  throwIfCapStopped(options, deadlineAt, 'instrumentation');
  const timeoutMs = Math.max(1, Math.round(deadlineAt - Date.now()));
  const script = zlib.inflateRawSync(Buffer.from(blob, 'base64'), { maxOutputLength: 4_000_000 }).toString('utf8');
  throwIfCapStopped(options, deadlineAt, 'instrumentation');
  return new Promise((resolve, reject) => {
    let settled = false;
    let finalizeTimer = null;
    const scriptTimers = new Set();
    const scriptIntervals = new Set();
    const timers = {
      setTimeout: (fn, ms, ...args) => {
        const id = setTimeout((...a) => { scriptTimers.delete(id); fn(...a); }, ms, ...args);
        scriptTimers.add(id);
        return id;
      },
      clearTimeout: (id) => { scriptTimers.delete(id); clearTimeout(id); },
      setInterval: (fn, ms, ...args) => {
        const id = setInterval(fn, ms, ...args);
        scriptIntervals.add(id);
        return id;
      },
      clearInterval: (id) => { scriptIntervals.delete(id); clearInterval(id); },
    };
    const onAbort = () => finish(reject, abortReasonError(options.signal, 'instrumentation'));
    const finish = (fn, value) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (finalizeTimer) clearTimeout(finalizeTimer);
      for (const id of scriptTimers) clearTimeout(id);
      for (const id of scriptIntervals) clearInterval(id);
      scriptTimers.clear();
      scriptIntervals.clear();
      options.signal?.removeEventListener?.('abort', onAbort);
      fn(value);
    };
    const timer = setTimeout(
      () => finish(reject, capTimeoutError(
        `instrumentation timed out after ${timeoutMs} ms`)),
      timeoutMs,
    );
    if (options.signal) {
      if (options.signal.aborted) { onAbort(); return; }
      options.signal.addEventListener('abort', onAbort, { once: true });
    }
    let sandboxRef = null;
    const onParentMessage = (message) => {
      if (settled) return;
      if (options.debug) console.log('[cap instr]', message?.type, message?.early || '', message?.reason || '');
      if (!message || typeof message !== 'object') return;
      if (message.type === 'cap:ready' || (message.type === 'cap:instr' && message.early)) {
        // Host finalizes after the early result, like the widget: the
        // behavior trace is then collected and the final result posted.
        if (finalizeTimer) clearTimeout(finalizeTimer);
        finalizeTimer = setTimeout(() => {
          finalizeTimer = null;
          if (settled) return;
          try {
            sandboxRef.__capFinalizeNonce = message.nonce;
            vm.runInContext(
              '(()=>{const e=new Event("message");'
              + 'e.data={type:"cap:finalize",nonce:__capFinalizeNonce};'
              + 'e.source=parent;window.dispatchEvent(e);})()',
              sandboxRef,
              { timeout: Math.max(1, Math.min(5_000, deadlineAt - Date.now())) },
            );
          } catch { /* final timeout below reports it */ }
        }, options.finalizeDelayMs ?? 250);
        return;
      }
      if (message.type === 'cap:instr' && message.result) {
        const r = message.result;
        if (typeof r !== 'object' || typeof r.i !== 'string'
          || !r.state || typeof r.state !== 'object' || typeof r.d !== 'string'
          || JSON.stringify(r).length > 262_144) {
          finish(reject, new Error('instrumentation result malformed or too large'));
          return;
        }
        finish(resolve, { ...r, vp: [412, 915] });
      } else if (message.type === 'cap:error') {
        finish(reject, new Error(`instrumentation ${message.reason || 'error'}`));
      }
    };
    const { sandbox } = browserSandbox(onParentMessage, origin, timers);
    sandboxRef = sandbox;
    vm.createContext(sandbox);
    // Contextify wraps the sandbox: restore window identity/prototype
    // from inside so window instanceof Window and defaultView hold.
    vm.runInContext(
      'Object.setPrototypeOf(window, Window.prototype);'
      + 'document.defaultView = window; Error.stackTraceLimit = 3;',
      sandbox,
    );
    const vmTimeoutMs = () => Math.max(1, Math.min(5_000, deadlineAt - Date.now()));
    try {
      throwIfCapStopped(options, deadlineAt, 'instrumentation');
      vm.runInContext(script, sandbox, {
        timeout: vmTimeoutMs(),
        filename: `${origin}/checkhomosepense/instr.js`,
      });
    } catch (err) {
      if (err.code === 'CAP_TIMEOUT' || err.code === 'CAP_CANCELLED') {
        finish(reject, err);
      } else {
        finish(reject, new Error(`instrumentation script failed: ${err.message}`));
      }
      return;
    }
    if (typeof sandbox.onload === 'function') {
      // Invoke inside the context so Error stacks carry only the
      // instrumentation script frames, like a browser iframe.
      try {
        throwIfCapStopped(options, deadlineAt, 'instrumentation');
        const pending = vm.runInContext('window.onload()', sandbox, {
          timeout: vmTimeoutMs(),
          filename: `${origin}/checkhomosepense/instr.js`,
        });
        Promise.resolve(pending).catch((err) => finish(
          reject, new Error(`instrumentation onload failed: ${err.message}`),
        ));
      } catch (err) {
        if (err.code === 'CAP_TIMEOUT' || err.code === 'CAP_CANCELLED') {
          finish(reject, err);
        } else {
          finish(reject, new Error(`instrumentation onload failed: ${err.message}`));
        }
      }
    }
  });
}

// Solve a whole format-2 challenge response -> solutions array in
// challenge order: {nonce} for hashwx, {instr} for instrumentation.
// One overall deadline (deadlineAt/timeoutMs, default 60 s) governs
// every sub-challenge: siblings share an AbortSignal linked to the
// caller's signal and to that deadline, and the first failure cancels
// the rest (workers terminated, instrumentation timers cleared,
// sequential hashing stopped) instead of leaving them running.
export async function solveCapChallenge(challengeResp, options = {}) {
  if (!challengeResp || challengeResp.format !== 2
    || !Array.isArray(challengeResp.challenges) || challengeResp.challenges.length === 0 || challengeResp.challenges.length > 16) {
    throw new Error('malformed cap challenge: unsupported format');
  }
  const started = Date.now();
  const deadlineAt = deadlineAtFrom(options, 60_000);
  throwIfCapStopped(options, deadlineAt, 'cap solve');
  const controller = new AbortController();
  const onExternalAbort = () => controller.abort(
    abortReasonError(options.signal, 'cap solve'));
  if (options.signal) {
    options.signal.addEventListener('abort', onExternalAbort, { once: true });
  }
  const deadlineTimer = setTimeout(() => controller.abort(capTimeoutError(
    `cap solve timed out after ${Math.max(1, Math.round(deadlineAt - started))} ms`)),
  Math.max(1, deadlineAt - Date.now()));
  const childOptions = {
    ...options,
    deadlineAt,
    timeoutMs: Math.max(1, deadlineAt - Date.now()),
    signal: controller.signal,
  };
  const solutions = new Array(challengeResp.challenges.length);
  let hashes = 0;
  const tasks = challengeResp.challenges.map(async (ch, idx) => {
    if (ch?.protocol === 'hashwx') {
      const solved = await solveHashwxParallel(ch.payload, childOptions);
      hashes += solved.hashes;
      solutions[idx] = { nonce: solved.nonce };
    } else if (ch?.protocol === 'instrumentation') {
      solutions[idx] = { instr: await runInstrumentation(ch.payload?.blob, childOptions) };
    } else {
      throw new Error(`unsupported captcha protocol '${ch?.protocol}'`);
    }
  });
  try {
    await Promise.all(tasks);
    throwIfCapStopped(options, deadlineAt, 'cap solve');
  } catch (err) {
    // Cancel siblings, then wait for them to actually stop (worker
    // termination / timer cleanup) before surfacing the first error.
    if (!controller.signal.aborted) controller.abort(capCancelledError('cap solve'));
    await Promise.allSettled(tasks);
    throw err;
  } finally {
    clearTimeout(deadlineTimer);
    options.signal?.removeEventListener?.('abort', onExternalAbort);
  }
  return { solutions, hashes, durationMs: Date.now() - started };
}

export const CAP_PATHS = {
  challenge: '/checkhomosepense/challenge',
  redeem: '/checkhomosepense/redeem',
};

// Parallel HashWX via worker_threads, compiled mode (hashwx_alloc(1)
// + side module), one worker per sub-challenge. Falls back to the
// sequential interpreted solver when workers are unavailable.
import { Worker } from 'node:worker_threads';

const HASHWX_WORKER_CODE = `
import { parentPort, workerData } from 'node:worker_threads';
import crypto from 'node:crypto';
(async () => {
  const { c, d, n, wasmBase64, maxHashes } = workerData;
  const bytes = Buffer.from(wasmBase64, 'base64');
  const mod = await WebAssembly.compile(bytes);
  const instance = new WebAssembly.Instance(mod, {});
  const w = instance.exports;
  if (w._initialize) w._initialize();
  let compiled = true;
  let ctx = w.hashwx_alloc(1);
  if (ctx === -1 || ctx === 0) { compiled = false; ctx = w.hashwx_alloc(0); }
  if (ctx <= 0) throw new Error('hashwx_alloc failed');
  const seedPtr = w.hashwx_seed(ctx);
  const regPtr = compiled ? w.hashwx_registers(ctx) : 0;
  const memPtr = compiled ? w.hashwx_memory(ctx) : 0;
  const target = ((1n << 64n) - 1n) / BigInt(d);
  const challenge = Buffer.from(c, 'hex');
  let hashes = 0;
  for (let block = 0; ; block++) {
    const seedInput = Buffer.alloc(40);
    challenge.copy(seedInput, 0);
    seedInput.writeBigUInt64LE(BigInt(block), 32);
    const seed = crypto.createHash('sha256').update(seedInput).digest();
    new Uint8Array(w.memory.buffer, seedPtr, 32).set(seed);
    w.hashwx_make(ctx, seedPtr);
    let side = null;
    if (compiled) {
      const codePtr = w.hashwx_module(ctx);
      const codeSize = w.hashwx_module_size(ctx);
      const code = new Uint8Array(w.memory.buffer, codePtr, codeSize).slice();
      side = new WebAssembly.Instance(new WebAssembly.Module(code), {
        env: { memory: w.memory },
      }).exports.exec;
    }
    const base = BigInt(block) * BigInt(n);
    for (let k = 0; k < n; k++) {
      const nonce = base + BigInt(k);
      let hash;
      if (compiled) {
        w.hashwx_exec_begin(ctx, nonce);
        side(regPtr, memPtr);
        hash = BigInt.asUintN(64, w.hashwx_exec_final(ctx));
      } else {
        hash = BigInt.asUintN(64, w.hashwx_exec(ctx, nonce));
      }
      hashes++;
      if (hash <= target) {
        parentPort.postMessage({ nonce: nonce.toString(), hashes, compiled });
        return;
      }
      if (hashes >= maxHashes) throw new Error('hashwx solve exceeded max hashes');
    }
  }
})().catch((err) => { throw err; });
`;

export async function solveHashwxParallel(payload, options = {}) {
  const { c, d, n } = payload || {};
  if (typeof c !== 'string' || !/^[0-9a-f]{64}$/i.test(c)
    || !Number.isInteger(d) || d < 1 || d > 1_000_000_000
    || !Number.isInteger(n) || n < 1 || n > 1_048_576) {
    throw new Error('malformed hashwx challenge payload');
  }
  const maxHashes = options.maxHashes || Math.max(4_000_000, d * 40);
  const deadlineAt = deadlineAtFrom(options, 60_000);
  const timeoutMs = throwIfCapStopped(options, deadlineAt, 'hashwx worker');
  try {
    return await new Promise((resolve, reject) => {
      let settled = false;
      let worker;
      const finish = (fn, value) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        options.signal?.removeEventListener?.('abort', onAbort);
        try {
          const terminated = worker?.terminate();
          if (terminated?.catch) terminated.catch(() => {});
        } catch { /* already gone */ }
        fn(value);
      };
      const onAbort = () => finish(reject,
        abortReasonError(options.signal, 'hashwx worker'));
      const timer = setTimeout(() => finish(reject,
        capTimeoutError('hashwx worker timed out')), Math.max(1, timeoutMs));
      try {
        // workerFactory is a test seam (fake workers); production
        // always spawns the real compiled-mode worker thread.
        worker = typeof options.workerFactory === 'function'
          ? options.workerFactory({ c, d, n, maxHashes })
          : new Worker(HASHWX_WORKER_CODE, {
            eval: true,
            workerData: { c, d, n, wasmBase64: HASHWX_WASM_BASE64, maxHashes },
          });
      } catch (err) {
        finish(reject, err);
        return;
      }
      if (options.signal) {
        if (options.signal.aborted) { onAbort(); return; }
        options.signal.addEventListener('abort', onAbort, { once: true });
      }
      worker.once('message', (msg) => finish(resolve, msg));
      worker.once('error', (err) => finish(reject, err));
      worker.once?.('exit', (code) => finish(reject,
        new Error(`hashwx worker exited (${code}) without a result`)));
    });
  } catch (err) {
    // Never restart sequentially after a timeout/cancellation: the
    // overall deadline is already spent, and a fresh interpreted
    // solve would blow straight past it. Exhausting maxHashes in the
    // worker is likewise final (sequential would redo the same work).
    if (err?.code === 'CAP_TIMEOUT' || err?.code === 'CAP_CANCELLED'
      || options.signal?.aborted || Date.now() >= deadlineAt) {
      throw err?.code ? err : capTimeoutError('hashwx worker timed out');
    }
    if (/exceeded max hashes/.test(err?.message || '')) {
      throw new Error(`hashwx solve exceeded ${maxHashes} hashes (difficulty ${d})`);
    }
    // Worker unavailable (spawn/alloc failure): sequential fallback,
    // bounded by the SAME deadline, not a fresh timeout.
    return solveHashwx(payload, { ...options, deadlineAt });
  }
}
