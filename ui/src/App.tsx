import { lazy, Suspense, useCallback, useEffect, useRef, useState } from 'react';
import type { FormEvent, ReactNode } from 'react';
import {
  Activity,
  Check,
  ChevronDown,
  Copy,
  Database,
  KeyRound,
  LogOut,
  Moon,
  RefreshCw,
  RotateCcw,
  ShieldCheck,
  Sun,
} from 'lucide-react';
import { LoginGate } from './components/LoginGate.tsx';
import { MobileNavBar } from './components/MobileNavBar.tsx';
import { PlaygroundView } from './components/PlaygroundView.tsx';
import { IdentityCheckCard } from './components/IdentityCheckCard.tsx';
import { TopBar } from './components/TopBar.tsx';

// Non-default views load on demand so the first paint does not carry
// Models/Docs/Deploy/Admin code in the initial bundle.
const DeployGuideView = lazy(() =>
  import('./components/DeployGuideView.tsx').then((m) => ({ default: m.DeployGuideView })));
const DevicesAdminCard = lazy(() =>
  import('./components/DevicesAdminCard.tsx').then((m) => ({ default: m.DevicesAdminCard })));
const DeviceGroupsAdminCard = lazy(() =>
  import('./components/DeviceGroupsAdminCard.tsx').then((m) => ({ default: m.DeviceGroupsAdminCard })));
const EpassportAdminCard = lazy(() =>
  import('./components/EpassportAdminCard.tsx').then((m) => ({ default: m.EpassportAdminCard })));
const IncometaxAdminCard = lazy(() =>
  import('./components/IncometaxAdminCard.tsx').then((m) => ({ default: m.IncometaxAdminCard })));
const FamilyCardAdminCard = lazy(() =>
  import('./components/FamilyCardAdminCard.tsx').then((m) => ({ default: m.FamilyCardAdminCard })));
const DocsView = lazy(() =>
  import('./components/DocsView.tsx').then((m) => ({ default: m.DocsView })));
const ModelsView = lazy(() =>
  import('./components/ModelsView.tsx').then((m) => ({ default: m.ModelsView })));
import type {
  AuthStatus,
  CookieStatus,
  ModelLimitRule,
  ModelsResponse,
  PlaygroundLaunchSpec,
  PresetKey,
  PublicModelInfo,
  StudioView,
  UsageSnapshot,
} from './types.ts';

const ADMIN_TOKEN_STORAGE_KEY = 'gemini_gateway_admin_token';
const ACTIVE_VIEW_STORAGE_KEY = 'gemini_gateway_active_view';
const THEME_STORAGE_KEY = 'gemini_gateway_theme';
const STUDIO_VIEWS: StudioView[] = ['playground', 'models', 'docs', 'admin', 'deploy'];

function parseViewValue(value: string | null | undefined): StudioView | null {
  if (!value) return null;
  const cleaned = value.replace(/^#\/?/, '').split(/[/?&]/)[0].trim().toLowerCase();
  return (STUDIO_VIEWS as string[]).includes(cleaned) ? (cleaned as StudioView) : null;
}

// Refresh must land back on the page that was open (Admin included), not
// always on the playground: /admin path first, then URL hash, ?view=,
// then the last view this browser used.
function readInitialView(): StudioView {
  try {
    if (window.location.pathname === '/admin'
      || window.location.pathname.startsWith('/admin/')) {
      return 'admin';
    }
    const searchParams = new URLSearchParams(window.location.search);
    return (
      parseViewValue(window.location.hash) ||
      parseViewValue(searchParams.get('view')) ||
      parseViewValue(window.localStorage.getItem(ACTIVE_VIEW_STORAGE_KEY)) ||
      'playground'
    );
  } catch {
    return 'playground';
  }
}

function readInitialDark(): boolean {
  try {
    const stored = window.localStorage.getItem(THEME_STORAGE_KEY);
    if (stored === 'light') return false;
    if (stored === 'dark') return true;
  } catch {
    // Ignore storage unavailability
  }
  return true;
}

function scrollStorageKey(view: StudioView): string {
  return `gemini_gateway_scroll_${view}`;
}

function readSavedScroll(view: StudioView): number {
  try {
    return Number(window.sessionStorage.getItem(scrollStorageKey(view))) || 0;
  } catch {
    return 0;
  }
}

// Flicker guard: refreshed data that is identical to what is on screen must
// keep the previous reference, otherwise every refresh/poll re-renders the
// model list, selector and schema block even though nothing changed.
function sameJson(a: unknown, b: unknown): boolean {
  return JSON.stringify(a) === JSON.stringify(b);
}

function stableModels(
  prev: PublicModelInfo[],
  next: PublicModelInfo[],
): PublicModelInfo[] {
  if (sameJson(prev, next)) return prev;
  const byId = new Map(prev.map((m) => [m.id, m]));
  return next.map((m) => {
    const old = byId.get(m.id);
    return old && sameJson(old, m) ? old : m;
  });
}

function readStoredAdminToken(): string | null {
  try {
    // localStorage (not sessionStorage): sessionStorage dies with the tab,
    // which logged the owner out on every browser reopen.
    const stored = window.localStorage.getItem(ADMIN_TOKEN_STORAGE_KEY);
    if (stored) return stored;
    const legacy = window.sessionStorage.getItem(ADMIN_TOKEN_STORAGE_KEY);
    if (legacy) window.localStorage.setItem(ADMIN_TOKEN_STORAGE_KEY, legacy);
    return legacy;
  } catch {
    return null;
  }
}

function writeStoredAdminToken(token: string | null): void {
  try {
    if (token) {
      window.localStorage.setItem(ADMIN_TOKEN_STORAGE_KEY, token);
    } else {
      window.localStorage.removeItem(ADMIN_TOKEN_STORAGE_KEY);
      window.sessionStorage.removeItem(ADMIN_TOKEN_STORAGE_KEY);
    }
  } catch {
    // Ignore storage unavailability
  }
}

type SnippetTab = 'multipart' | 'openai' | 'claude' | 'gemini';

const FALLBACK_MODELS: PublicModelInfo[] = [
  {
    id: 'gemini-3.6-flash',
    displayName: 'Gemini 3.6 Flash',
    category: 'flash',
    supportsThinking: true,
    thinkingModes: ['off', 'auto', 'minimal', 'low', 'medium', 'high'],
    defaultThinkingMode: 'off',
    supportsVision: true,
    protocols: ['multipart', 'openai', 'claude', 'gemini'],
    isAvailable: true,
    isAlias: false,
    upstreamModelId: 'fbb127bbb056c959',
    modelNumber: 1,
    description:
      'Balanced default multimodal Flash model on Gemini Web (zexadev Nov 2026 upstream ID fbb127bbb056c959, mode #1).',
  },
  {
    id: 'gemini-3.5-flash-lite',
    displayName: 'Gemini 3.5 Flash-Lite',
    category: 'flash',
    supportsThinking: true,
    thinkingModes: ['off', 'auto', 'minimal', 'low', 'medium', 'high'],
    defaultThinkingMode: 'off',
    supportsVision: true,
    protocols: ['multipart', 'openai', 'claude', 'gemini'],
    isAvailable: true,
    isAlias: false,
    upstreamModelId: 'cf41b0e0dd7d53e5',
    modelNumber: 6,
    description:
      'Ultra-fast ~1s lightweight multimodal & captcha OCR model on Gemini Web (zexadev Nov 2026 upstream ID cf41b0e0dd7d53e5, mode #6).',
  },
  {
    id: 'gemini-4-hydrogen',
    displayName: 'Gemini 4 Hydrogen (3.8 Flash)',
    category: 'flash',
    supportsThinking: true,
    thinkingModes: ['off', 'auto', 'minimal', 'low', 'medium', 'high'],
    defaultThinkingMode: 'auto',
    supportsVision: true,
    protocols: ['multipart', 'openai', 'claude', 'gemini'],
    isAvailable: true,
    isAlias: false,
    upstreamModelId: '56fdd199312815e2',
    modelNumber: 1,
    description:
      'High-speed signed-in multimodal & reasoning model on Gemini Web (zexadev Nov 2026 upstream ID 56fdd199312815e2, mode #1).',
  },
  {
    id: 'gemini-4-neon',
    displayName: 'Gemini 4 Neon (3.1 Pro)',
    category: 'pro',
    supportsThinking: true,
    thinkingModes: ['off', 'auto', 'minimal', 'low', 'medium', 'high'],
    defaultThinkingMode: 'high',
    supportsVision: true,
    protocols: ['multipart', 'openai', 'claude', 'gemini'],
    isAvailable: true,
    isAlias: false,
    upstreamModelId: 'e6fa609c3fa255c0',
    modelNumber: 3,
    description:
      'Deeper multi-step analysis, coding, and reasoning model replacing 3.1 Pro (zexadev Nov 2026 upstream ID e6fa609c3fa255c0, mode #3).',
  },
  {
    id: 'gemini-4-carbon',
    displayName: 'Gemini 4 Carbon (4 Argon)',
    category: 'research',
    supportsThinking: true,
    thinkingModes: ['off', 'auto', 'minimal', 'low', 'medium', 'high'],
    defaultThinkingMode: 'high',
    supportsVision: true,
    protocols: ['multipart', 'openai', 'claude', 'gemini'],
    isAvailable: true,
    isAlias: false,
    upstreamModelId: '95a4c0abcba24364',
    modelNumber: 8,
    description:
      'Flagship complex reasoning, deep research, and architecture model (zexadev Nov 2026 upstream ID 95a4c0abcba24364, mode #8).',
  },
];

const VIEW_META: Record<StudioView, { title: string; subtitle: string }> = {
  playground: {
    title: 'API Request Playground',
    subtitle:
      'Test Multipart, OpenAI, Anthropic Claude, and Google Gemini Native requests with multi-mode Thinking & X-RateLimit headers',
  },
  models: {
    title: 'Live Model Registry & Quotas',
    subtitle:
      'Real Gemini Web models discovered dynamically via otAQ7b RPC with live per-model daily & minute quota tracking',
  },
  docs: {
    title: 'Multi-Protocol API Reference',
    subtitle:
      'Drop-in base URLs, authentication headers, and multi-mode Thinking examples for external automation scripts',
  },
  admin: {
    title: 'Cookie Admin, Devices, e-Passport & Usage Limits',
    subtitle:
      'Cookie store, activation-key devices, e-Passport NID, BRN playground, and usage limits — all in MongoDB when configured',
  },
  deploy: {
    title: 'Railway Deployment',
    subtitle: 'Deploy this Node gateway + React studio on Railway with MongoDB for cookie, usage, and e-Passport storage',
  },
};

function getBarColorClass(ratio: number): string {
  if (ratio >= 0.95) return 'bg-red-600 dark:bg-red-500';
  if (ratio >= 0.75) return 'bg-amber-500';
  return 'bg-emerald-600 dark:bg-emerald-500';
}


type AdminSectionId =
  | 'cookies'
  | 'epassport'
  | 'incometax'
  | 'brn-playground'
  | 'family-card'
  | 'devices'
  | 'device-groups'
  | 'usage'
  | 'snippets';

const ADMIN_SECTION_IDS: AdminSectionId[] = [
  'cookies',
  'epassport',
  'incometax',
  'brn-playground',
  'family-card',
  'devices',
  'device-groups',
  'usage',
  'snippets',
];

/**
 * One-click expand/shrink Admin section. Collapsed by default so opening
 * Admin mounts nothing heavy: a section's code chunk and its data fetches
 * run only on first expand. After that it stays mounted (hidden while
 * shrunk), so re-expanding is instant and form state is kept.
 */
function AdminSection({
  title,
  subtitle,
  badge,
  open,
  onToggle,
  children,
}: {
  title: string;
  subtitle?: string;
  badge?: string;
  open: boolean;
  onToggle: () => void;
  children: ReactNode;
}) {
  // Only an expanded section is mounted. Shrinking unmounts it, so
  // its fetches, timers and WebSockets stop instead of running hidden.
  return (
    <div>
      <button
        type="button"
        aria-expanded={open}
        onClick={onToggle}
        className="flex min-h-[52px] w-full items-center gap-3 rounded-2xl border border-slate-200 bg-white px-4 py-3 text-left shadow-sm ring-1 ring-slate-900/[0.02] transition-colors hover:border-emerald-500 sm:px-5 dark:border-slate-800 dark:bg-[#111827] dark:hover:border-emerald-500"
      >
        <span className="min-w-0 flex-1">
          <span className="block truncate text-sm font-bold tracking-tight text-slate-900 sm:text-base dark:text-slate-100">
            {title}
          </span>
          {subtitle && (
            <span className="mt-0.5 block truncate text-xs text-slate-500 dark:text-slate-400">
              {subtitle}
            </span>
          )}
        </span>
        {badge && (
          <span className="shrink-0 font-mono text-[11px] font-medium text-slate-500 dark:text-slate-400">
            {badge}
          </span>
        )}
        <span className="shrink-0 text-xs font-semibold text-emerald-700 dark:text-emerald-400">
          {open ? 'Shrink' : 'Expand'}
        </span>
        <ChevronDown
          className={`h-4 w-4 shrink-0 text-slate-500 transition-transform dark:text-slate-400 ${open ? 'rotate-180' : ''}`}
        />
      </button>
      {open && <div className="mt-3 sm:mt-4">{children}</div>}
    </div>
  );
}

export default function App() {
  const [authState, setAuthState] = useState<AuthStatus>({
    authRequired: false,
    authenticated: true,
  });
  const [authLoaded, setAuthLoaded] = useState(false);
  const [authCheckError, setAuthCheckError] = useState<string | null>(null);
  const [adminToken, setAdminToken] = useState<string | null>(() => readStoredAdminToken());
  const [activeView, setActiveView] = useState<StudioView>(() => readInitialView());
  const [isDark, setIsDark] = useState<boolean>(() => readInitialDark());

  const [models, setModels] = useState<PublicModelInfo[]>(FALLBACK_MODELS);
  const [liveDiscovered, setLiveDiscovered] = useState(false);
  const [accountSlot, setAccountSlot] = useState('');
  const [loadingModels, setLoadingModels] = useState(false);
  const [modelsFeedback, setModelsFeedback] = useState<{ type: 'ok' | 'err'; text: string } | null>(
    null,
  );

  const [usageSnapshot, setUsageSnapshot] = useState<UsageSnapshot | null>(null);
  const [limitsEnabled, setLimitsEnabled] = useState(true);
  const [rpmLimitInput, setRpmLimitInput] = useState(60);
  const [rpdLimitInput, setRpdLimitInput] = useState(1500);
  const [tpmLimitInput, setTpmLimitInput] = useState(250000);
  const [tpdLimitInput, setTpdLimitInput] = useState(2000000);
  const [modelLimitsInput, setModelLimitsInput] = useState<Record<string, ModelLimitRule>>({});
  const [savingLimits, setSavingLimits] = useState(false);
  const [resettingUsage, setResettingUsage] = useState(false);
  const [usageFeedback, setUsageFeedback] = useState<{ type: 'ok' | 'err'; text: string } | null>(
    null,
  );

  const [apiKeyInput, setApiKeyInput] = useState('');
  const [launchSpec, setLaunchSpec] = useState<PlaygroundLaunchSpec | null>(null);

  const [cookieStatus, setCookieStatus] = useState<CookieStatus | null>(null);
  const [cookieHeader, setCookieHeader] = useState('');
  const [authUser, setAuthUser] = useState('');
  const [saving, setSaving] = useState(false);
  const [refreshingSession, setRefreshingSession] = useState(false);
  const [feedback, setFeedback] = useState<{ type: 'ok' | 'err'; text: string } | null>(null);

  // Admin sections start shrunk; expanding one mounts/loads only that
  // section, so Admin opens fast instead of fetching every card at once.
  const [openAdminSections, setOpenAdminSections] = useState<
    Partial<Record<AdminSectionId, boolean>>
  >({});
  const toggleAdminSection = useCallback((id: AdminSectionId) => {
    setOpenAdminSections((prev) => ({ ...prev, [id]: !prev[id] }));
  }, []);
  const setAllAdminSections = useCallback((open: boolean) => {
    setOpenAdminSections(
      Object.fromEntries(ADMIN_SECTION_IDS.map((id) => [id, open])),
    );
  }, []);

  const [snippetTab, setSnippetTab] = useState<SnippetTab>('openai');
  const [copiedSnippet, setCopiedSnippet] = useState(false);

  // Token ref is declared before every callback that reads it.
  // /api/auth/status reissues a sliding token on each call; if token
  // state were a callback/effect dependency, storing that token would
  // retrigger auth/status -> new token -> auth/status forever (the
  // ProxyPin request explosion), dragging models/cookies and every
  // expanded Admin card's load/socket reconnect along with it.
  const adminTokenRef = useRef<string | null>(adminToken);
  const updateAdminToken = useCallback((nextToken: string | null) => {
    adminTokenRef.current = nextToken;
    setAdminToken(nextToken);
    writeStoredAdminToken(nextToken);
  }, []);

  const selectView = useCallback((view: StudioView) => {
    setActiveView(view);
    try {
      window.localStorage.setItem(ACTIVE_VIEW_STORAGE_KEY, view);
      const nextHash = `#/${view}`;
      if (window.location.hash !== nextHash) {
        window.history.pushState(null, '', nextHash);
      }
    } catch {
      // Ignore storage/history unavailability
    }
  }, []);

  // A 401 (e.g. one request landing mid-redeploy) must never delete the
  // stored login: it only locks the screen, then re-checks the retained
  // token once the server settles and unlocks again if it is still valid.
  // The stored token is cleared only by explicit sign-out; signing in
  // again simply overwrites it.
  const authRecheckTimerRef = useRef<number | null>(null);
  const lastAuthRecheckAtRef = useRef(0);
  const refreshCookieStatusRef = useRef<
    ((tokenOverride?: string | null) => Promise<void>) | null
  >(null);
  const handleUnauthorized = useCallback(() => {
    setAuthState((prev) => ({ ...prev, authRequired: true, authenticated: false }));
    const now = Date.now();
    if (authRecheckTimerRef.current !== null) return;
    if (now - lastAuthRecheckAtRef.current < 15000) return;
    if (!readStoredAdminToken()) return;
    lastAuthRecheckAtRef.current = now;
    authRecheckTimerRef.current = window.setTimeout(() => {
      authRecheckTimerRef.current = null;
      const storedToken = readStoredAdminToken();
      if (!storedToken) return;
      fetch('/api/auth/status', {
        headers: { Authorization: `Bearer ${storedToken}` },
      })
        .then(async (res) => (res.ok ? ((await res.json()) as AuthStatus) : null))
        .then((status) => {
          if (!status || typeof status.authRequired !== 'boolean') return;
          if (!status.authRequired || status.authenticated) {
            const refreshed = (status as AuthStatus & { adminToken?: string }).adminToken;
            if (refreshed) updateAdminToken(refreshed);
            setAuthState(status);
            setAuthCheckError(null);
            void refreshCookieStatusRef.current?.(refreshed || storedToken);
          }
        })
        .catch(() => {
          // Still unreachable; the retained token is re-checked on refresh.
        });
    }, 2500);
  }, [updateAdminToken]);

  const buildAdminHeaders = useCallback(
    (tokenOverride?: string | null): Record<string, string> => {
      const t = tokenOverride ?? adminTokenRef.current;
      return t ? { Authorization: `Bearer ${t}` } : {};
    },
    [],
  );

  // Credential refs keep fetchUsage/fetchModels stable (no auth-effect
  // loops when the sliding token rotates) while still sending the
  // current login/API key: detailed usage and models refresh are
  // authenticated-only now.
  const apiKeyRef = useRef(apiKeyInput);
  apiKeyRef.current = apiKeyInput;
  const buildApiHeaders = useCallback(
    (tokenOverride?: string | null): Record<string, string> => {
      const token = tokenOverride ?? adminTokenRef.current;
      if (token) return { Authorization: `Bearer ${token}` };
      const key = apiKeyRef.current.trim();
      return key ? { 'X-API-Key': key } : {};
    },
    [],
  );

  const syncUsageFormFromSnapshot = useCallback((snap: UsageSnapshot) => {
    setUsageSnapshot((prev) => (prev && sameJson(prev, snap) ? prev : snap));
    setLimitsEnabled(Boolean(snap.config.enabled));
    setRpmLimitInput(snap.config.rpmLimit);
    setRpdLimitInput(snap.config.rpdLimit);
    setTpmLimitInput(snap.config.tpmLimit);
    setTpdLimitInput(snap.config.tpdLimit);
    setModelLimitsInput((prev) =>
      sameJson(prev, snap.config.modelLimits || {}) ? prev : snap.config.modelLimits || {},
    );
  }, []);

  const mergeLiveUsageIntoModels = useCallback((snap: UsageSnapshot) => {
    setUsageSnapshot((prev) => (prev && sameJson(prev, snap) ? prev : snap));
    setModels((prev) => {
      let changed = false;
      const next = prev.map((m) => {
        const nextUsage = snap.models?.[m.id];
        if (!nextUsage || sameJson(m.usage, nextUsage)) return m;
        changed = true;
        return { ...m, usage: nextUsage };
      });
      return changed ? next : prev;
    });
  }, []);

  const fetchUsageSnapshot = useCallback(
    async (syncFormInputs = true, tokenOverride?: string | null) => {
      try {
        const res = await fetch('/api/usage', {
          headers: buildApiHeaders(tokenOverride),
        });
        if (!res.ok) return;
        const snap = (await res.json()) as UsageSnapshot;
        if (snap && snap.config) {
          if (syncFormInputs) {
            syncUsageFormFromSnapshot(snap);
          }
          mergeLiveUsageIntoModels(snap);
        }
      } catch {
        // Ignore transient error
      }
    },
    [buildApiHeaders, mergeLiveUsageIntoModels, syncUsageFormFromSnapshot],
  );

  const modelsFetchInFlight = useRef<Promise<void> | null>(null);
  const fetchModels = useCallback(
    (forceRefresh = false): Promise<void> => {
      // Dedupe background fetches only. A forced refresh (button click)
      // must always run its own fresh fetch with visible feedback —
      // returning an in-flight background promise made the button look
      // dead (no spinner, possibly a cached/non-refresh response).
      if (modelsFetchInFlight.current && !forceRefresh) return modelsFetchInFlight.current;
      const run = (async () => {
        if (forceRefresh) {
          setLoadingModels(true);
          setModelsFeedback(null);
          // Let any in-flight fetch settle first so responses cannot
          // land out of order and overwrite the fresh list.
          if (modelsFetchInFlight.current) {
            try {
              await modelsFetchInFlight.current;
            } catch {
              // Previous fetch errors are reported by that fetch.
            }
          }
        }
        try {
          const res = await fetch(
            forceRefresh ? `/api/models?refresh=1&_=${Date.now()}` : '/api/models',
            { cache: 'no-store', headers: buildApiHeaders() },
          );
          if (!res.ok) throw new Error(`HTTP ${res.status}`);
          const data = (await res.json()) as ModelsResponse;
          if (Array.isArray(data.models) && data.models.length > 0) {
            // Keep previous list visible; swap only if actually changed.
            setModels((prev) => stableModels(prev, data.models));
            setLiveDiscovered(Boolean(data.liveDiscovered));
            setAccountSlot(data.accountSlot || '');
            if (forceRefresh) {
              setModelsFeedback({
                type: 'ok',
                text: `Models refreshed · ${data.models.length} models · ${new Date().toLocaleTimeString()}`,
              });
            }
          } else if (forceRefresh) {
            setModelsFeedback({ type: 'err', text: 'Model refresh returned an empty list.' });
          }
          if (data.usage && data.usage.config) {
            syncUsageFormFromSnapshot(data.usage);
          }
        } catch (err) {
          // Retain existing models list, but never fail silently on a
          // user-triggered refresh.
          if (forceRefresh) {
            setModelsFeedback({
              type: 'err',
              text: `Model refresh failed: ${(err as Error).message || 'network error'}`,
            });
          }
        } finally {
          if (forceRefresh) setLoadingModels(false);
          if (modelsFetchInFlight.current === run) modelsFetchInFlight.current = null;
        }
      })();
      modelsFetchInFlight.current = run;
      return run;
    },
    [buildApiHeaders, syncUsageFormFromSnapshot],
  );

  const refreshCookieStatus = useCallback(
    async (tokenOverride?: string | null) => {
      try {
        const res = await fetch('/api/admin/cookies', {
          headers: buildAdminHeaders(tokenOverride),
        });
        if (res.status === 401) {
          handleUnauthorized();
          return;
        }
        if (res.ok) {
          const nextStatus = (await res.json()) as CookieStatus;
          setCookieStatus(nextStatus);
          if (nextStatus.authUser) setAuthUser(nextStatus.authUser);
        }
      } catch {
        // Ignore transient network error
      }
    },
    [buildAdminHeaders, handleUnauthorized],
  );

  useEffect(() => {
    refreshCookieStatusRef.current = refreshCookieStatus;
  }, [refreshCookieStatus]);

  // Auth bootstrap runs exactly once per page load, whatever token
  // rotation/re-renders follow. The delayed 401 re-check in
  // handleUnauthorized is the only other auth/status caller and is
  // throttled to once per 15s.
  const authBootstrapStartedRef = useRef(false);
  useEffect(() => {
    if (authBootstrapStartedRef.current) return;
    authBootstrapStartedRef.current = true;
    const storedToken = readStoredAdminToken();
    fetch('/api/auth/status', {
      headers: storedToken ? { Authorization: `Bearer ${storedToken}` } : {},
    })
      .then(async (res) => {
        if (!res.ok) {
          throw new Error(`HTTP ${res.status} on /api/auth/status`);
        }
        return (await res.json()) as AuthStatus;
      })
      .then((status) => {
        if (typeof status?.authRequired === 'boolean') {
          const refreshed = (status as AuthStatus & { adminToken?: string }).adminToken;
          if (refreshed) updateAdminToken(refreshed);
          setAuthState(status);
          setAuthCheckError(null);
          setAuthLoaded(true);
          if (status.authRequired && !status.authenticated && storedToken) {
            // Keep the stored login (transient 401 / redeploy): lock for
            // now and let the delayed re-check unlock if it still works.
            handleUnauthorized();
          }
          if (!status.authRequired || status.authenticated) {
            void refreshCookieStatus(refreshed || storedToken);
          }
        } else {
          throw new Error('Unexpected response from /api/auth/status');
        }
      })
      .catch((err) => {
        setAuthCheckError((err as Error).message || 'Could not reach backend /api/auth/status.');
        setAuthState((prev) => ({ ...prev, authRequired: true, authenticated: false }));
        setAuthLoaded(true);
      });
    void fetchModels(false);
  }, [fetchModels, handleUnauthorized, refreshCookieStatus, updateAdminToken]);

  // Usage polling only when it is shown (Models/Admin) and a
  // credential exists to read it with; no background polling on
  // Playground/Docs/Deploy or while logged out.
  const usageVisible =
    activeView === 'models' || (activeView === 'admin' && Boolean(openAdminSections.usage));
  const usageCredentialReady = Boolean(adminToken || apiKeyInput.trim())
    || (authLoaded && !authState.authRequired);
  useEffect(() => {
    if (!usageVisible || !usageCredentialReady) return undefined;
    void fetchUsageSnapshot(false);
    const timer = window.setInterval(() => {
      if (document.visibilityState === 'visible') {
        void fetchUsageSnapshot(false);
      }
    }, 5000);
    return () => window.clearInterval(timer);
  }, [usageVisible, usageCredentialReady, fetchUsageSnapshot]);

  useEffect(() => {
    document.documentElement.classList.toggle('dark', isDark);
    try {
      window.localStorage.setItem(THEME_STORAGE_KEY, isDark ? 'dark' : 'light');
    } catch {
      // Ignore storage unavailability
    }
  }, [isDark]);

  // Normalise the URL to the restored view once, then follow back/forward.
  const initialViewRef = useRef(activeView);
  const initialScrollRef = useRef(readSavedScroll(activeView));
  const activeViewRef = useRef(activeView);
  useEffect(() => {
    activeViewRef.current = activeView;
  }, [activeView]);
  useEffect(() => {
    try {
      window.localStorage.setItem(ACTIVE_VIEW_STORAGE_KEY, initialViewRef.current);
      if (parseViewValue(window.location.hash) !== initialViewRef.current) {
        window.history.replaceState(null, '', `#/${initialViewRef.current}`);
      }
    } catch {
      // Ignore storage/history unavailability
    }
    const onHashChange = () => {
      const view = parseViewValue(window.location.hash);
      if (!view) return;
      setActiveView(view);
      try {
        window.localStorage.setItem(ACTIVE_VIEW_STORAGE_KEY, view);
      } catch {
        // Ignore storage unavailability
      }
    };
    window.addEventListener('hashchange', onHashChange);
    return () => window.removeEventListener('hashchange', onHashChange);
  }, []);

  // Remember scroll per view so a refresh returns to the same place.
  useEffect(() => {
    if ('scrollRestoration' in window.history) {
      window.history.scrollRestoration = 'manual';
    }
    let ticking = false;
    const save = () => {
      try {
        window.sessionStorage.setItem(scrollStorageKey(activeViewRef.current), String(Math.round(window.scrollY)));
      } catch {
        // Ignore storage unavailability
      }
    };
    const onScroll = () => {
      if (ticking) return;
      ticking = true;
      window.requestAnimationFrame(() => {
        ticking = false;
        save();
      });
    };
    window.addEventListener('scroll', onScroll, { passive: true });
    window.addEventListener('pagehide', save);
    return () => {
      window.removeEventListener('scroll', onScroll);
      window.removeEventListener('pagehide', save);
    };
  }, []);

  const scrollRestoredRef = useRef(false);
  useEffect(() => {
    if (!authLoaded || scrollRestoredRef.current) return;
    scrollRestoredRef.current = true;
    const savedScroll = initialScrollRef.current;
    if (savedScroll <= 0) return;
    let cancelled = false;
    const cancel = () => {
      cancelled = true;
    };
    window.addEventListener('wheel', cancel, { passive: true, once: true });
    window.addEventListener('touchmove', cancel, { passive: true, once: true });
    const restore = () => {
      // Async cards (devices, usage) grow the page after first paint, so
      // retry briefly; stop if the user scrolls or switches view.
      if (!cancelled && activeViewRef.current === initialViewRef.current) {
        window.scrollTo(0, savedScroll);
      }
    };
    const frame = window.requestAnimationFrame(restore);
    const timers = [window.setTimeout(restore, 350), window.setTimeout(restore, 900)];
    return () => {
      window.cancelAnimationFrame(frame);
      timers.forEach((timer) => window.clearTimeout(timer));
      window.removeEventListener('wheel', cancel);
      window.removeEventListener('touchmove', cancel);
    };
  }, [authLoaded]);

  function openInPlayground(preset: PresetKey, modelId?: string) {
    setLaunchSpec({ preset, model: modelId, nonce: Date.now() });
    selectView('playground');
  }

  async function handleSaveCookies(e: FormEvent) {
    e.preventDefault();
    if (saving) return;
    if (!cookieHeader.trim()) return;

    setSaving(true);
    setFeedback(null);

    try {
      const payload = {
        mode: 'header',
        cookie_header: cookieHeader.trim(),
        auth_user: authUser.trim(),
      };

      const res = await fetch('/api/admin/cookies', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          ...buildAdminHeaders(),
        },
        body: JSON.stringify(payload),
      });
      const rawText = await res.text();
      let body: CookieStatus & {
        detail?: string;
        message?: string;
        error?: string;
        code?: string;
      } = {} as CookieStatus;
      try {
        body = JSON.parse(rawText);
      } catch {
        // Non-JSON response body
      }

      if (res.status === 401 && body.code !== 'GOOGLE_COOKIES_INVALID') {
        handleUnauthorized();
        return;
      }
      if (!res.ok) {
        const errDetail =
          body.detail ||
          body.message ||
          body.error ||
          (rawText && !rawText.trim().startsWith('<')
            ? `HTTP ${res.status}: ${rawText.slice(0, 180)}`
            : `Backend returned HTTP ${res.status} on POST /api/admin/cookies.`);
        setFeedback({
          type: 'err',
          text: errDetail,
        });
        return;
      }
      setCookieHeader('');
      setCookieStatus(body);
      void fetchModels(true);
      const count = body.availableModels?.length || 0;
      const destLabel =
        body.storageBackend === 'mongodb' || body.mongoConnected
          ? 'MongoDB store'
          : 'server disk store';
      setFeedback({
        type: 'ok',
        text: `Validated session, saved to ${destLabel}, and discovered ${count} model options.`,
      });
    } catch (err) {
      setFeedback({
        type: 'err',
        text: `Network error while saving cookies: ${(err as Error).message || 'Failed to fetch'}`,
      });
    } finally {
      setSaving(false);
    }
  }

  async function handleRefreshCookiesSession() {
    if (refreshingSession) return;
    setRefreshingSession(true);
    setFeedback(null);

    try {
      const res = await fetch('/api/admin/cookies/refresh', {
        method: 'POST',
        headers: buildAdminHeaders(),
      });
      const body = (await res.json().catch(() => ({}))) as CookieStatus & {
        detail?: string;
        code?: string;
        rotated?: boolean;
      };
      if (res.status === 401 && body.code !== 'GOOGLE_COOKIES_INVALID') {
        handleUnauthorized();
        return;
      }
      if (!res.ok) {
        setFeedback({
          type: 'err',
          text: body.detail || 'Google session refresh failed. Paste fresh cookies.',
        });
        return;
      }
      setCookieStatus(body);
      void fetchModels(true);
      setFeedback({
        type: 'ok',
        text: body.rotated
          ? 'Rotated Google cookies and verified SNlM0e keep-alive token.'
          : 'Verified active Google session cookies and refreshed keep-alive timestamp.',
      });
    } catch {
      setFeedback({ type: 'err', text: 'Network error while refreshing Google session.' });
    } finally {
      setRefreshingSession(false);
    }
  }

  async function handleClearCookies() {
    setFeedback(null);
    const res = await fetch('/api/admin/cookies', {
      method: 'DELETE',
      headers: buildAdminHeaders(),
    });
    if (res.status === 401) {
      handleUnauthorized();
      return;
    }
    if (res.ok) {
      setCookieStatus((await res.json()) as CookieStatus);
      void fetchModels(true);
      setFeedback({ type: 'ok', text: 'Cleared encrypted runtime cookies.' });
    }
  }

  // AI Limit toggle: saves immediately (persisted server-side), no Save
  // button needed. Off = our rate/usage limits never block requests
  // (Google upstream limits still apply). Default keeps prior behavior.
  async function handleToggleAiLimit(next: boolean) {
    setLimitsEnabled(next);
    setUsageFeedback(null);
    try {
      const res = await fetch('/api/admin/usage/config', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', ...buildAdminHeaders() },
        body: JSON.stringify({ enabled: next }),
      });
      if (res.status === 401) { handleUnauthorized(); return; }
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const snap = (await res.json()) as UsageSnapshot;
      syncUsageFormFromSnapshot(snap);
      setUsageFeedback({
        type: 'ok',
        text: next
          ? 'AI Limit ON — gateway rate/usage limits enforced.'
          : 'AI Limit OFF — no gateway limit (Google upstream limit still applies).',
      });
    } catch (err) {
      setLimitsEnabled(!next);
      setUsageFeedback({ type: 'err', text: `Failed to save AI Limit toggle: ${(err as Error).message}` });
    }
  }

  async function handleSaveUsageLimits(e: FormEvent) {
    e.preventDefault();
    if (savingLimits) return;
    setSavingLimits(true);
    setUsageFeedback(null);

    try {
      const res = await fetch('/api/admin/usage/config', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          ...buildAdminHeaders(),
        },
        body: JSON.stringify({
          enabled: limitsEnabled,
          rpmLimit: rpmLimitInput,
          rpdLimit: rpdLimitInput,
          tpmLimit: tpmLimitInput,
          tpdLimit: tpdLimitInput,
          modelLimits: modelLimitsInput,
        }),
      });
      if (res.status === 401) {
        handleUnauthorized();
        return;
      }
      if (!res.ok) {
        const errBody = (await res.json().catch(() => ({}))) as { detail?: string };
        setUsageFeedback({
          type: 'err',
          text: errBody.detail || `Failed to save usage limits (HTTP ${res.status}).`,
        });
        return;
      }
      const nextSnap = (await res.json()) as UsageSnapshot;
      syncUsageFormFromSnapshot(nextSnap);
      void fetchModels(false);
      setUsageFeedback({
        type: 'ok',
        text: `Saved gateway & per-model usage limits to ${
          nextSnap.storageBackend === 'mongodb' ? 'MongoDB' : 'server store'
        }.`,
      });
    } catch (err) {
      setUsageFeedback({
        type: 'err',
        text: `Network error saving usage limits: ${(err as Error).message}`,
      });
    } finally {
      setSavingLimits(false);
    }
  }

  async function handleResetUsageCounters() {
    if (resettingUsage) return;
    setResettingUsage(true);
    setUsageFeedback(null);

    try {
      const res = await fetch('/api/admin/usage/reset', {
        method: 'POST',
        headers: buildAdminHeaders(),
      });
      if (res.status === 401) {
        handleUnauthorized();
        return;
      }
      if (res.ok) {
        const nextSnap = (await res.json()) as UsageSnapshot;
        syncUsageFormFromSnapshot(nextSnap);
        void fetchModels(false);
        setUsageFeedback({
          type: 'ok',
          text: 'Reset all minute and daily usage counters.',
        });
      }
    } catch {
      setUsageFeedback({ type: 'err', text: 'Failed to reset usage counters.' });
    } finally {
      setResettingUsage(false);
    }
  }

  async function handleLogout() {
    if (authRecheckTimerRef.current !== null) {
      window.clearTimeout(authRecheckTimerRef.current);
      authRecheckTimerRef.current = null;
    }
    try {
      await fetch('/api/logout', { method: 'POST', headers: buildAdminHeaders() });
    } catch {
      // Still sign out locally: stored token cleared below, cookie
      // cleared by the server when reachable.
    } finally {
      updateAdminToken(null);
      setCookieStatus(null);
      setCookieHeader('');
      setFeedback(null);
      setAuthState((prev) => ({ ...prev, authRequired: true, authenticated: false }));
    }
  }

  function handleLoginSuccess(token?: string) {
    const nextToken = token || null;
    updateAdminToken(nextToken);
    setAuthState((prev) => ({ ...prev, authRequired: true, authenticated: true }));
    void refreshCookieStatus(nextToken);
    void fetchUsageSnapshot(true, nextToken);
    void fetchModels(false);
  }

  function getAdminSnippet(tab: SnippetTab): string {
    const origin = typeof window !== 'undefined' ? window.location.origin : '';
    const sampleModel = models[0]?.id || 'gemini-2.5-flash';
    if (tab === 'multipart') {
      return `curl -X POST "${origin}/api/generate" \\
  -H "Authorization: Bearer YOUR_APP_PASSWORD" \\
  -F "prompt=Extract structured JSON from this image" \\
  -F "model=${sampleModel}" \\
  -F "thinking_mode=auto" \\
  -F "json_mode=true" \\
  -F "files=@document.jpg"`;
    }
    if (tab === 'openai') {
      return `from openai import OpenAI

client = OpenAI(base_url="${origin}/v1", api_key="YOUR_APP_PASSWORD")
resp = client.chat.completions.create(
    model="${sampleModel}",
    reasoning_effort="high",
    messages=[{"role": "user", "content": "Solve this step by step!"}],
)
print("Reasoning:", getattr(resp.choices[0].message, "reasoning_content", None))
print("Answer:", resp.choices[0].message.content)`;
    }
    if (tab === 'claude') {
      return `import anthropic

client = anthropic.Anthropic(base_url="${origin}", api_key="YOUR_APP_PASSWORD")
msg = client.messages.create(
    model="${sampleModel}",
    max_tokens=4096,
    thinking={"type": "enabled", "budget_tokens": 8192},
    messages=[{"role": "user", "content": "Hello from Anthropic SDK!"}],
)
for block in msg.content:
    print(block.type, getattr(block, "thinking", None) or getattr(block, "text", None))`;
    }
    return `curl -X POST "${origin}/v1beta/models/${sampleModel}:generateContent" \\
  -H "x-goog-api-key: YOUR_APP_PASSWORD" \\
  -H "Content-Type: application/json" \\
  -d '{"contents":[{"role":"user","parts":[{"text":"Hello Gemini Native!"}]}],"generationConfig":{"thinkingConfig":{"thinkingLevel":"HIGH"}}}'`;
  }

  async function handleCopySnippet() {
    await navigator.clipboard.writeText(getAdminSnippet(snippetTab));
    setCopiedSnippet(true);
    setTimeout(() => setCopiedSnippet(false), 1500);
  }

  const isAdminLocked = !authLoaded || (authState.authRequired && !authState.authenticated);
  // Website Identity Check is Admin-login only (panel uses device token).
  const isIdentityLocked = !authLoaded || !authState.authRequired || !authState.authenticated;

  const statusLabel = !cookieStatus
    ? liveDiscovered
      ? `Session Active${accountSlot ? ` · /u/${accountSlot}` : ''}`
      : 'Admin Protected'
    : !cookieStatus.configured
      ? cookieStatus.mongoConnected
        ? 'No Cookies Saved'
        : 'No Cookies Saved'
      : [
          cookieStatus.storageBackend === 'mongodb'
            ? 'MongoDB Store'
            : cookieStatus.source === 'admin_store'
              ? 'Server Store'
              : 'Env Fallback',
          cookieStatus.mode === 'header' ? 'Full Header' : 'Cookie Pair',
          cookieStatus.poolSyncPending
            ? 'Pool Syncing…'
            : cookieStatus.poolConfigured === false
              ? cookieStatus.storedInMongo
                ? 'Pool Empty — sync failed, see below'
                : 'Pool Empty — paste cookie'
            : cookieStatus.poolCount
              ? `Pool ${cookieStatus.poolCount}`
              : null,
          cookieStatus.authUser ? `/u/${cookieStatus.authUser}` : null,
          cookieStatus.fingerprint ? `#${cookieStatus.fingerprint}` : null,
        ]
          .filter(Boolean)
          .join(' · ');

  const canSubmitCookies = !saving && cookieHeader.trim().length > 0;

  const meta = VIEW_META[activeView];

  const gReqMin = usageSnapshot?.global.requestsThisMinute ?? 0;
  const gReqDay = usageSnapshot?.global.requestsToday ?? 0;
  const gTokMin = usageSnapshot?.global.tokensThisMinute ?? 0;
  const gTokDay = usageSnapshot?.global.tokensToday ?? 0;

  const rpmRatio = rpmLimitInput > 0 ? Math.min(1, gReqMin / rpmLimitInput) : 0;
  const rpdRatio = rpdLimitInput > 0 ? Math.min(1, gReqDay / rpdLimitInput) : 0;
  const tpmRatio = tpmLimitInput > 0 ? Math.min(1, gTokMin / tpmLimitInput) : 0;
  const tpdRatio = tpdLimitInput > 0 ? Math.min(1, gTokDay / tpdLimitInput) : 0;

  return (
    <div className="min-h-screen overflow-x-hidden bg-slate-100 text-slate-900 dark:bg-[#090D16] dark:text-slate-100">
      <TopBar
        activeView={activeView}
        onSelectView={selectView}
        primaryActionLabel={
          activeView === 'admin'
            ? 'Clear Cookies'
            : loadingModels
              ? 'Refreshing…'
              : 'Refresh Models'
        }
        primaryActionLoading={activeView !== 'admin' && loadingModels}
        onPrimaryAction={() => {
          if (activeView === 'admin') {
            void handleClearCookies();
          } else {
            void fetchModels(true);
          }
        }}
        primaryActionDisabled={
          activeView === 'admin'
            ? isAdminLocked || cookieStatus?.source !== 'admin_store'
            : loadingModels
        }
      />

      <main className="mx-auto max-w-[1440px] space-y-4 px-3.5 py-5 pb-28 sm:px-5 md:space-y-6 md:px-6 md:py-7 lg:pb-10">
        {/* Workspace Toolbar Header */}
        <div className="flex flex-wrap items-end justify-between gap-4 pb-1 md:gap-6">
          <div className="min-w-0">
            <h1 className="text-2xl leading-tight font-bold tracking-[-0.025em] text-balance text-slate-950 sm:text-[32px] dark:text-white">
              {meta.title}
            </h1>
            <p className="mt-1.5 max-w-2xl text-sm leading-relaxed sm:text-[15px] text-slate-600 dark:text-slate-400">{meta.subtitle}</p>
          </div>

          <div className="flex flex-wrap items-center gap-2 sm:gap-3">
            <span className="max-w-full inline-flex items-center rounded-full sm:min-h-[36px] border border-slate-200 bg-white px-3 py-1.5 font-mono text-xs leading-relaxed break-words text-slate-600 dark:border-slate-700 dark:bg-[#111827] dark:text-slate-300">
              {statusLabel}
            </span>

            {authState.authRequired && authState.authenticated && (
              <button
                type="button"
                onClick={() => void handleLogout()}
                className="inline-flex min-h-[40px] items-center justify-center gap-1.5 whitespace-nowrap rounded-lg border border-slate-200 bg-white px-3 py-1.5 text-xs font-semibold text-slate-700 transition-colors focus-visible:ring-2 focus-visible:ring-emerald-500/40 focus-visible:outline-none hover:border-red-400 sm:min-h-[44px] sm:px-3.5 sm:text-[13px] hover:text-red-600 dark:border-slate-700 dark:bg-[#111827] dark:text-slate-300 dark:hover:text-red-400"
              >
                <LogOut className="h-3.5 w-3.5" />
                <span>Sign Out</span>
              </button>
            )}

            <button
              type="button"
              onClick={() => setIsDark((d) => !d)}
              className="inline-flex min-h-[40px] items-center justify-center gap-1.5 whitespace-nowrap rounded-lg border border-slate-200 bg-white px-3 py-1.5 text-xs font-semibold text-slate-700 transition-colors focus-visible:ring-2 focus-visible:ring-emerald-500/40 focus-visible:outline-none hover:bg-slate-100 sm:min-h-[44px] sm:px-3.5 sm:text-[13px] dark:border-slate-700 dark:bg-[#111827] dark:text-slate-200 dark:hover:bg-slate-800"
            >
              {isDark ? <Sun className="h-3.5 w-3.5" /> : <Moon className="h-3.5 w-3.5" />}
              <span>{isDark ? 'Light Mode' : 'Dark Mode'}</span>
            </button>
          </div>
        </div>

        {modelsFeedback && (
          <div
            role="status"
            className={`rounded-xl border px-4 py-2.5 text-xs leading-relaxed font-medium sm:text-[13px] ${
              modelsFeedback.type === 'ok'
                ? 'border-emerald-300 bg-emerald-50 text-emerald-900 dark:border-emerald-900/70 dark:bg-emerald-950/40 dark:text-emerald-200'
                : 'border-red-300 bg-red-50 text-red-900 dark:border-red-900/70 dark:bg-red-950/40 dark:text-red-200'
            }`}
          >
            {modelsFeedback.text}
          </div>
        )}

        {activeView === 'playground' && (
          <PlaygroundView
            authState={authState}
            adminToken={adminToken}
            identityLocked={isIdentityLocked}
            models={models}
            liveDiscovered={liveDiscovered}
            loadingModels={loadingModels}
            onRefreshModels={() => void fetchModels(true)}
            onUsageUpdated={() => {
              // Usage snapshot already merges per-model usage; a second
              // models fetch here swapped the list twice (flicker).
              void fetchUsageSnapshot();
            }}
            launchSpec={launchSpec}
            clearSignal={0}
            apiKeyInput={apiKeyInput}
            onApiKeyChange={setApiKeyInput}
          />
        )}

        {activeView === 'models' && (
          <Suspense fallback={null}>
          <ModelsView
            models={models}
            liveDiscovered={liveDiscovered}
            accountSlot={accountSlot}
            loading={loadingModels}
            usageSnapshot={usageSnapshot}
            onRefresh={() => void fetchModels(true)}
            onTestModel={(preset, modelId) => openInPlayground(preset, modelId)}
          />
          </Suspense>
        )}

        {activeView === 'docs' && (
          <Suspense fallback={null}>
            <DocsView onOpenInPlayground={(preset) => openInPlayground(preset)} />
          </Suspense>
        )}

        {activeView === 'deploy' &&
          (isAdminLocked ? (
            <LoginGate onSuccess={handleLoginSuccess} />
          ) : (
            <Suspense fallback={null}>
              <DeployGuideView adminToken={adminToken} />
            </Suspense>
          ))}

        {activeView === 'admin' &&
          (isAdminLocked ? (
            <LoginGate onSuccess={handleLoginSuccess} />
          ) : (
            <div className="mx-auto max-w-[1200px] space-y-4 sm:space-y-6">
              {authCheckError && (
                <div className="rounded-xl border border-red-300 bg-red-50 px-4 py-3 text-xs leading-relaxed sm:text-[13px] text-red-900 dark:border-red-900/70 dark:bg-red-950/40 dark:text-red-200">
                  <strong>Backend API connection error ({authCheckError}).</strong> Check that the
                  gateway service is running and <code className="font-mono">/api/health</code>{' '}
                  answers.
                </div>
              )}

              {authState.adminPasswordWarning && (
                <div className="rounded-xl border border-amber-300 bg-amber-50 px-4 py-3 text-xs leading-relaxed sm:text-[13px] text-amber-900 dark:border-amber-800/70 dark:bg-amber-950/40 dark:text-amber-200">
                  <strong>{authState.adminPasswordWarning}.</strong> The API key
                  (APP_PASSWORD) is shared with panel users — Admin needs its own
                  password.
                </div>
              )}

              {authLoaded && !authCheckError && !authState.authRequired && (
                <div className="rounded-xl border border-amber-300 bg-amber-50 px-4 py-3 text-xs leading-relaxed sm:text-[13px] text-amber-900 dark:border-amber-800/70 dark:bg-amber-950/40 dark:text-amber-200">
                  <strong>APP_PASSWORD is not set.</strong> Set{' '}
                  <code className="font-mono">APP_PASSWORD</code> in your host environment
                  variables to lock Cookie Admin and require API key authentication.
                </div>
              )}

              <div className="flex items-center justify-between gap-3">
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  Sections load only when expanded.
                </p>
                <div className="flex shrink-0 items-center gap-2">
                  <button
                    type="button"
                    onClick={() => setAllAdminSections(true)}
                    className="inline-flex min-h-[36px] items-center rounded-lg border border-slate-200 bg-white px-3 py-1.5 text-xs font-semibold text-slate-700 hover:border-emerald-500 hover:text-emerald-700 dark:border-slate-700 dark:bg-[#111827] dark:text-slate-200 dark:hover:border-emerald-500 dark:hover:text-emerald-400"
                  >
                    Expand all
                  </button>
                  <button
                    type="button"
                    onClick={() => setAllAdminSections(false)}
                    className="inline-flex min-h-[36px] items-center rounded-lg border border-slate-200 bg-white px-3 py-1.5 text-xs font-semibold text-slate-700 hover:border-emerald-500 hover:text-emerald-700 dark:border-slate-700 dark:bg-[#111827] dark:text-slate-200 dark:hover:border-emerald-500 dark:hover:text-emerald-400"
                  >
                    Shrink all
                  </button>
                </div>
              </div>

              <AdminSection
                title="Google Session Cookies"
                subtitle="Cookie store status and save/refresh"
                badge={statusLabel}
                open={Boolean(openAdminSections.cookies)}
                onToggle={() => toggleAdminSection('cookies')}
              >
              <section className="rounded-2xl border border-slate-200 bg-white p-4 shadow-sm sm:p-6 ring-1 ring-slate-900/[0.02] dark:border-slate-800 dark:bg-[#111827]">
                <div className="mb-5 flex flex-wrap items-start justify-between gap-3 border-b border-slate-100 pb-4 dark:border-slate-800">
                  <div className="flex items-start gap-2.5">
                    <div className="mt-0.5 flex h-9 w-9 shrink-0 items-center justify-center rounded-xl bg-emerald-50 text-emerald-700 ring-1 ring-emerald-100 dark:bg-emerald-950/60 dark:text-emerald-400 dark:ring-emerald-900/60">
                      <KeyRound className="h-4 w-4" />
                    </div>
                    <div>
                      <h2 className="text-base font-bold tracking-tight text-slate-900 sm:text-lg dark:text-slate-100">
                        Google Session Cookies
                      </h2>
                      <p className="mt-0.5 text-xs leading-relaxed text-slate-500 dark:text-slate-400">
                        Live-validated against Gemini and saved in MongoDB (cold-start loaded,
                        written back in the background); server file fallback only when
                        MongoDB is not configured.
                      </p>
                    </div>
                  </div>

                  <div className="flex flex-wrap items-center gap-2.5">
                    <div className="flex items-center gap-1.5 font-mono text-xs font-medium text-slate-600 dark:text-slate-300">
                      <ShieldCheck
                        className={`h-4 w-4 shrink-0 ${
                          cookieStatus?.configured
                            ? 'text-emerald-600 dark:text-emerald-400'
                            : 'text-slate-400'
                        }`}
                      />
                      <span>{statusLabel}</span>
                    </div>

                    {cookieStatus?.configured && (
                      <button
                        type="button"
                        onClick={() => void handleRefreshCookiesSession()}
                        disabled={refreshingSession}
                        className="inline-flex min-h-[40px] items-center gap-1.5 whitespace-nowrap rounded-lg border border-slate-200 bg-slate-50 px-3 py-1.5 text-xs font-semibold text-slate-700 transition-colors hover:border-emerald-500 hover:text-emerald-700 disabled:opacity-50 sm:min-h-0 dark:border-slate-700 dark:bg-[#090D16] dark:text-slate-200 dark:hover:border-emerald-500 dark:hover:text-emerald-400"
                      >
                        <RefreshCw
                          className={`h-3.5 w-3.5 ${refreshingSession ? 'animate-spin' : ''}`}
                        />
                        <span>{refreshingSession ? 'Refreshing...' : 'Refresh Session'}</span>
                      </button>
                    )}
                  </div>
                </div>

                {/* MongoDB Connection Status Row */}
                <div className="mb-4 flex flex-wrap items-center justify-between gap-2 rounded-xl border border-slate-200 bg-slate-50 px-3.5 py-3 text-xs leading-relaxed break-words dark:border-slate-800 dark:bg-[#090D16]">
                  <div className="flex items-center gap-2">
                    <Database
                      className={`h-3.5 w-3.5 shrink-0 ${
                        cookieStatus?.mongoConnected
                          ? 'text-emerald-600 dark:text-emerald-400'
                          : cookieStatus?.mongoConfigured
                            ? 'text-red-500 dark:text-red-400'
                            : 'text-slate-400'
                      }`}
                    />
                    <span className="font-semibold text-slate-800 dark:text-slate-200">
                      Database Persistence:
                    </span>
                    <span
                      className={`font-mono ${
                        cookieStatus?.mongoConnected
                          ? 'text-emerald-700 dark:text-emerald-400'
                          : cookieStatus?.mongoConfigured
                            ? 'text-red-600 dark:text-red-400'
                            : 'text-slate-600 dark:text-slate-400'
                      }`}
                    >
                      {cookieStatus?.mongoConnected
                        ? 'MongoDB Connected'
                        : cookieStatus?.mongoConfigured
                          ? 'MongoDB Unreachable · Using Server File Store'
                          : 'Server File Store (/data volume)'}
                    </span>
                  </div>
                  {cookieStatus?.lastRefreshedAt && (
                    <span className="font-mono text-[11px] tabular-nums text-slate-500 dark:text-slate-400">
                      Last keep-alive: {new Date(cookieStatus.lastRefreshedAt).toLocaleString()}
                    </span>
                  )}
                  {cookieStatus?.backendState && (
                    <span className="font-mono text-[11px] tabular-nums text-slate-500 dark:text-slate-400">
                      Backend DB in MongoDB:{' '}
                      {cookieStatus.backendState.snapshotPresent
                        ? `snapshot ${cookieStatus.backendState.lastBackupAt || cookieStatus.backendState.snapshotUpdatedAt ? new Date((cookieStatus.backendState.lastBackupAt || cookieStatus.backendState.snapshotUpdatedAt) as string).toLocaleString() : 'present'}${cookieStatus.backendState.lastRestoreAt ? ` · restored ${new Date(cookieStatus.backendState.lastRestoreAt).toLocaleString()}` : ''}`
                        : 'no snapshot yet'}
                      {cookieStatus.backendState.lastError
                        ? ` · ${cookieStatus.backendState.lastError}`
                        : ''}
                    </span>
                  )}
                </div>

                {cookieStatus?.storedInMongo && cookieStatus?.decryptOk === false && (
                  <div className="mb-4 rounded-lg border border-red-300 bg-red-50/90 px-3.5 py-2.5 text-xs leading-relaxed sm:text-[13px] text-red-900 dark:border-red-900/70 dark:bg-red-950/40 dark:text-red-200">
                    Cookie is stored in MongoDB but cannot be decrypted with the current
                    secret. {cookieStatus.mongoError}
                  </div>
                )}
                {cookieStatus?.lastSyncError && (
                  <div className="mb-4 rounded-lg border border-amber-300 bg-amber-50/90 px-3.5 py-2.5 text-xs leading-relaxed sm:text-[13px] text-amber-950 dark:border-amber-800/70 dark:bg-amber-950/35 dark:text-amber-200">
                    Last pool sync: {cookieStatus.lastSyncError}
                  </div>
                )}
                {cookieStatus?.mongoConfigured &&
                  !cookieStatus?.mongoConnected &&
                  cookieStatus?.mongoError && (
                    <div className="mb-4 rounded-lg border border-red-300 bg-red-50/90 px-3.5 py-2.5 text-xs leading-relaxed sm:text-[13px] text-red-900 dark:border-red-900/70 dark:bg-red-950/40 dark:text-red-200">
                      <strong>MongoDB connection error:</strong>{' '}
                      <span className="font-mono">{cookieStatus.mongoError}</span>. Verify{' '}
                      <code className="font-mono">MONGODB_URI</code> and Atlas IP network access
                      (allow Railway egress IPs).
                    </div>
                  )}

                {cookieStatus?.ephemeralStorage && (
                  <div className="mb-4 rounded-lg border border-amber-300 bg-amber-50/90 px-3.5 py-2.5 text-xs leading-relaxed sm:text-[13px] text-amber-950 dark:border-amber-800/70 dark:bg-amber-950/35 dark:text-amber-200">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <strong>Ephemeral Storage Notice</strong>
                      <span className="font-mono text-[11px] font-semibold">
                        Env Fallback:{' '}
                        {cookieStatus.envFallbackConfigured ? 'Configured' : 'Not Configured'}
                      </span>
                    </div>
                    <p className="mt-1">
                      MongoDB is not connected, so cookies live in temporary storage and reset
                      on redeploy. Set <code className="font-mono">MONGODB_URI</code> (or Railway{' '}
                      <code className="font-mono">MONGO_URL</code>) so cookies and usage quotas
                      persist in MongoDB.
                    </p>
                  </div>
                )}

                <div className="mb-4 rounded-lg border border-slate-200 bg-slate-50 px-3.5 py-2.5 text-xs leading-relaxed sm:text-[13px] text-slate-600 dark:border-slate-800 dark:bg-[#090D16] dark:text-slate-300">
                  <strong>Prevent fast cookie expiration (Chrome / Edge DBSC):</strong> Cookies
                  copied from a regular Chrome or Edge profile expire rapidly because active
                  browsing rotates device-bound tokens. Open a fresh{' '}
                  <strong>Chrome Incognito</strong> or <strong>Firefox Private</strong> window, sign
                  in to <code className="font-mono">gemini.google.com</code>, copy the{' '}
                  <code className="font-mono">Cookie</code> header from{' '}
                  <code className="font-mono">otAQ7b</code>, and{' '}
                  <strong>close the private window without clicking Sign Out</strong>.
                </div>

                <form onSubmit={handleSaveCookies} className="space-y-4">
                    <div>
                      <label
                        htmlFor="cookie-header-input"
                        className="mb-1.5 block text-xs font-medium text-slate-700 dark:text-slate-300"
                      >
                        Full Browser Cookie Header (from F12 &rarr; Network &rarr;{' '}
                        <code className="font-mono">otAQ7b</code> Cookie header)
                      </label>
                      <textarea
                        id="cookie-header-input"
                        rows={4}
                        autoComplete="off"
                        autoCapitalize="none"
                        autoCorrect="off"
                        spellCheck={false}
                        value={cookieHeader}
                        onChange={(e) => setCookieHeader(e.target.value)}
                        placeholder="Paste full Cookie header: __Secure-1PSID=...; __Secure-1PSIDTS=...; NID=..."
                        required
                        className="w-full rounded-xl border border-slate-200 bg-slate-50 px-3 py-2.5 font-mono text-xs leading-relaxed text-slate-900 outline-none focus:border-emerald-500 focus:ring-2 focus:ring-emerald-500/20 dark:border-slate-700 dark:bg-[#090D16] dark:text-slate-100"
                      />
                    </div>
                  <div>
                    <label
                      htmlFor="auth-user-input"
                      className="mb-1.5 block text-xs font-medium text-slate-700 dark:text-slate-300"
                    >
                      Google Account Slot (Optional — e.g. <code className="font-mono">2</code> for{' '}
                      <code className="font-mono">/u/2/app</code>, blank for default)
                    </label>
                    <input
                      id="auth-user-input"
                      type="text"
                      inputMode="numeric"
                      value={authUser}
                      onChange={(e) => setAuthUser(e.target.value.replace(/[^\d]/g, ''))}
                      placeholder="Leave empty unless Gemini URL has /u/<number>/"
                      className="min-h-[44px] w-full max-w-xs rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 font-mono text-xs text-slate-900 outline-none focus:border-emerald-500 focus:ring-2 focus:ring-emerald-500/20 dark:border-slate-700 dark:bg-[#090D16] dark:text-slate-100"
                    />
                  </div>

                  {feedback && (
                    <div
                      role={feedback.type === 'err' ? 'alert' : 'status'}
                      className={`rounded-xl border px-3.5 py-3 text-xs leading-relaxed break-words ${
                        feedback.type === 'err'
                          ? 'border-red-200 bg-red-50 text-red-700 dark:border-red-900/70 dark:bg-red-950/60 dark:text-red-300'
                          : 'border-emerald-200 bg-emerald-50 text-emerald-800 dark:border-emerald-900/70 dark:bg-emerald-950/60 dark:text-emerald-300'
                      }`}
                    >
                      {feedback.text}
                    </div>
                  )}

                  <div className="flex items-center justify-end gap-3 pt-1">
                    <button
                      type="submit"
                      disabled={!canSubmitCookies}
                      className="min-h-[44px] w-full rounded-xl bg-emerald-700 px-4 py-2 text-sm font-semibold text-white shadow-sm transition-colors hover:bg-emerald-800 focus-visible:ring-2 focus-visible:ring-emerald-500/40 focus-visible:outline-none disabled:cursor-not-allowed disabled:opacity-50 sm:w-auto dark:bg-emerald-700 dark:hover:bg-emerald-800"
                    >
                      {saving ? 'Validating & Encrypting...' : 'Save & Validate Cookies'}
                    </button>
                  </div>
                </form>
              </section>
              </AdminSection>

              <AdminSection
                title="e-Passport NID"
                subtitle="Shared e-Passport login and NID check config"
                open={Boolean(openAdminSections['epassport'])}
                onToggle={() => toggleAdminSection('epassport')}
              >
                <Suspense
                  fallback={
                    <div className="rounded-2xl border border-slate-200 bg-white px-4 py-6 text-center text-xs text-slate-500 shadow-sm dark:border-slate-800 dark:bg-[#111827] dark:text-slate-400">
                      Loading e-Passport NID…
                    </div>
                  }
                >
                  <EpassportAdminCard
                    adminToken={adminToken}
                    onUnauthorized={handleUnauthorized}
                  />
                </Suspense>
              </AdminSection>

              <AdminSection
                title="Income Tax (Number Belongs To)"
                subtitle="Proxy, mobile check and saved verify history"
                open={Boolean(openAdminSections['incometax'])}
                onToggle={() => toggleAdminSection('incometax')}
              >
                <Suspense
                  fallback={
                    <div className="rounded-2xl border border-slate-200 bg-white px-4 py-6 text-center text-xs text-slate-500 shadow-sm dark:border-slate-800 dark:bg-[#111827] dark:text-slate-400">
                      Loading Income Tax (Number Belongs To)…
                    </div>
                  }
                >
                  <IncometaxAdminCard
                    adminToken={adminToken}
                    onUnauthorized={handleUnauthorized}
                  />
                </Suspense>
              </AdminSection>

              <AdminSection
                title="BRN Playground"
                subtitle="BRN Search / eVerify / captcha methods"
                badge="3 methods"
                open={Boolean(openAdminSections['brn-playground'])}
                onToggle={() => toggleAdminSection('brn-playground')}
              >
                <Suspense
                  fallback={
                    <div className="rounded-2xl border border-slate-200 bg-white px-4 py-6 text-center text-xs text-slate-500 shadow-sm dark:border-slate-800 dark:bg-[#111827] dark:text-slate-400">
                      Loading BRN Playground…
                    </div>
                  }
                >
                  <IdentityCheckCard
                    adminToken={adminToken}
                    locked={isIdentityLocked}
                    initialMethod="brn-search"
                  />
                </Suspense>
              </AdminSection>

              <AdminSection
                title="Family Card Saved Families"
                subtitle="MongoDB checker records, profile and JSON download"
                open={Boolean(openAdminSections['family-card'])}
                onToggle={() => toggleAdminSection('family-card')}
              >
                <Suspense
                  fallback={
                    <div className="rounded-2xl border border-slate-200 bg-white px-4 py-6 text-center text-xs text-slate-500 shadow-sm dark:border-slate-800 dark:bg-[#111827] dark:text-slate-400">
                      Loading Family Card Saved Families…
                    </div>
                  }
                >
                  <FamilyCardAdminCard
                    adminToken={adminToken}
                    onUnauthorized={handleUnauthorized}
                  />
                </Suspense>
              </AdminSection>

              <AdminSection
                title="Devices"
                subtitle="Activation keys for the Family Card Pro panel"
                open={Boolean(openAdminSections['devices'])}
                onToggle={() => toggleAdminSection('devices')}
              >
                <Suspense
                  fallback={
                    <div className="rounded-2xl border border-slate-200 bg-white px-4 py-6 text-center text-xs text-slate-500 shadow-sm dark:border-slate-800 dark:bg-[#111827] dark:text-slate-400">
                      Loading Devices…
                    </div>
                  }
                >
                  <DevicesAdminCard
                    adminToken={adminToken}
                    onUnauthorized={handleUnauthorized}
                  />
                </Suspense>
              </AdminSection>

              <AdminSection
                title="Device Groups & Voice"
                subtitle="Groups, chat and voice devices"
                open={Boolean(openAdminSections['device-groups'])}
                onToggle={() => toggleAdminSection('device-groups')}
              >
                <Suspense
                  fallback={
                    <div className="rounded-2xl border border-slate-200 bg-white px-4 py-6 text-center text-xs text-slate-500 shadow-sm dark:border-slate-800 dark:bg-[#111827] dark:text-slate-400">
                      Loading Device Groups & Voice…
                    </div>
                  }
                >
                  <DeviceGroupsAdminCard
                    adminToken={adminToken}
                    onUnauthorized={handleUnauthorized}
                  />
                </Suspense>
              </AdminSection>

              <AdminSection
                title="Gateway Rate Limits & Per-Model Usage Quotas"
                subtitle="Live usage bars and limit settings"
                open={Boolean(openAdminSections.usage)}
                onToggle={() => toggleAdminSection('usage')}
              >
              {/* Gateway Rate Limits & Per-Model Usage Quotas */}
              <section className="rounded-2xl border border-slate-200 bg-white p-4 shadow-sm sm:p-6 ring-1 ring-slate-900/[0.02] dark:border-slate-800 dark:bg-[#111827]">
                <div className="mb-5 flex flex-wrap items-start justify-between gap-3 border-b border-slate-100 pb-4 dark:border-slate-800">
                  <div className="flex items-start gap-2.5">
                    <div className="mt-0.5 flex h-9 w-9 shrink-0 items-center justify-center rounded-xl bg-emerald-50 text-emerald-700 ring-1 ring-emerald-100 dark:bg-emerald-950/60 dark:text-emerald-400 dark:ring-emerald-900/60">
                      <Activity className="h-4 w-4" />
                    </div>
                    <div>
                      <h2 className="text-base font-bold tracking-tight text-slate-900 sm:text-lg dark:text-slate-100">
                        Gateway Rate Limits &amp; Per-Model Usage Quotas
                      </h2>
                      <p className="mt-0.5 text-xs leading-relaxed text-slate-500 dark:text-slate-400">
                        Persisted in MongoDB when configured (file fallback otherwise) with{' '}
                        <code className="font-mono">X-RateLimit-*</code> headers and HTTP{' '}
                        <code className="font-mono">429</code> enforcement.
                      </p>
                    </div>
                  </div>

                  <div className="flex flex-wrap items-center gap-2">
                    <button
                      type="button"
                      onClick={() => void fetchUsageSnapshot()}
                      className="inline-flex min-h-[40px] items-center gap-1.5 whitespace-nowrap rounded-lg border border-slate-200 bg-slate-50 px-3 py-1.5 text-xs font-semibold text-slate-700 hover:bg-slate-100 sm:min-h-0 dark:border-slate-700 dark:bg-[#090D16] dark:text-slate-200"
                    >
                      <RefreshCw className="h-3.5 w-3.5" />
                      <span>Refresh Usage</span>
                    </button>

                    <button
                      type="button"
                      onClick={() => void handleResetUsageCounters()}
                      disabled={resettingUsage}
                      className="inline-flex min-h-[40px] items-center gap-1.5 whitespace-nowrap rounded-lg border border-slate-200 bg-slate-50 px-3 py-1.5 text-xs font-semibold text-slate-700 hover:border-amber-500 hover:text-amber-700 disabled:opacity-50 sm:min-h-0 dark:border-slate-700 dark:bg-[#090D16] dark:text-slate-200 dark:hover:border-amber-500 dark:hover:text-amber-400"
                    >
                      <RotateCcw className="h-3.5 w-3.5" />
                      <span>{resettingUsage ? 'Resetting...' : 'Reset Counters'}</span>
                    </button>
                  </div>
                </div>

                {/* Global Quota Utilization Bars */}
                <div className="mb-5 grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
                  <div className="rounded-xl border border-slate-200 bg-slate-50 p-3.5 dark:border-slate-800 dark:bg-[#090D16]">
                    <div className="flex items-center justify-between gap-2 text-[11px] font-semibold tracking-wide text-slate-500 uppercase dark:text-slate-400">
                      <span>Requests / Min (RPM)</span>
                      <span className="font-mono tabular-nums">
                        {usageSnapshot?.window.minuteResetSeconds ?? 60}s reset
                      </span>
                    </div>
                    <div className="mt-1.5 font-mono text-base font-bold tabular-nums text-slate-900 dark:text-white">
                      {gReqMin.toLocaleString()} /{' '}
                      {rpmLimitInput > 0 ? rpmLimitInput.toLocaleString() : '∞'}
                    </div>
                    <div className="mt-2.5 h-2 w-full overflow-hidden rounded-full bg-slate-200 dark:bg-slate-800">
                      <div
                        className={`h-full transition-all ${getBarColorClass(rpmRatio)}`}
                        style={{ width: `${Math.max(2, Math.round(rpmRatio * 100))}%` }}
                      />
                    </div>
                  </div>

                  <div className="rounded-xl border border-slate-200 bg-slate-50 p-3.5 dark:border-slate-800 dark:bg-[#090D16]">
                    <div className="flex items-center justify-between gap-2 text-[11px] font-semibold tracking-wide text-slate-500 uppercase dark:text-slate-400">
                      <span>Requests / Day (RPD)</span>
                      <span className="font-mono tabular-nums">
                        {usageSnapshot?.window.currentDayUtc || 'UTC'}
                      </span>
                    </div>
                    <div className="mt-1.5 font-mono text-base font-bold tabular-nums text-slate-900 dark:text-white">
                      {gReqDay.toLocaleString()} /{' '}
                      {rpdLimitInput > 0 ? rpdLimitInput.toLocaleString() : '∞'}
                    </div>
                    <div className="mt-2.5 h-2 w-full overflow-hidden rounded-full bg-slate-200 dark:bg-slate-800">
                      <div
                        className={`h-full transition-all ${getBarColorClass(rpdRatio)}`}
                        style={{ width: `${Math.max(2, Math.round(rpdRatio * 100))}%` }}
                      />
                    </div>
                  </div>

                  <div className="rounded-xl border border-slate-200 bg-slate-50 p-3.5 dark:border-slate-800 dark:bg-[#090D16]">
                    <div className="flex items-center justify-between gap-2 text-[11px] font-semibold tracking-wide text-slate-500 uppercase dark:text-slate-400">
                      <span>Tokens / Min (TPM)</span>
                      <span className="font-mono tabular-nums">
                        {Math.round(tpmRatio * 100)}%
                      </span>
                    </div>
                    <div className="mt-1.5 font-mono text-base font-bold tabular-nums text-slate-900 dark:text-white">
                      {gTokMin.toLocaleString()} /{' '}
                      {tpmLimitInput > 0 ? tpmLimitInput.toLocaleString() : '∞'}
                    </div>
                    <div className="mt-2.5 h-2 w-full overflow-hidden rounded-full bg-slate-200 dark:bg-slate-800">
                      <div
                        className={`h-full transition-all ${getBarColorClass(tpmRatio)}`}
                        style={{ width: `${Math.max(2, Math.round(tpmRatio * 100))}%` }}
                      />
                    </div>
                  </div>

                  <div className="rounded-xl border border-slate-200 bg-slate-50 p-3.5 dark:border-slate-800 dark:bg-[#090D16]">
                    <div className="flex items-center justify-between gap-2 text-[11px] font-semibold tracking-wide text-slate-500 uppercase dark:text-slate-400">
                      <span>Tokens / Day (TPD)</span>
                      <span className="font-mono tabular-nums">
                        {Math.round(tpdRatio * 100)}%
                      </span>
                    </div>
                    <div className="mt-1.5 font-mono text-base font-bold tabular-nums text-slate-900 dark:text-white">
                      {gTokDay.toLocaleString()} /{' '}
                      {tpdLimitInput > 0 ? tpdLimitInput.toLocaleString() : '∞'}
                    </div>
                    <div className="mt-2.5 h-2 w-full overflow-hidden rounded-full bg-slate-200 dark:bg-slate-800">
                      <div
                        className={`h-full transition-all ${getBarColorClass(tpdRatio)}`}
                        style={{ width: `${Math.max(2, Math.round(tpdRatio * 100))}%` }}
                      />
                    </div>
                  </div>
                </div>

                <form onSubmit={handleSaveUsageLimits} className="space-y-5">
                  <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-200 bg-slate-50 px-3.5 py-3 text-xs leading-relaxed break-words dark:border-slate-800 dark:bg-[#090D16]">
                    <label className="flex cursor-pointer items-center gap-2 font-medium text-slate-800 dark:text-slate-200">
                      <input
                        type="checkbox"
                        checked={limitsEnabled}
                        onChange={(e) => void handleToggleAiLimit(e.target.checked)}
                        className="h-4 w-4 rounded border-slate-300 text-emerald-600"
                      />
                      <span>
                        AI Limit {limitsEnabled ? 'ON' : 'OFF'} — enforce gateway rate/usage
                        limits (off = no artificial limit; Google upstream limit still applies).
                        Saves immediately.
                      </span>
                    </label>
                    <span className="font-mono text-[11px] text-slate-500 dark:text-slate-400">
                      Store: {usageSnapshot?.storageBackend === 'mongodb' ? 'MongoDB' : 'Local File'}
                    </span>
                  </div>

                  {/* Global Gateway Limits Inputs */}
                  <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
                    <div>
                      <label className="mb-1 block text-xs font-medium text-slate-700 dark:text-slate-300">
                        Global RPM Limit (0 = ∞)
                      </label>
                      <input
                        type="number"
                        min={0}
                        value={rpmLimitInput}
                        onChange={(e) => setRpmLimitInput(Math.max(0, Number(e.target.value) || 0))}
                        className="min-h-[40px] w-full rounded-lg border border-slate-200 bg-slate-50 px-3 py-1.5 font-mono text-xs tabular-nums text-slate-900 outline-none focus:border-emerald-500 dark:border-slate-700 dark:bg-[#090D16] dark:text-slate-100"
                      />
                    </div>
                    <div>
                      <label className="mb-1 block text-xs font-medium text-slate-700 dark:text-slate-300">
                        Global Daily Requests (RPD)
                      </label>
                      <input
                        type="number"
                        min={0}
                        value={rpdLimitInput}
                        onChange={(e) => setRpdLimitInput(Math.max(0, Number(e.target.value) || 0))}
                        className="min-h-[40px] w-full rounded-lg border border-slate-200 bg-slate-50 px-3 py-1.5 font-mono text-xs tabular-nums text-slate-900 outline-none focus:border-emerald-500 dark:border-slate-700 dark:bg-[#090D16] dark:text-slate-100"
                      />
                    </div>
                    <div>
                      <label className="mb-1 block text-xs font-medium text-slate-700 dark:text-slate-300">
                        Global Tokens / Min (TPM)
                      </label>
                      <input
                        type="number"
                        min={0}
                        step={1000}
                        value={tpmLimitInput}
                        onChange={(e) => setTpmLimitInput(Math.max(0, Number(e.target.value) || 0))}
                        className="min-h-[40px] w-full rounded-lg border border-slate-200 bg-slate-50 px-3 py-1.5 font-mono text-xs tabular-nums text-slate-900 outline-none focus:border-emerald-500 dark:border-slate-700 dark:bg-[#090D16] dark:text-slate-100"
                      />
                    </div>
                    <div>
                      <label className="mb-1 block text-xs font-medium text-slate-700 dark:text-slate-300">
                        Global Tokens / Day (TPD)
                      </label>
                      <input
                        type="number"
                        min={0}
                        step={10000}
                        value={tpdLimitInput}
                        onChange={(e) => setTpdLimitInput(Math.max(0, Number(e.target.value) || 0))}
                        className="min-h-[40px] w-full rounded-lg border border-slate-200 bg-slate-50 px-3 py-1.5 font-mono text-xs tabular-nums text-slate-900 outline-none focus:border-emerald-500 dark:border-slate-700 dark:bg-[#090D16] dark:text-slate-100"
                      />
                    </div>
                  </div>

                  {/* Per-Model Quotas & Live Usage Table */}
                  <div className="overflow-x-auto rounded-xl border border-slate-200 dark:border-slate-800">
                    <table className="w-full min-w-[720px] text-left text-xs">
                      <thead className="border-b border-slate-200 bg-slate-50 text-slate-600 dark:border-slate-800 dark:bg-[#090D16] dark:text-slate-400">
                        <tr>
                          <th className="px-3.5 py-3 text-[11px] font-semibold tracking-wide uppercase">Model ID</th>
                          <th className="px-3 py-3 text-[11px] font-semibold tracking-wide uppercase">Daily Usage &amp; Quota Bar</th>
                          <th className="px-3 py-3 text-[11px] font-semibold tracking-wide uppercase">Tokens Today</th>
                          <th className="px-3 py-3 text-[11px] font-semibold tracking-wide uppercase">RPM Limit</th>
                          <th className="px-3.5 py-3 text-[11px] font-semibold tracking-wide uppercase">Daily RPD Limit</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-100 font-mono dark:divide-slate-800">
                        {models.map((m) => {
                          const mMetrics = usageSnapshot?.models?.[m.id] || m.usage;
                          const rule = modelLimitsInput[m.id] || {
                            rpmLimit: mMetrics?.rpmLimit ?? 30,
                            rpdLimit: mMetrics?.rpdLimit ?? 500,
                          };
                          const usedDay = mMetrics?.requestsToday ?? 0;
                          const usedMin = mMetrics?.requestsThisMinute ?? 0;
                          const tokDay = mMetrics?.totalTokensToday ?? 0;
                          const ratio =
                            rule.rpdLimit > 0 ? Math.min(1, usedDay / rule.rpdLimit) : 0;

                          return (
                            <tr key={m.id} className="transition-colors hover:bg-slate-50 dark:hover:bg-slate-800/40">
                              <td className="px-3.5 py-2.5">
                                <div className="font-semibold text-slate-900 dark:text-slate-100">
                                  {m.id}
                                </div>
                                <div className="font-sans text-[11px] text-slate-500 dark:text-slate-400">
                                  {m.displayName}
                                </div>
                              </td>
                              <td className="min-w-[180px] px-3 py-2.5 tabular-nums">
                                <div className="flex items-center justify-between text-[11px]">
                                  <span>
                                    {usedDay} / {rule.rpdLimit > 0 ? rule.rpdLimit : '∞'} day
                                  </span>
                                  <span className="text-slate-500 dark:text-slate-400">
                                    RPM: {usedMin}/{rule.rpmLimit > 0 ? rule.rpmLimit : '∞'}
                                  </span>
                                </div>
                                <div className="mt-1 h-1.5 w-full overflow-hidden rounded-full bg-slate-200 dark:bg-slate-800">
                                  <div
                                    className={`h-full transition-all ${getBarColorClass(ratio)}`}
                                    style={{ width: `${Math.max(2, Math.round(ratio * 100))}%` }}
                                  />
                                </div>
                              </td>
                              <td className="px-3 py-2.5 tabular-nums text-slate-700 dark:text-slate-300">
                                <div>{tokDay.toLocaleString()} tok</div>
                                {mMetrics?.reasoningTokensToday ? (
                                  <div className="text-[11px] text-slate-500 dark:text-slate-400">
                                    ({mMetrics.reasoningTokensToday.toLocaleString()} thinking)
                                  </div>
                                ) : null}
                              </td>
                              <td className="px-3 py-2.5">
                                <input
                                  type="number"
                                  min={0}
                                  aria-label={`${m.id} RPM limit`}
                                  value={rule.rpmLimit}
                                  onChange={(e) => {
                                    const val = Math.max(0, Number(e.target.value) || 0);
                                    setModelLimitsInput((prev) => ({
                                      ...prev,
                                      [m.id]: { ...rule, rpmLimit: val },
                                    }));
                                  }}
                                  className="min-h-[40px] w-24 rounded-lg border border-slate-200 bg-slate-50 px-2.5 py-1 text-xs tabular-nums text-slate-900 outline-none focus:border-emerald-500 dark:border-slate-700 dark:bg-[#090D16] dark:text-slate-100"
                                />
                              </td>
                              <td className="px-3.5 py-2.5">
                                <input
                                  type="number"
                                  min={0}
                                  aria-label={`${m.id} daily RPD limit`}
                                  value={rule.rpdLimit}
                                  onChange={(e) => {
                                    const val = Math.max(0, Number(e.target.value) || 0);
                                    setModelLimitsInput((prev) => ({
                                      ...prev,
                                      [m.id]: { ...rule, rpdLimit: val },
                                    }));
                                  }}
                                  className="min-h-[40px] w-28 rounded-lg border border-slate-200 bg-slate-50 px-2.5 py-1 text-xs tabular-nums text-slate-900 outline-none focus:border-emerald-500 dark:border-slate-700 dark:bg-[#090D16] dark:text-slate-100"
                                />
                              </td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  </div>

                  {usageFeedback && (
                    <div
                      role={usageFeedback.type === 'err' ? 'alert' : 'status'}
                      className={`rounded-xl border px-3.5 py-3 text-xs leading-relaxed break-words ${
                        usageFeedback.type === 'err'
                          ? 'border-red-200 bg-red-50 text-red-700 dark:border-red-900/70 dark:bg-red-950/60 dark:text-red-300'
                          : 'border-emerald-200 bg-emerald-50 text-emerald-800 dark:border-emerald-900/70 dark:bg-emerald-950/60 dark:text-emerald-300'
                      }`}
                    >
                      {usageFeedback.text}
                    </div>
                  )}

                  <div className="flex items-center justify-end gap-3">
                    <button
                      type="submit"
                      disabled={savingLimits}
                      className="min-h-[44px] w-full rounded-xl bg-emerald-700 px-4 py-2 text-sm font-semibold text-white shadow-sm transition-colors hover:bg-emerald-800 focus-visible:ring-2 focus-visible:ring-emerald-500/40 focus-visible:outline-none disabled:opacity-50 sm:w-auto dark:bg-emerald-700 dark:hover:bg-emerald-800"
                    >
                      {savingLimits ? 'Saving Limits...' : 'Save Usage Limits'}
                    </button>
                  </div>
                </form>
              </section>
              </AdminSection>

              <AdminSection
                title="Quick Protocol Snippets"
                subtitle="OpenAI, Claude, Gemini Native and Multipart examples"
                open={Boolean(openAdminSections.snippets)}
                onToggle={() => toggleAdminSection('snippets')}
              >
              <section className="rounded-2xl border border-slate-200 bg-white p-4 shadow-sm sm:p-6 ring-1 ring-slate-900/[0.02] dark:border-slate-800 dark:bg-[#111827]">
                <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
                  <div>
                    <h2 className="text-base font-bold tracking-tight text-slate-900 sm:text-lg dark:text-slate-100">
                      Quick Protocol Snippets
                    </h2>
                    <p className="mt-0.5 text-xs leading-relaxed text-slate-500 dark:text-slate-400">
                      Call Multipart, OpenAI, Claude, or Gemini Native endpoints with your{' '}
                      <code className="font-mono">APP_PASSWORD</code>.
                    </p>
                  </div>

                  <div className="flex max-w-full items-center gap-1 overflow-x-auto rounded-lg bg-slate-100 p-1 dark:bg-[#090D16]">
                    {(
                      [
                        ['openai', 'OpenAI SDK'],
                        ['claude', 'Claude SDK'],
                        ['gemini', 'Gemini Native'],
                        ['multipart', 'Multipart cURL'],
                      ] as Array<[SnippetTab, string]>
                    ).map(([key, label]) => (
                      <button
                        key={key}
                        type="button"
                        onClick={() => setSnippetTab(key)}
                        className={`min-h-[38px] shrink-0 whitespace-nowrap rounded-md px-2.5 py-1 text-xs font-semibold transition-colors sm:min-h-0 ${
                          snippetTab === key
                            ? 'bg-white text-slate-900 shadow-xs dark:bg-[#1E293B] dark:text-white'
                            : 'text-slate-600 hover:text-slate-900 dark:text-slate-400'
                        }`}
                      >
                        {label}
                      </button>
                    ))}
                  </div>
                </div>

                <pre className="overflow-x-auto rounded-xl border border-slate-200 bg-slate-50 p-4 font-mono text-xs leading-relaxed text-slate-800 dark:border-slate-800 dark:bg-[#090D16] dark:text-slate-200">
                  {getAdminSnippet(snippetTab)}
                </pre>

                <div className="mt-3 flex flex-wrap items-center justify-between gap-3 text-xs text-slate-500 dark:text-slate-400">
                  <span>
                    Every request across all 4 protocols runs in temporary mode and deletes the chat
                    in <code className="font-mono">finally</code>.
                  </span>
                  <button
                    type="button"
                    onClick={() => void handleCopySnippet()}
                    className={`inline-flex min-h-[40px] items-center gap-1.5 whitespace-nowrap rounded-lg px-3 py-1.5 text-xs font-semibold transition-colors sm:min-h-0 ${
                      copiedSnippet
                        ? 'bg-emerald-700 text-white'
                        : 'border border-slate-200 bg-slate-50 text-slate-700 hover:bg-slate-100 dark:border-slate-700 dark:bg-[#090D16] dark:text-slate-200'
                    }`}
                  >
                    {copiedSnippet ? (
                      <Check className="h-3.5 w-3.5" />
                    ) : (
                      <Copy className="h-3.5 w-3.5" />
                    )}
                    <span>{copiedSnippet ? 'Copied!' : 'Copy Snippet'}</span>
                  </button>
                </div>
              </section>
              </AdminSection>
            </div>
          ))}
      </main>

      <MobileNavBar activeView={activeView} onSelectView={selectView} />
    </div>
  );
}
