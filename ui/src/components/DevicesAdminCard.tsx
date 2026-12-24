import { useCallback, useEffect, useRef, useState } from 'react';
import type { FormEvent } from 'react';
import { Check, ChevronDown, Copy, Footprints, KeyRound, MapPin, MonitorSmartphone, Navigation, RefreshCw } from 'lucide-react';

type SidebarCounts = {
  draftNew: number | null;
  draftTransferred: number | null;
  submittedNew: number | null;
  submittedTransferred: number | null;
  unlisted: number | null;
};

interface BhataUser {
  id: string | null;
  username?: string | null;
  name: string | null;
  fullName?: string | null;
  role: string | null;
  mobile?: string | null;
  email?: string | null;
  area?: string | null;
  union?: string | null;
  upazila?: string | null;
  district?: string | null;
  seenAt?: string;
}

interface DailyStat {
  date: string;
  sidebarCounts: SidebarCounts | null;
  firstSidebarCounts: SidebarCounts | null;
  changeThatDay: SidebarCounts | null;
  changeSinceActivation: SidebarCounts | null;
  counts: { work: number; extract: number; identityCheck: number };
  lastSeenAt: string | null;
}

interface RateRow {
  key: string;
  previous: number | null;
  now: number | null;
  change: number | null;
  beforeRatePerDay: number | null;
  afterRatePerDay: number | null;
  rateChange: number | null;
}

interface DeviceProgress {
  todayWork: number;
  yesterdayWork: number;
  last7Days: { date: string; work: number; submittedNewDelta: number | null }[];
  sevenDayAverageWork: number;
  bestDay: { date: string; work: number } | null;
  activeDays: number;
  streakDays: number;
  extractToAutofillRatio: number | null;
  identityChecks: number;
  trend: string;
  flags: { noWorkToday: boolean; slowToday: boolean; fallingTrend: boolean };
  beforeAfter: {
    previousDays: number | null;
    needsPreviousDays: boolean;
    beforePerDay: number | null;
    afterPerDay: number | null;
    improvementPercent: number | null;
    perDayChange: number | null;
    headline: string | null;
  };
  rateTable: RateRow[];
}

interface DeviceLocation {
  status: 'granted' | 'denied' | 'unavailable' | 'timeout';
  latitude?: number;
  longitude?: number;
  accuracy?: number | null;
  timestamp?: string | null;
}

interface DeviceAdmin {
  id: string;
  name: string;
  keyPrefix: string;
  keyLast4: string;
  status: 'active' | 'off' | 'expired';
  expiresAt: string | null;
  createdAt: string;
  lastSeenAt: string | null;
  online: boolean;
  lastSeenAgoSeconds: number | null;
  installationId: string | null;
  boundAt: string | null;
  counts: { work: number; extract: number; identityCheck: number };
  epassportApiKey?: {
    configured: boolean;
    prefix: string | null;
    last4: string | null;
    createdAt: string | null;
    lastUsedAt: string | null;
    usageCount: number;
  };
  lastWorkAt: string | null;
  lastLocation: DeviceLocation | null;
  lastBhataUser: BhataUser | null;
  bhataAccountHistory: (BhataUser & {
    firstSeenAt: string;
    lastSeenAt: string;
    sidebarCountsDelta: SidebarCounts | null;
  })[];
  fingerprintCount: number;
  sidebarCounts: SidebarCounts | null;
  sidebarCountsDelta: SidebarCounts | null;
  sidebarCountsUpdatedAt: string | null;
  baseline: { counts: SidebarCounts; at: string } | null;
  previousWork: { startDate?: string; workingDays?: number } | null;
  dailyStats: DailyStat[];
  todayWork: number;
  submittedNewChangeToday: number | null;
  submittedNewChangeSinceActivation: number | null;
  progress: DeviceProgress;
  rateTable: RateRow[];
}

interface DevicesAdminCardProps {
  adminToken?: string | null;
  onUnauthorized?: () => void;
}

type ExpiryMode = 'days' | 'date' | 'none';

const OPEN_DEVICES_STORAGE_KEY = 'gemini_gateway_open_devices';
const EXPANDED_DEVICE_STORAGE_KEY = 'gemini_gateway_expanded_device';

function readExpandedDevice(): string | null {
  try {
    return window.sessionStorage.getItem(EXPANDED_DEVICE_STORAGE_KEY) || null;
  } catch {
    return null;
  }
}

function readOpenDetails(): Set<string> {
  try {
    const raw = window.sessionStorage.getItem(OPEN_DEVICES_STORAGE_KEY);
    const parsed = raw ? (JSON.parse(raw) as unknown) : [];
    return new Set(Array.isArray(parsed) ? parsed.filter((id) => typeof id === 'string') : []);
  } catch {
    return new Set();
  }
}

const SIDEBAR_LABELS: { key: keyof SidebarCounts; label: string }[] = [
  { key: 'draftNew', label: 'Draft new (খসড়া নতুন)' },
  { key: 'draftTransferred', label: 'Draft transferred (খসড়া স্থানান্তরিত)' },
  { key: 'submittedNew', label: 'Submitted new (জমাকৃত নতুন)' },
  { key: 'submittedTransferred', label: 'Submitted transferred (জমাকৃত স্থানান্তরিত)' },
  { key: 'unlisted', label: 'Unlisted (তালিকাভুক্ত নয়)' },
];

const RATE_LABELS: Record<string, string> = {
  draftNew: 'Draft new (খসড়া নতুন)',
  draftTransferred: 'Draft transferred (খসড়া স্থানান্তরিত)',
  submittedNew: 'Submitted new (জমাকৃত নতুন)',
  submittedTransferred: 'Submitted transferred (জমাকৃত স্থানান্তরিত)',
  unlisted: 'Unlisted (তালিকাভুক্ত নয়)',
  work: 'Panel work (autofill)',
  extract: 'Panel extract',
  identityCheck: 'Panel identity checks',
};

function formatDate(value: string | null | undefined): string {
  if (!value) return '—';
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? '—' : date.toLocaleString();
}

function fmt(value: number | null | undefined): string {
  return value === null || value === undefined ? '—' : String(value);
}

function fmtSigned(value: number | null | undefined): string {
  if (value === null || value === undefined) return '—';
  return value > 0 ? `+${value}` : String(value);
}

function countsLine(counts: SidebarCounts | null): string {
  if (!counts) return '—';
  return SIDEBAR_LABELS.map(({ key }) => fmt(counts[key])).join(' / ');
}

function signedCountsLine(counts: SidebarCounts | null): string {
  if (!counts) return '—';
  return SIDEBAR_LABELS.map(({ key }) => fmtSigned(counts[key])).join(' / ');
}


function locationCoords(location: DeviceLocation | null): { latitude: number; longitude: number } | null {
  if (!location || location.status !== 'granted'
      || typeof location.latitude !== 'number'
      || typeof location.longitude !== 'number') return null;
  return { latitude: location.latitude, longitude: location.longitude };
}

function locationMapsUrl(location: DeviceLocation | null): string | null {
  const coords = locationCoords(location);
  return coords
    ? `https://www.google.com/maps?q=${coords.latitude},${coords.longitude}`
    : null;
}

// Directions to the device's precise coordinates. Origin is omitted,
// so Google Maps starts from the Admin's current location ("Your
// location") and routes to the destination pin, like tapping Start
// on a shared location.
function locationDirectionsUrl(
  location: DeviceLocation | null,
  travelMode: 'driving' | 'walking',
): string | null {
  const coords = locationCoords(location);
  return coords
    ? `https://www.google.com/maps/dir/?api=1&destination=${coords.latitude},${coords.longitude}&travelmode=${travelMode}`
    : null;
}

function locationLabel(location: DeviceLocation | null): string {
  if (!location) return 'Location not reported';
  if (location.status === 'denied') return 'Location denied';
  if (location.status === 'timeout') return 'Location timed out';
  const coords = locationCoords(location);
  if (!coords) return 'Location unavailable';
  const accuracy = typeof location.accuracy === 'number'
    ? ` (±${Math.round(location.accuracy)} m)` : '';
  return `Location ${coords.latitude.toFixed(6)}, ${coords.longitude.toFixed(6)}${accuracy}`;
}

// Embedded map (Google Maps embed, no API key): the pin is centred
// by the embed, and the accuracy circle is drawn over the centre at
// the scale of the chosen zoom, like Google share location. Zoom is
// picked from the GPS accuracy so the circle stays readable: a
// tighter fix zooms closer, a loose fix zooms out.
function locationMapZoom(location: DeviceLocation | null): number {
  const accuracy = typeof location?.accuracy === 'number' && location.accuracy > 0
    ? location.accuracy : 50;
  if (accuracy <= 15) return 19;
  if (accuracy <= 40) return 18;
  if (accuracy <= 90) return 17;
  if (accuracy <= 200) return 16;
  if (accuracy <= 450) return 15;
  if (accuracy <= 1000) return 14;
  return 13;
}

function locationEmbedUrl(location: DeviceLocation | null): string | null {
  const coords = locationCoords(location);
  if (!coords) return null;
  return `https://maps.google.com/maps?q=${coords.latitude},${coords.longitude}`
    + `&z=${locationMapZoom(location)}&output=embed`;
}

// Diameter in CSS pixels of the accuracy circle at the embed zoom:
// metres-per-pixel at the equator is 156543.03392 / 2^zoom, scaled by
// cos(latitude). Clamped so a very tight/loose fix stays visible
// without covering the whole map.
function locationAccuracyDiameterPx(location: DeviceLocation | null): number | null {
  const coords = locationCoords(location);
  if (!coords || typeof location?.accuracy !== 'number' || location.accuracy <= 0) return null;
  const metresPerPixel = (156543.03392 * Math.cos((coords.latitude * Math.PI) / 180))
    / 2 ** locationMapZoom(location);
  const diameter = (2 * location.accuracy) / metresPerPixel;
  return Math.round(Math.min(260, Math.max(28, diameter)));
}

function locationUpdatedLabel(timestamp: string | null | undefined, nowMs: number): string {
  if (!timestamp) return 'Last updated —';
  const at = new Date(timestamp).getTime();
  if (Number.isNaN(at)) return 'Last updated —';
  const seconds = Math.max(0, Math.floor((nowMs - at) / 1000));
  if (seconds < 60) return 'Last updated just now';
  if (seconds < 3600) return `Last updated ${Math.floor(seconds / 60)}m ago`;
  if (seconds < 86400) return `Last updated ${Math.floor(seconds / 3600)}h ago`;
  return `Last updated ${Math.floor(seconds / 86400)}d ago`;
}

// Google-share-location style map for one device. The device list is
// already merged in place from the admin socket (device_updated), so
// a new location report re-renders this card with new coordinates:
// the iframe src changes and the map recentres without a page reload,
// while unrelated socket updates keep the same src and do not reload
// the map. The "last updated" label ticks on its own timer.
function DeviceLocationMap({ device }: { device: DeviceAdmin }) {
  const location = device.lastLocation;
  const embedUrl = locationEmbedUrl(location);
  const mapsUrl = locationMapsUrl(location);
  const drivingUrl = locationDirectionsUrl(location, 'driving');
  const walkingUrl = locationDirectionsUrl(location, 'walking');
  const diameter = locationAccuracyDiameterPx(location);
  const [nowMs, setNowMs] = useState(() => Date.now());
  useEffect(() => {
    const timer = window.setInterval(() => setNowMs(Date.now()), 30000);
    return () => window.clearInterval(timer);
  }, []);
  return (
    <div className="overflow-hidden rounded-xl border border-slate-200 bg-white dark:border-slate-700 dark:bg-[#111827]">
      <div className="flex flex-wrap items-center justify-between gap-2 px-3 py-2.5">
        <div className="min-w-0">
          <div className="flex items-center gap-1.5 text-xs font-semibold tracking-wider text-slate-500 uppercase dark:text-slate-400">
            <span className={`h-1.5 w-1.5 shrink-0 rounded-full ${device.online && embedUrl ? 'animate-pulse bg-emerald-500' : 'bg-slate-400'}`} />
            {device.online && embedUrl ? 'Live location' : 'Last location'}
          </div>
          <div className="mt-0.5 text-xs font-medium break-words text-slate-700 tabular-nums dark:text-slate-200">
            {mapsUrl ? (
              <a
                className="font-semibold text-emerald-700 underline underline-offset-2 dark:text-emerald-300"
                href={mapsUrl}
                target="_blank"
                rel="noreferrer"
              >
                {locationLabel(location)}
              </a>
            ) : locationLabel(location)}
          </div>
          <div className="mt-0.5 text-xs text-slate-500 tabular-nums dark:text-slate-400">
            {locationUpdatedLabel(location?.timestamp, nowMs)}
            {location?.timestamp ? ` · ${formatDate(location.timestamp)}` : ''}
          </div>
        </div>
        {mapsUrl ? (
          <div className="flex shrink-0 flex-wrap items-center gap-1.5">
            {drivingUrl ? (
              <a
                className="inline-flex min-h-[44px] items-center gap-1.5 rounded-full bg-emerald-600 px-3.5 py-2 text-xs font-semibold text-white shadow-sm dark:bg-emerald-500 dark:text-emerald-950"
                href={drivingUrl}
                target="_blank"
                rel="noreferrer"
                aria-label={`Directions to ${device.name}`}
              >
                <Navigation className="h-3.5 w-3.5" />
                Directions
              </a>
            ) : null}
            {walkingUrl ? (
              <a
                className="inline-flex min-h-[44px] items-center gap-1.5 rounded-full border border-emerald-200 bg-emerald-50 px-3 py-2 text-xs font-semibold text-emerald-700 dark:border-emerald-900/70 dark:bg-emerald-950/60 dark:text-emerald-300"
                href={walkingUrl}
                target="_blank"
                rel="noreferrer"
                aria-label={`Walking directions to ${device.name}`}
              >
                <Footprints className="h-3.5 w-3.5" />
                Walk
              </a>
            ) : null}
            <a
              className="inline-flex min-h-[44px] items-center gap-1.5 rounded-full border border-emerald-200 bg-emerald-50 px-3.5 py-2 text-xs font-semibold text-emerald-700 dark:border-emerald-900/70 dark:bg-emerald-950/60 dark:text-emerald-300"
              href={mapsUrl}
              target="_blank"
              rel="noreferrer"
            >
              <MapPin className="h-3.5 w-3.5" />
              Open in Google Maps
            </a>
          </div>
        ) : null}
      </div>
      {embedUrl ? (
        <div className="relative h-64 w-full sm:h-72">
          <iframe
            title={`Live location map for ${device.name}`}
            src={embedUrl}
            className="absolute inset-0 h-full w-full border-0"
            loading="lazy"
            referrerPolicy="no-referrer-when-downgrade"
            allowFullScreen
          />
          {diameter ? (
            <div
              aria-hidden="true"
              className="pointer-events-none absolute top-1/2 left-1/2 -translate-x-1/2 -translate-y-1/2 rounded-full border-2 border-blue-500/70 bg-blue-500/15"
              style={{ width: diameter, height: diameter }}
            />
          ) : null}
          <div
            aria-hidden="true"
            className="pointer-events-none absolute top-1/2 left-1/2 h-4 w-4 -translate-x-1/2 -translate-y-1/2 rounded-full border-2 border-white bg-blue-600 shadow-md ring-2 ring-blue-600/40"
          />
        </div>
      ) : (
        <div className="flex h-32 w-full items-center justify-center bg-slate-50 px-4 text-center text-xs text-slate-500 dark:bg-slate-800/50 dark:text-slate-400">
          {location?.status === 'denied'
            ? 'Location permission denied on this device — no map to show.'
            : 'No location reported yet — the map appears here when the device shares its location.'}
        </div>
      )}
    </div>
  );
}

function agoLabel(seconds: number | null): string {
  if (seconds === null) return 'never seen';
  if (seconds < 60) return 'just now';
  if (seconds < 3600) return `${Math.floor(seconds / 60)}m ago`;
  if (seconds < 86400) return `${Math.floor(seconds / 3600)}h ago`;
  return `${Math.floor(seconds / 86400)}d ago`;
}

type SensitiveAccountField = 'username' | 'mobile' | 'email';

// Bhata usernames can be NID-like, so sensitive account values are masked
// by default everywhere in Admin. Only the last four alphanumeric
// characters remain visible; very short values are hidden completely.
function maskSensitiveValue(value: string | null | undefined): string | null {
  if (!value) return null;
  const compact = String(value).trim().replace(/[^a-zA-Z0-9]/g, '');
  if (compact.length <= 4) return '••••';
  return `••••${compact.slice(-4)}`;
}

function bhataLabel(user: BhataUser | null): string {
  if (!user) return 'unknown account';
  const parts = [user.name || user.fullName, maskSensitiveValue(user.username),
    user.role, user.area].filter(Boolean);
  return parts.length ? parts.join(' · ') : 'unknown account';
}

function statusBadgeClass(status: DeviceAdmin['status']): string {
  if (status === 'active') {
    return 'border-emerald-200 bg-emerald-50 text-emerald-700 dark:border-emerald-900/70 dark:bg-emerald-950/60 dark:text-emerald-300';
  }
  if (status === 'expired') {
    return 'border-amber-300 bg-amber-50 text-amber-800 dark:border-amber-800/70 dark:bg-amber-950/40 dark:text-amber-200';
  }
  return 'border-red-200 bg-red-50 text-red-700 dark:border-red-900/70 dark:bg-red-950/60 dark:text-red-300';
}

function TrendBars({ days }: { days: { date: string; work: number }[] }) {
  const max = Math.max(1, ...days.map((d) => d.work));
  return (
    <span className="inline-flex h-8 items-end gap-0.5" aria-label="Last 7 days work trend">
      {days.map((day) => (
        <span
          key={day.date}
          title={`${day.date}: ${day.work} work`}
          className={`w-1.5 rounded-sm ${day.work > 0 ? 'bg-emerald-500' : 'bg-slate-300 dark:bg-slate-700'}`}
          style={{ height: `${Math.max(8, (day.work / max) * 100)}%` }}
        />
      ))}
    </span>
  );
}

// Refresh flicker guard: identical refreshed devices keep their
// previous reference, so the list/DOM/scroll do not repaint.
function sameDeviceJson(a: unknown, b: unknown): boolean {
  return JSON.stringify(a) === JSON.stringify(b);
}

function stableDevices(
  prev: DeviceAdmin[] | null, next: DeviceAdmin[],
): DeviceAdmin[] {
  if (!prev) return next;
  if (sameDeviceJson(prev, next)) return prev;
  const byId = new Map(prev.map((device) => [device.id, device]));
  const merged = next.map((device) => {
    const old = byId.get(device.id);
    return old && sameDeviceJson(old, device) ? old : device;
  });
  if (merged.length === prev.length
    && merged.every((device, i) => device === prev[i])) return prev;
  return merged;
}

export function DevicesAdminCard({ adminToken, onUnauthorized }: DevicesAdminCardProps) {
  const [devices, setDevices] = useState<DeviceAdmin[] | null>(null);
  const [name, setName] = useState('');
  const [expiryMode, setExpiryMode] = useState<ExpiryMode>('days');
  const [days, setDays] = useState('30');
  const [expiryDate, setExpiryDate] = useState('');
  const [creating, setCreating] = useState(false);
  const [busy, setBusy] = useState<string | null>(null);
  const [shownKey, setShownKey] = useState<{ key: string; deviceName: string; label?: string } | null>(null);
  const [copied, setCopied] = useState(false);
  const [expiryInputs, setExpiryInputs] = useState<Record<string, string>>({});
  const [feedback, setFeedback] = useState<{ type: 'ok' | 'err'; text: string } | null>(null);
  const [openDetails, setOpenDetails] = useState<Set<string>>(() => readOpenDetails());
  // Accordion: collapsed by default, one expanded device at a time.
  const [expandedDeviceId, setExpandedDeviceId] = useState<string | null>(() => readExpandedDevice());
  const [deviceSearch, setDeviceSearch] = useState('');
  const [deviceStatusFilter, setDeviceStatusFilter] = useState('all');
  // Explicit per-field reveals inside Account info only. The value is part
  // of the in-memory key so a changed account is masked again by default.
  const [revealedAccountFields, setRevealedAccountFields] = useState<Set<string>>(new Set());
  const [refreshing, setRefreshing] = useState(false);
  const loadDevicesInFlightRef = useRef<Promise<void> | null>(null);
  const loadDevicesQueuedRef = useRef<Promise<void> | null>(null);
  const loadDevicesRef = useRef<(manual?: boolean) => Promise<void>>(
    async () => {});

  function revealedAccountFieldKey(
    deviceId: string,
    field: SensitiveAccountField,
    value: string,
  ): string {
    return `${deviceId}:${field}:${value}`;
  }

  function toggleRevealedAccountField(key: string) {
    setRevealedAccountFields((prev) => {
      const next = new Set(prev);
      if (next.has(key)) next.delete(key);
      else next.add(key);
      return next;
    });
  }

  function hideRevealedAccountFields(deviceId?: string) {
    setRevealedAccountFields((prev) => {
      if (!deviceId) return new Set();
      return new Set([...prev].filter((key) => !key.startsWith(`${deviceId}:`)));
    });
  }

  function toggleExpandedDevice(deviceId: string, expanded: boolean) {
    hideRevealedAccountFields();
    setExpandedDeviceId(expanded ? null : deviceId);
    const next = expanded ? null : deviceId;
    try {
      if (next) window.sessionStorage.setItem(EXPANDED_DEVICE_STORAGE_KEY, next);
      else window.sessionStorage.removeItem(EXPANDED_DEVICE_STORAGE_KEY);
    } catch {
      // Ignore storage unavailability
    }
  }

  function handleDetailsToggle(deviceId: string, open: boolean) {
    setOpenDetails((prev) => {
      const next = new Set(prev);
      if (open) next.add(deviceId);
      else next.delete(deviceId);
      try {
        window.sessionStorage.setItem(OPEN_DEVICES_STORAGE_KEY, JSON.stringify([...next]));
      } catch {
        // Ignore storage unavailability
      }
      return next;
    });
  }

  const headers = useCallback(
    (extra: Record<string, string> = {}): Record<string, string> => ({
      ...(adminToken ? { Authorization: `Bearer ${adminToken}` } : {}),
      ...extra,
    }),
    [adminToken],
  );

  // Smooth refresh: the current list stays on screen (never
  // blanked, even on error), unchanged devices keep their DOM,
  // and search/filter/expanded/scroll are untouched. Concurrent
  // loads coalesce; a manual click mid-flight queues one more.
  const loadDevices = useCallback((manual = false): Promise<void> => {
    if (loadDevicesInFlightRef.current) {
      if (!manual) return loadDevicesInFlightRef.current;
      setRefreshing(true);
      if (!loadDevicesQueuedRef.current) {
        loadDevicesQueuedRef.current =
          loadDevicesInFlightRef.current.then(() => {
            loadDevicesQueuedRef.current = null;
            return loadDevicesRef.current(true);
          });
      }
      return loadDevicesQueuedRef.current;
    }
    if (manual) setRefreshing(true);
    const run = (async () => {
      try {
        const res = await fetch('/api/admin/devices', { headers: headers() });
        if (res.status === 401) {
          onUnauthorized?.();
          return;
        }
        const body = (await res.json().catch(() => ({}))) as {
          devices?: DeviceAdmin[];
          error?: string;
        };
        if (!res.ok) {
          // Keep the previous list; only a first-load failure
          // settles into the empty state.
          setDevices((prev) => (prev === null ? [] : prev));
          const text = body.error || 'Failed to load devices.';
          setFeedback((prev) => (prev?.text === text
            ? prev : { type: 'err', text }));
          return;
        }
        const scrollY = window.scrollY;
        setDevices((prev) => stableDevices(prev, body.devices || []));
        window.requestAnimationFrame(() => {
          if (Math.abs(window.scrollY - scrollY) > 1) {
            window.scrollTo(0, scrollY);
          }
        });
      } catch {
        const text = 'Network error while loading devices.';
        setFeedback((prev) => (prev?.text === text
          ? prev : { type: 'err', text }));
      } finally {
        if (!loadDevicesQueuedRef.current) setRefreshing(false);
      }
    })();
    loadDevicesInFlightRef.current = run;
    void run.then(() => {
      if (loadDevicesInFlightRef.current === run) {
        loadDevicesInFlightRef.current = null;
      }
    });
    return run;
  }, [headers, onUnauthorized]);
  loadDevicesRef.current = loadDevices;

  useEffect(() => {
    void loadDevices();
  }, [loadDevices]);

  // Live device feed over WebSocket: presence/status/work/account
  // changes merge into the list in place (search, filter, expanded
  // card and scroll are untouched). Auth is the first message with
  // the admin session token — never the URL. HTTP load stays the
  // source of truth on mount and on every reconnect; socket failure
  // just means the list updates on manual refresh as before.
  useEffect(() => {
    let socket: WebSocket | null = null;
    let reconnectTimer: number | null = null;
    let backoffMs = 1000;
    let stopped = false;
    const connect = () => {
      if (stopped) return;
      const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
      try {
        socket = new WebSocket(`${proto}//${window.location.host}/api/device/socket`);
      } catch {
        scheduleReconnect();
        return;
      }
      socket.onopen = () => {
        socket?.send(JSON.stringify({
          type: 'auth', role: 'admin', token: adminToken || '',
        }));
      };
      socket.onmessage = (event) => {
        let message: {
          type?: string;
          device?: DeviceAdmin;
          id?: string;
          code?: string;
        };
        try {
          message = JSON.parse(String(event.data)) as typeof message;
        } catch {
          return;
        }
        if (message.type === 'auth_ok') {
          backoffMs = 1000;
          void loadDevices();
        } else if (message.type === 'auth_error') {
          stopped = true;
          try { socket?.close(); } catch { /* ignore */ }
          onUnauthorized?.();
        } else if (message.type === 'device_updated' && message.device) {
          const updated = message.device;
          setDevices((prev) => {
            if (!prev) return prev;
            const at = prev.findIndex((d) => d.id === updated.id);
            if (at < 0) {
              return [...prev, updated].sort((a, b) =>
                String(a.createdAt).localeCompare(String(b.createdAt)));
            }
            if (sameDeviceJson(prev[at], updated)) return prev;
            const next = [...prev];
            next[at] = updated;
            return next;
          });
        } else if (message.type === 'device_deleted' && message.id) {
          const deletedId = message.id;
          setDevices((prev) => (prev ? prev.filter((d) => d.id !== deletedId) : prev));
        }
      };
      socket.onclose = () => {
        socket = null;
        scheduleReconnect();
      };
      socket.onerror = () => {
        try { socket?.close(); } catch { /* ignore */ }
      };
    };
    const scheduleReconnect = () => {
      if (stopped || reconnectTimer !== null) return;
      reconnectTimer = window.setTimeout(() => {
        reconnectTimer = null;
        backoffMs = Math.min(backoffMs * 2, 30000);
        connect();
      }, backoffMs);
    };
    connect();
    return () => {
      stopped = true;
      if (reconnectTimer !== null) window.clearTimeout(reconnectTimer);
      try { socket?.close(); } catch { /* ignore */ }
    };
  }, [adminToken, loadDevices, onUnauthorized]);

  async function request(
    path: string,
    init: RequestInit,
  ): Promise<{ ok: boolean; body: Record<string, unknown> }> {
    const res = await fetch(path, { ...init, headers: headers(init.headers as Record<string, string>) });
    if (res.status === 401) {
      onUnauthorized?.();
      return { ok: false, body: {} };
    }
    const body = (await res.json().catch(() => ({}))) as Record<string, unknown>;
    if (!res.ok) {
      setFeedback({
        type: 'err',
        text: String(body.error || body.detail || `Request failed (HTTP ${res.status}).`),
      });
      return { ok: false, body };
    }
    return { ok: true, body };
  }

  async function handleCreate(e: FormEvent) {
    e.preventDefault();
    if (creating || !name.trim()) return;
    const payload: Record<string, unknown> = { name: name.trim() };
    if (expiryMode === 'days') {
      const parsed = Number(days);
      if (!Number.isFinite(parsed) || parsed <= 0) {
        setFeedback({ type: 'err', text: 'Days must be a positive number.' });
        return;
      }
      payload.days = parsed;
    } else if (expiryMode === 'date') {
      if (!expiryDate) {
        setFeedback({ type: 'err', text: 'Pick an expiry date.' });
        return;
      }
      payload.expiresAt = new Date(`${expiryDate}T23:59:59`).toISOString();
    } else {
      payload.expiresAt = null;
    }
    setCreating(true);
    setFeedback(null);
    try {
      const { ok, body } = await request('/api/admin/devices', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      });
      if (!ok) return;
      const device = body.device as DeviceAdmin;
      setShownKey({ key: String(body.key || ''), deviceName: device.name });
      setCopied(false);
      setName('');
      setFeedback({ type: 'ok', text: `Created device “${device.name}”. Copy the key now — it is shown only once.` });
      await loadDevices();
    } catch {
      setFeedback({ type: 'err', text: 'Network error while creating the device.' });
    } finally {
      setCreating(false);
    }
  }

  async function act(
    device: DeviceAdmin,
    action: string,
    run: () => Promise<{ ok: boolean; body: Record<string, unknown> }>,
    okText: string,
  ) {
    if (busy) return;
    setBusy(`${device.id}:${action}`);
    setFeedback(null);
    try {
      const { ok, body } = await run();
      if (!ok) return;
      if (action === 'regenerate') {
        setShownKey({ key: String(body.key || ''), deviceName: device.name });
        setCopied(false);
      }
      if (action === 'epassport-api-key') {
        setShownKey({
          key: String(body.apiKey || ''),
          deviceName: device.name,
          label: 'e-Passport API key',
        });
        setCopied(false);
      }
      setFeedback({ type: 'ok', text: okText });
      await loadDevices();
    } catch {
      setFeedback({ type: 'err', text: 'Network error. Please try again.' });
    } finally {
      setBusy(null);
    }
  }

  const patch = (device: DeviceAdmin, payload: Record<string, unknown>) =>
    request(`/api/admin/devices/${encodeURIComponent(device.id)}`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });

  const inputClass =
    'min-h-[44px] w-full rounded-xl border border-slate-200 bg-slate-50 px-3 py-2 text-sm text-slate-900 outline-none focus:border-emerald-500 focus:ring-2 focus:ring-emerald-500/20 dark:border-slate-700 dark:bg-[#090D16] dark:text-slate-100';
  const labelClass = 'mb-1.5 block text-xs leading-snug font-medium break-words text-slate-700 dark:text-slate-300';
  const smallButtonClass =
    'inline-flex min-h-[40px] items-center justify-center rounded-lg border border-slate-200 bg-white px-3.5 py-1.5 text-xs font-semibold whitespace-nowrap text-slate-700 shadow-sm transition-colors hover:border-emerald-400 hover:text-emerald-700 focus-visible:ring-2 focus-visible:ring-emerald-500/40 focus-visible:outline-none disabled:cursor-not-allowed disabled:opacity-50 dark:border-slate-700 dark:bg-[#111827] dark:text-slate-200 dark:hover:border-emerald-400 dark:hover:text-emerald-300';
  const smallInputClass =
    'min-h-[40px] w-full rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-xs tabular-nums text-slate-900 outline-none focus:border-emerald-500 focus:ring-2 focus:ring-emerald-500/20 dark:border-slate-700 dark:bg-[#111827] dark:text-slate-100';

  const filteredDevices = (devices || []).filter((device) => {
    if (deviceStatusFilter === 'online' && !device.online) return false;
    if (deviceStatusFilter === 'offline' && device.online) return false;
    if (['active', 'off', 'expired'].includes(deviceStatusFilter)
      && device.status !== deviceStatusFilter) return false;
    const q = deviceSearch.trim().toLowerCase();
    if (!q) return true;
    const haystack = [
      device.name,
      device.lastBhataUser?.name,
      device.lastBhataUser?.fullName,
      maskSensitiveValue(device.lastBhataUser?.username),
      maskSensitiveValue(device.lastBhataUser?.mobile),
      maskSensitiveValue(device.lastBhataUser?.email),
      device.lastBhataUser?.role,
      device.lastBhataUser?.area,
      device.lastBhataUser?.union,
      device.lastBhataUser?.upazila,
      device.lastBhataUser?.district,
    ].filter(Boolean).join(' ').toLowerCase();
    return haystack.includes(q);
  });

  const ranked = devices
    ? [...filteredDevices].sort((a, b) =>
      b.progress.todayWork - a.progress.todayWork
      || b.progress.sevenDayAverageWork - a.progress.sevenDayAverageWork)
    : [];

  return (
    <section className="rounded-2xl border border-slate-200 bg-white p-4 shadow-sm sm:p-6 dark:border-slate-800 dark:bg-[#111827]">
      <div className="mb-5 flex flex-wrap items-start justify-between gap-3 border-b border-slate-100 pb-4 dark:border-slate-800">
        <div className="flex items-start gap-2.5">
          <div className="mt-0.5 flex h-9 w-9 shrink-0 items-center justify-center rounded-xl bg-emerald-50 text-emerald-700 ring-1 ring-emerald-100 dark:bg-emerald-950/60 dark:text-emerald-400 dark:ring-emerald-900/60">
            <MonitorSmartphone className="h-4 w-4" />
          </div>
          <div>
            <h2 className="text-base font-bold tracking-tight text-slate-900 sm:text-lg dark:text-slate-100">
              Devices
            </h2>
            <p className="mt-0.5 text-xs leading-relaxed text-slate-500 dark:text-slate-400">
              Activation keys for the Family Card Pro panel. One key binds one browser;
              activating again replaces the previous browser. Stored in MongoDB.
            </p>
          </div>
        </div>
        <button
          type="button"
          onClick={() => void loadDevices(true)}
          aria-busy={refreshing}
          aria-label={refreshing
            ? 'Refreshing devices — current list stays on screen'
            : 'Refresh devices'}
          className={`${smallButtonClass} ${refreshing ? 'cursor-progress' : ''}`}
        >
          <RefreshCw
            className={`mr-1.5 h-3.5 w-3.5 ${refreshing ? 'animate-spin' : ''}`}
          />
          Refresh
        </button>
      </div>

      {shownKey && (
        <div className="mb-4 rounded-xl border border-emerald-200 bg-emerald-50 px-3.5 py-3 dark:border-emerald-900/70 dark:bg-emerald-950/60">
          <p className="text-xs font-medium text-emerald-800 dark:text-emerald-200">
            {shownKey.label || 'Activation key'} for “{shownKey.deviceName}” — shown only once, copy it now:
          </p>
          <div className="mt-2 flex flex-wrap items-center gap-2">
            <code className="max-w-full rounded-lg bg-white px-3 py-2 font-mono text-sm font-bold tracking-wide break-all text-slate-900 ring-1 ring-emerald-100 dark:bg-[#090D16] dark:text-slate-100 dark:ring-emerald-900/60">
              {shownKey.key}
            </code>
            <button
              type="button"
              className={smallButtonClass}
              onClick={() => {
                void navigator.clipboard.writeText(shownKey.key).then(() => setCopied(true));
              }}
            >
              {copied ? <Check className="mr-1.5 h-3.5 w-3.5" /> : <Copy className="mr-1.5 h-3.5 w-3.5" />}
              {copied ? 'Copied' : 'Copy key'}
            </button>
            <button type="button" className={smallButtonClass} onClick={() => setShownKey(null)}>
              Done
            </button>
          </div>
        </div>
      )}

      <form onSubmit={handleCreate} className="mb-6 grid gap-3 rounded-2xl border border-slate-200 bg-slate-50 p-3.5 sm:grid-cols-2 sm:gap-4 sm:p-4 lg:grid-cols-4 dark:border-slate-700 dark:bg-[#090D16]">
        <div>
          <label htmlFor="device-name" className={labelClass}>Device name</label>
          <input
            id="device-name"
            type="text"
            autoComplete="off"
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="e.g. Rahim tablet"
            className={inputClass}
          />
        </div>
        <div>
          <label htmlFor="device-expiry-mode" className={labelClass}>Expiry</label>
          <select
            id="device-expiry-mode"
            value={expiryMode}
            onChange={(e) => setExpiryMode(e.target.value as ExpiryMode)}
            className={inputClass}
          >
            <option value="days">After days</option>
            <option value="date">On date</option>
            <option value="none">No expiry</option>
          </select>
        </div>
        {expiryMode === 'days' && (
          <div>
            <label htmlFor="device-days" className={labelClass}>Days</label>
            <input
              id="device-days"
              type="number"
              min="1"
              value={days}
              onChange={(e) => setDays(e.target.value)}
              className={inputClass}
            />
          </div>
        )}
        {expiryMode === 'date' && (
          <div>
            <label htmlFor="device-expiry-date" className={labelClass}>Expiry date</label>
            <input
              id="device-expiry-date"
              type="date"
              value={expiryDate}
              onChange={(e) => setExpiryDate(e.target.value)}
              className={inputClass}
            />
          </div>
        )}
        <div className="flex items-end">
          <button
            type="submit"
            disabled={creating || !name.trim()}
            className="inline-flex min-h-[44px] w-full items-center justify-center gap-1.5 rounded-xl bg-emerald-700 px-4 py-2 text-sm font-semibold text-white shadow-sm transition-colors hover:bg-emerald-800 focus-visible:ring-2 focus-visible:ring-emerald-500/40 focus-visible:outline-none disabled:cursor-not-allowed disabled:opacity-50 dark:bg-emerald-700 dark:hover:bg-emerald-800"
          >
            <KeyRound className="h-4 w-4" />
            {creating ? 'Creating…' : 'Create device + key'}
          </button>
        </div>
      </form>

      {feedback && (
        <div
          role={feedback.type === 'err' ? 'alert' : 'status'}
          className={`mb-4 rounded-xl border px-3.5 py-3 text-xs leading-relaxed break-words ${
            feedback.type === 'err'
              ? 'border-red-200 bg-red-50 text-red-700 dark:border-red-900/70 dark:bg-red-950/60 dark:text-red-300'
              : 'border-emerald-200 bg-emerald-50 text-emerald-800 dark:border-emerald-900/70 dark:bg-emerald-950/60 dark:text-emerald-300'
          }`}
        >
          {feedback.text}
        </div>
      )}

      {devices === null ? (
        <p className="rounded-xl border border-dashed border-slate-200 px-4 py-6 text-center text-sm text-slate-500 dark:border-slate-700 dark:text-slate-400">Loading devices…</p>
      ) : devices.length === 0 ? (
        <p className="rounded-xl border border-dashed border-slate-200 px-4 py-6 text-center text-sm text-slate-500 dark:border-slate-700 dark:text-slate-400">
          No devices yet. Create one above to get an activation key.
        </p>
      ) : (
        <>
          <div className="mb-4 grid gap-2 sm:grid-cols-[1fr_180px]">
            <input
              type="search"
              aria-label="Search devices by name or bhata account"
              placeholder="Search name / bhata user / area…"
              value={deviceSearch}
              onChange={(e) => { hideRevealedAccountFields(); setDeviceSearch(e.target.value); }}
              className={inputClass}
            />
            <select
              aria-label="Filter devices by status"
              value={deviceStatusFilter}
              onChange={(e) => { hideRevealedAccountFields(); setDeviceStatusFilter(e.target.value); }}
              className={inputClass}
            >
              <option value="all">All statuses</option>
              <option value="active">Active</option>
              <option value="off">Off</option>
              <option value="expired">Expired</option>
              <option value="online">Online</option>
              <option value="offline">Offline</option>
            </select>
          </div>
          <p className="mb-3 text-xs text-slate-500 tabular-nums dark:text-slate-400">
            Showing {filteredDevices.length} of {devices.length} device(s) — tap a card to expand.
          </p>

          <details className="mb-6 rounded-xl border border-slate-200 dark:border-slate-700">
            <summary className="flex min-h-[44px] cursor-pointer items-center px-3.5 text-sm font-bold tracking-tight text-slate-900 select-none dark:text-slate-100">
              Progress ranking (today)
            </summary>
            <div className="overflow-x-auto">
            <table className="w-full min-w-[760px] text-left text-xs">
              <thead>
                <tr className="border-b border-slate-200 bg-slate-50 text-slate-500 dark:border-slate-700 dark:bg-[#090D16] dark:text-slate-400">
                  <th className="px-3 py-2.5 text-xs font-semibold tracking-wide whitespace-nowrap uppercase">Device / bhata user</th>
                  <th className="px-3 py-2.5 text-xs font-semibold tracking-wide whitespace-nowrap uppercase">Today</th>
                  <th className="px-3 py-2.5 text-xs font-semibold tracking-wide whitespace-nowrap uppercase">Yesterday</th>
                  <th className="px-3 py-2.5 text-xs font-semibold tracking-wide whitespace-nowrap uppercase">7-day avg</th>
                  <th className="px-3 py-2.5 text-xs font-semibold tracking-wide whitespace-nowrap uppercase">Best day</th>
                  <th className="px-3 py-2.5 text-xs font-semibold tracking-wide whitespace-nowrap uppercase">Streak</th>
                  <th className="px-3 py-2.5 text-xs font-semibold tracking-wide whitespace-nowrap uppercase">Extract/work</th>
                  <th className="px-3 py-2.5 text-xs font-semibold tracking-wide whitespace-nowrap uppercase">Identity</th>
                  <th className="px-3 py-2.5 text-xs font-semibold tracking-wide whitespace-nowrap uppercase">Last 7 days</th>
                  <th className="px-3 py-2.5 text-xs font-semibold tracking-wide uppercase">Notes</th>
                </tr>
              </thead>
              <tbody>
                {ranked.map((device) => (
                  <tr key={device.id} className="border-b border-slate-100 transition-colors last:border-0 hover:bg-slate-50 dark:border-slate-800 dark:hover:bg-slate-800/40">
                    <td className="min-w-[190px] px-3 py-2.5 align-top">
                      <span className="font-semibold break-words text-slate-900 dark:text-slate-100">{device.name}</span>
                      <span className="mt-0.5 block leading-relaxed break-words text-slate-500 dark:text-slate-400">
                        {bhataLabel(device.lastBhataUser)} · {device.online ? 'Online' : 'Offline'} ({agoLabel(device.lastSeenAgoSeconds)})
                      </span>
                    </td>
                    <td className="px-3 py-2.5 align-top text-sm font-bold tabular-nums text-slate-900 dark:text-white">{device.progress.todayWork}</td>
                    <td className="px-3 py-2.5 align-top tabular-nums">{device.progress.yesterdayWork}</td>
                    <td className="px-3 py-2.5 align-top tabular-nums">{device.progress.sevenDayAverageWork}</td>
                    <td className="px-3 py-2.5 align-top tabular-nums">
                      {device.progress.bestDay
                        ? `${device.progress.bestDay.work} (${device.progress.bestDay.date})` : '—'}
                    </td>
                    <td className="px-3 py-2.5 align-top tabular-nums">{device.progress.streakDays}d</td>
                    <td className="px-3 py-2.5 align-top tabular-nums">{fmt(device.progress.extractToAutofillRatio)}</td>
                    <td className="px-3 py-2.5 align-top tabular-nums">{device.progress.identityChecks}</td>
                    <td className="px-3 py-2.5 align-top"><TrendBars days={device.progress.last7Days} /></td>
                    <td className="min-w-[150px] px-3 py-2.5 align-top leading-relaxed text-slate-600 dark:text-slate-300">
                      {[
                        device.progress.flags.noWorkToday ? 'No work yet today' : null,
                        device.progress.flags.slowToday ? 'Slower than usual today' : null,
                        device.progress.flags.fallingTrend ? 'Trend falling — may need support' : null,
                      ].filter(Boolean).join(' · ') || '—'}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
            </div>
          </details>

          {filteredDevices.length === 0 ? (
            <p className="rounded-xl border border-dashed border-slate-200 px-4 py-6 text-center text-sm text-slate-500 dark:border-slate-700 dark:text-slate-400">
              No devices match the search/filter.
            </p>
          ) : (
          <ul className="grid items-start gap-3 sm:grid-cols-2 xl:grid-cols-3">
            {filteredDevices.map((device) => {
              const expanded = expandedDeviceId === device.id;
              return (
              <li
                key={device.id}
                className={`@container overflow-hidden rounded-2xl border border-slate-200 bg-slate-50 shadow-sm dark:border-slate-700 dark:bg-[#090D16] ${expanded ? 'sm:col-span-2 xl:col-span-3' : ''}`}
              >
                <button
                  type="button"
                  aria-expanded={expanded}
                  onClick={() => toggleExpandedDevice(device.id, expanded)}
                  className="flex min-h-[44px] w-full items-start justify-between gap-3 px-3.5 py-3 text-left focus-visible:ring-2 focus-visible:ring-emerald-500/40 focus-visible:outline-none sm:px-4"
                >
                  <span className="min-w-0 flex-1">
                    <span className="flex flex-wrap items-center gap-1.5">
                      <span className="text-[15px] font-bold tracking-tight break-words text-slate-900 dark:text-slate-100">
                        {device.name}
                      </span>
                      <span className={`inline-flex items-center rounded-full border px-2 py-0.5 text-xs font-semibold tracking-wide uppercase ${statusBadgeClass(device.status)}`}>
                        {device.status}
                      </span>
                      <span className={`inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-xs font-semibold tracking-wide uppercase ${
                        device.online
                          ? 'border-emerald-200 bg-emerald-50 text-emerald-700 dark:border-emerald-900/70 dark:bg-emerald-950/60 dark:text-emerald-300'
                          : 'border-slate-200 bg-slate-100 text-slate-500 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-400'
                      }`}>
                        <span className={`h-1.5 w-1.5 shrink-0 rounded-full ${device.online ? 'bg-emerald-500' : 'bg-slate-400'}`} />
                        {device.online ? 'Online' : 'Offline'}
                      </span>
                    </span>
                    <span className="mt-1 block text-xs leading-relaxed break-words text-slate-500 tabular-nums dark:text-slate-400">
                      Today {device.todayWork} · Total {device.counts.work}
                      {' · '}Expires {device.expiresAt ? formatDate(device.expiresAt) : 'never'}
                      {' · '}Last seen {agoLabel(device.lastSeenAgoSeconds)}
                    </span>
                  </span>
                  <ChevronDown className={`mt-1 h-4 w-4 shrink-0 text-slate-400 transition-transform ${expanded ? 'rotate-180' : ''}`} />
                </button>
                <div className="px-3.5 pb-3 text-xs leading-relaxed break-words text-slate-500 tabular-nums sm:px-4 dark:text-slate-400">
                  {locationMapsUrl(device.lastLocation) ? (
                    <>
                      Location{' '}
                      <a
                        className="font-semibold text-emerald-700 underline underline-offset-2 dark:text-emerald-300"
                        href={locationMapsUrl(device.lastLocation) || undefined}
                        target="_blank"
                        rel="noreferrer"
                        aria-label={`Open location ${locationLabel(device.lastLocation)} in Google Maps`}
                      >
                        {locationLabel(device.lastLocation).replace(/^Location /, '')}
                      </a>
                    </>
                  ) : locationLabel(device.lastLocation)}
                </div>
                {expanded && (
                <div className="space-y-4 px-3.5 pb-4 sm:px-4">
                  {/* Header: name, account, status, key */}
                  <div className="flex flex-wrap items-start justify-between gap-3">
                    <div className="min-w-0 flex-1 basis-56">
                      <span className="block text-[15px] font-bold tracking-tight break-words text-slate-900 dark:text-slate-100">
                        {device.name}
                      </span>
                      <span className="mt-0.5 block text-xs leading-relaxed break-words text-slate-500 dark:text-slate-400">
                        {bhataLabel(device.lastBhataUser)}
                      </span>
                      <code className="mt-2 inline-block max-w-full rounded-md bg-white px-2 py-1 font-mono text-xs break-all text-slate-500 ring-1 ring-slate-200 dark:bg-[#111827] dark:text-slate-400 dark:ring-slate-700">
                        Key {device.keyPrefix}…{device.keyLast4}
                      </code>
                    </div>
                    <div className="flex flex-wrap gap-1.5">
                      <span className={`inline-flex items-center rounded-full border px-2.5 py-1 text-xs font-semibold tracking-wide uppercase ${statusBadgeClass(device.status)}`}>
                        {device.status}
                      </span>
                      <span className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-xs font-semibold tracking-wide uppercase ${
                        device.online
                          ? 'border-emerald-200 bg-emerald-50 text-emerald-700 dark:border-emerald-900/70 dark:bg-emerald-950/60 dark:text-emerald-300'
                          : 'border-slate-200 bg-slate-100 text-slate-500 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-400'
                      }`}>
                        <span className={`h-1.5 w-1.5 shrink-0 rounded-full ${device.online ? 'bg-emerald-500' : 'bg-slate-400'}`} />
                        {device.online ? 'Online' : 'Offline'} · {agoLabel(device.lastSeenAgoSeconds)}
                      </span>
                    </div>
                  </div>

                  {/* Live location map (Google share location style) */}
                  <DeviceLocationMap device={device} />

                  {/* Compact stat tiles */}
                  <div className="grid grid-cols-1 gap-2 @sm:grid-cols-2 @3xl:grid-cols-4">
                    {([
                      ['Work', device.counts.work, `${device.fingerprintCount} unique families`],
                      ['Extract', device.counts.extract, 'panel extracts'],
                      ['Checks', device.counts.identityCheck, 'identity checks'],
                      ['Today', device.todayWork, `submitted new ${fmtSigned(device.submittedNewChangeToday)} today`],
                    ] as [string, number, string][]).map(([label, value, sub]) => (
                      <div
                        key={label}
                        className="min-w-0 rounded-xl border border-slate-200 bg-white px-3 py-2.5 dark:border-slate-700 dark:bg-[#111827]"
                      >
                        <div className="text-xs font-semibold tracking-wider text-slate-500 uppercase dark:text-slate-400">
                          {label}
                        </div>
                        <div className="mt-0.5 text-xl leading-tight font-bold tabular-nums text-slate-900 dark:text-white">
                          {value}
                        </div>
                        <div className="mt-0.5 text-xs leading-snug break-words text-slate-500 dark:text-slate-400">
                          {sub}
                        </div>
                      </div>
                    ))}
                  </div>

                  {/* User info (collapsible) */}
                  <details className="group rounded-xl border border-slate-200 bg-white px-3 py-1 dark:border-slate-700 dark:bg-[#111827]">
                    <summary className="flex min-h-[44px] cursor-pointer items-center justify-between text-xs font-semibold text-slate-700 select-none dark:text-slate-200">
                      User info
                      <ChevronDown className="h-4 w-4 shrink-0 text-slate-400 transition-transform group-open:rotate-180" />
                    </summary>
                    <div className="pb-3">
                  <dl className="grid grid-cols-1 gap-x-4 gap-y-2.5 text-xs @sm:grid-cols-2 @3xl:grid-cols-4">
                    {([
                      ['Submitted since activation', fmtSigned(device.submittedNewChangeSinceActivation)],
                      ['Expires', device.expiresAt ? formatDate(device.expiresAt) : 'never'],
                      ['Last seen', formatDate(device.lastSeenAt)],
                      ['Last work', formatDate(device.lastWorkAt)],
                      [
                        'Browser',
                        device.installationId
                          ? `${device.installationId}…${device.boundAt ? ` (bound ${formatDate(device.boundAt)})` : ''}`
                          : 'not bound',
                      ],
                    ] as [string, string][]).map(([label, value]) => (
                      <div key={label} className="min-w-0">
                        <dt className="text-xs font-semibold tracking-wider text-slate-500 uppercase dark:text-slate-400">
                          {label}
                        </dt>
                        <dd className="mt-0.5 font-medium break-words [overflow-wrap:anywhere] text-slate-700 tabular-nums dark:text-slate-200">
                          {value}
                        </dd>
                      </div>
                    ))}
                  </dl>
                    </div>
                  </details>

                  {/* Account info (collapsible) */}
                  <details
                    className="group rounded-xl border border-slate-200 bg-white px-3 py-1 dark:border-slate-700 dark:bg-[#111827]"
                    onToggle={(e) => {
                      if (!e.currentTarget.open) hideRevealedAccountFields(device.id);
                    }}
                  >
                    <summary className="flex min-h-[44px] cursor-pointer items-center justify-between text-xs font-semibold text-slate-700 select-none dark:text-slate-200">
                      Account info
                      <ChevronDown className="h-4 w-4 shrink-0 text-slate-400 transition-transform group-open:rotate-180" />
                    </summary>
                    <div className="pb-3">
                    <dl className="grid grid-cols-1 gap-2 @sm:grid-cols-2 @3xl:grid-cols-3">
                      {([
                        { label: 'Username', value: device.lastBhataUser?.username, sensitiveField: 'username' },
                        { label: 'Full name', value: device.lastBhataUser?.fullName || device.lastBhataUser?.name },
                        { label: 'User ID', value: device.lastBhataUser?.id },
                        { label: 'Mobile', value: device.lastBhataUser?.mobile, sensitiveField: 'mobile' },
                        { label: 'Email', value: device.lastBhataUser?.email, sensitiveField: 'email' },
                        { label: 'Role', value: device.lastBhataUser?.role },
                        { label: 'Area', value: device.lastBhataUser?.area },
                        { label: 'Union', value: device.lastBhataUser?.union },
                        { label: 'Upazila', value: device.lastBhataUser?.upazila },
                        { label: 'District', value: device.lastBhataUser?.district },
                      ] as {
                        label: string;
                        value: string | null | undefined;
                        sensitiveField?: SensitiveAccountField;
                      }[]).map(({ label, value, sensitiveField }) => {
                        const revealKey = sensitiveField && value
                          ? revealedAccountFieldKey(device.id, sensitiveField, value)
                          : null;
                        const revealed = revealKey ? revealedAccountFields.has(revealKey) : false;
                        const displayValue = sensitiveField
                          ? (revealed ? value : maskSensitiveValue(value))
                          : value;
                        return (
                        <div
                          key={label}
                          className="min-w-0 rounded-xl border border-slate-200 bg-white px-3 py-2 dark:border-slate-700 dark:bg-[#111827]"
                        >
                          <dt className="flex items-center justify-between gap-2 text-xs font-semibold tracking-wider text-slate-500 uppercase dark:text-slate-400">
                            <span>{label}</span>
                            {revealKey && (
                              <button
                                type="button"
                                aria-label={`${revealed ? 'Hide' : 'Show'} ${label.toLowerCase()}`}
                                aria-pressed={revealed}
                                onClick={() => toggleRevealedAccountField(revealKey)}
                                className="inline-flex min-h-[32px] shrink-0 items-center justify-center rounded-md border border-slate-200 bg-white min-h-[36px] px-2.5 py-1.5 text-xs font-semibold tracking-normal text-slate-700 normal-case shadow-sm transition-colors hover:border-emerald-400 hover:text-emerald-700 focus-visible:ring-2 focus-visible:ring-emerald-500/40 focus-visible:outline-none dark:border-slate-700 dark:bg-[#111827] dark:text-slate-200 dark:hover:border-emerald-400 dark:hover:text-emerald-300"
                              >
                                {revealed ? 'Hide' : 'Show'}
                              </button>
                            )}
                          </dt>
                          <dd className="mt-0.5 text-[13px] font-medium break-words [overflow-wrap:anywhere] text-slate-800 dark:text-slate-100">
                            {displayValue || '—'}
                          </dd>
                        </div>
                        );
                      })}
                    </dl>
                  {device.bhataAccountHistory.length > 1 && (
                    <p className="mt-3 text-xs leading-relaxed break-words text-slate-500 dark:text-slate-400">
                      Account history:{' '}
                      {device.bhataAccountHistory.map((entry) =>
                        `${bhataLabel(entry)} (${formatDate(entry.firstSeenAt)} – ${formatDate(entry.lastSeenAt)})`,
                      ).join(' · ')}
                    </p>
                  )}
                    </div>
                  </details>

                  {/* Sidebar counts (collapsible) */}
                  <details className="group rounded-xl border border-slate-200 bg-white px-3 py-1 dark:border-slate-700 dark:bg-[#111827]">
                    <summary className="flex min-h-[44px] cursor-pointer items-center justify-between text-xs font-semibold text-slate-700 select-none dark:text-slate-200">
                      Sidebar counts
                      <ChevronDown className="h-4 w-4 shrink-0 text-slate-400 transition-transform group-open:rotate-180" />
                    </summary>
                    <div className="pb-3">
                    <div className="mb-2 flex flex-wrap items-baseline justify-between gap-2">
                      <span className="text-xs text-slate-500 tabular-nums dark:text-slate-400">
                        Updated {formatDate(device.sidebarCountsUpdatedAt)}
                        {device.baseline ? ` · Previous at ${formatDate(device.baseline.at)}` : ''}
                      </span>
                    </div>
                    <div className="grid grid-cols-1 gap-2 @sm:grid-cols-2 @lg:grid-cols-3 @5xl:grid-cols-5">
                      {SIDEBAR_LABELS.map(({ key, label }) => {
                        const change = device.sidebarCountsDelta?.[key] ?? null;
                        return (
                          <div
                            key={key}
                            className="min-w-0 rounded-xl border border-slate-200 bg-white px-3 py-2.5 dark:border-slate-700 dark:bg-[#111827]"
                          >
                            <div className="text-xs leading-snug font-medium break-words text-slate-500 dark:text-slate-400">
                              {label}
                            </div>
                            <div className="mt-1 text-lg leading-tight font-bold tabular-nums text-slate-900 dark:text-white">
                              {fmt(device.sidebarCounts?.[key])}
                            </div>
                            <div className="mt-1 space-y-0.5 text-xs tabular-nums text-slate-500 dark:text-slate-400">
                              <div>Previous {fmt(device.baseline?.counts[key])}</div>
                              <div
                                className={
                                  change === null || change === 0
                                    ? ''
                                    : change > 0
                                      ? 'font-semibold text-emerald-600 dark:text-emerald-400'
                                      : 'font-semibold text-red-600 dark:text-red-400'
                                }
                              >
                                Change {fmtSigned(change)}
                              </div>
                            </div>
                          </div>
                        );
                      })}
                    </div>
                    </div>
                  </details>

                  <p className="rounded-xl border border-emerald-100 bg-emerald-50/70 px-3 py-2.5 text-xs leading-relaxed font-medium break-words text-emerald-900 dark:border-emerald-900/50 dark:bg-emerald-950/30 dark:text-emerald-200">
                    {device.progress.beforeAfter.headline
                      || 'Before vs after: set previous days to see the improvement rate.'}
                    {device.progress.beforeAfter.perDayChange !== null
                      && ` (${fmtSigned(device.progress.beforeAfter.perDayChange)}/day)`}
                  </p>

                  <details
                    className="rounded-xl border border-slate-200 bg-white px-3 py-1 dark:border-slate-700 dark:bg-[#111827]"
                    open={openDetails.has(device.id)}
                    onToggle={(e) => { if (e.target === e.currentTarget) handleDetailsToggle(device.id, e.currentTarget.open); }}
                  >
                    <summary className="flex min-h-[44px] cursor-pointer items-center text-xs font-semibold text-emerald-700 select-none dark:text-emerald-300">
                      Progress, rates and daily stats
                    </summary>
                    <div className="space-y-4 pb-3">
                      <p className="rounded-lg bg-slate-50 px-3 py-2.5 text-xs leading-relaxed text-slate-600 tabular-nums dark:bg-[#090D16] dark:text-slate-300">
                        Today {device.progress.todayWork} vs yesterday {device.progress.yesterdayWork}
                        {' · '}7-day average {device.progress.sevenDayAverageWork}/day
                        {' · '}Active days {device.progress.activeDays}
                        {' · '}Streak {device.progress.streakDays} day(s)
                        {' · '}Trend {device.progress.trend}
                      </p>
                      <ul className="space-y-2 @3xl:hidden">
                        {device.rateTable.map((row) => (
                          <li key={row.key} className="rounded-xl border border-slate-200 bg-slate-50 px-3 py-2.5 dark:border-slate-700 dark:bg-[#090D16]">
                            <div className="text-xs font-semibold break-words text-slate-800 dark:text-slate-100">
                              {RATE_LABELS[row.key] || row.key}
                            </div>
                            <dl className="mt-2 grid grid-cols-2 gap-x-4 gap-y-1.5 text-xs tabular-nums">
                              {([
                                ['Previous', fmt(row.previous)],
                                ['Now', fmt(row.now)],
                                ['Change', fmtSigned(row.change)],
                                ['Before rate/day', fmt(row.beforeRatePerDay)],
                                ['After rate/day', fmt(row.afterRatePerDay)],
                                ['Rate change', fmtSigned(row.rateChange)],
                              ] as [string, string][]).map(([label, value]) => (
                                <div key={label} className="flex items-baseline justify-between gap-2">
                                  <dt className="text-slate-500 dark:text-slate-400">{label}</dt>
                                  <dd className="font-semibold text-slate-800 dark:text-slate-100">{value}</dd>
                                </div>
                              ))}
                            </dl>
                          </li>
                        ))}
                      </ul>
                      <div className="hidden overflow-x-auto rounded-xl border border-slate-200 @3xl:block dark:border-slate-700">
                        <table className="w-full min-w-[640px] text-left text-xs">
                          <thead>
                            <tr className="border-b border-slate-200 bg-slate-50 text-slate-500 dark:border-slate-700 dark:bg-[#090D16] dark:text-slate-400">
                              <th className="px-3 py-2.5 text-xs font-semibold tracking-wide uppercase">Count</th>
                              <th className="px-3 py-2.5 text-xs font-semibold tracking-wide uppercase">Previous</th>
                              <th className="px-3 py-2.5 text-xs font-semibold tracking-wide uppercase">Now</th>
                              <th className="px-3 py-2.5 text-xs font-semibold tracking-wide uppercase">Change</th>
                              <th className="px-3 py-2.5 text-xs font-semibold tracking-wide uppercase">Before rate/day</th>
                              <th className="px-3 py-2.5 text-xs font-semibold tracking-wide uppercase">After rate/day</th>
                              <th className="px-3 py-2.5 text-xs font-semibold tracking-wide uppercase">Rate change</th>
                            </tr>
                          </thead>
                          <tbody>
                            {device.rateTable.map((row) => (
                              <tr key={row.key} className="border-b border-slate-100 transition-colors last:border-0 hover:bg-slate-50 dark:border-slate-800 dark:hover:bg-slate-800/40">
                                <td className="px-3 py-2.5 font-medium break-words">{RATE_LABELS[row.key] || row.key}</td>
                                <td className="px-3 py-2.5 tabular-nums">{fmt(row.previous)}</td>
                                <td className="px-3 py-2.5 font-semibold tabular-nums">{fmt(row.now)}</td>
                                <td className="px-3 py-2.5 tabular-nums">{fmtSigned(row.change)}</td>
                                <td className="px-3 py-2.5 tabular-nums">{fmt(row.beforeRatePerDay)}</td>
                                <td className="px-3 py-2.5 tabular-nums">{fmt(row.afterRatePerDay)}</td>
                                <td className="px-3 py-2.5 tabular-nums">{fmtSigned(row.rateChange)}</td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                      <p className="-mt-2 text-xs leading-relaxed text-slate-500 dark:text-slate-400">
                        Panel rows: previous rate is 0 — there was no bookmarklet before.
                      </p>

                      <form
                        className="space-y-3 rounded-xl border border-slate-200 bg-slate-50 p-3 dark:border-slate-700 dark:bg-[#090D16]"
                        onSubmit={(e) => {
                          e.preventDefault();
                          const data = new FormData(e.currentTarget);
                          const workingDays = String(data.get('workingDays') || '').trim();
                          const startDate = String(data.get('startDate') || '').trim();
                          const payload = workingDays
                            ? { previousWorkingDays: Number(workingDays) }
                            : { previousWork: { startDate } };
                          void act(device, 'previous-work',
                            () => patch(device, payload),
                            `Saved previous work for “${device.name}”.`);
                        }}
                      >
                        <p className="text-xs font-semibold text-slate-700 dark:text-slate-200">
                          Previous work (before bookmarklet)
                        </p>
                        <div className="grid grid-cols-1 items-end gap-2 @sm:grid-cols-2 @3xl:grid-cols-[1fr_1fr_auto]">
                        <div className="min-w-0">
                          <label className={labelClass}>Previous working days</label>
                          <input
                            name="workingDays"
                            type="number"
                            min="1"
                            defaultValue={device.previousWork?.workingDays ?? ''}
                            placeholder="e.g. 10"
                            className={smallInputClass}
                          />
                        </div>
                        <div className="min-w-0">
                          <label className={labelClass}>or previous work start date</label>
                          <input
                            name="startDate"
                            type="date"
                            defaultValue={device.previousWork?.startDate ?? ''}
                            className={smallInputClass}
                          />
                        </div>
                        <button type="submit" disabled={busy !== null} className={`${smallButtonClass} w-full @3xl:w-auto`}>
                          Save previous days
                        </button>
                        </div>
                      </form>

                      <details className="rounded-xl border border-slate-200 bg-slate-50 px-3 py-1 dark:border-slate-700 dark:bg-[#090D16]">
                        <summary className="flex min-h-[44px] cursor-pointer items-center text-xs font-semibold text-slate-700 select-none dark:text-slate-200">
                          Previous counts before bookmarklet — edit only if wrong
                        </summary>
                      <form
                        key={`${device.id}-${device.baseline?.at || 'none'}`}
                        className="space-y-3 pb-3"
                        onSubmit={(e) => {
                          e.preventDefault();
                          const data = new FormData(e.currentTarget);
                          const counts: Record<string, number | null> = {};
                          for (const { key } of SIDEBAR_LABELS) {
                            const raw = String(data.get(key) || '').trim();
                            counts[key] = raw === '' ? null : Number(raw);
                          }
                          const date = String(data.get('baselineDate') || '').trim();
                          void act(device, 'baseline',
                            () => patch(device, {
                              baseline: { counts, ...(date ? { date } : {}) },
                            }),
                            `Saved Previous (before activation) baseline for “${device.name}”.`);
                        }}
                      >
                        <p className="text-xs font-semibold text-slate-700 dark:text-slate-200">
                          Edit Previous (before activation) baseline
                        </p>
                        <div className="grid grid-cols-1 gap-2 @sm:grid-cols-2 @lg:grid-cols-3 @5xl:grid-cols-6">
                          {SIDEBAR_LABELS.map(({ key, label }) => (
                            <div key={key} className="min-w-0">
                              <label className={labelClass}>{label}</label>
                              <input
                                name={key}
                                type="number"
                                min="0"
                                defaultValue={device.baseline?.counts[key] ?? ''}
                                className={smallInputClass}
                              />
                            </div>
                          ))}
                          <div className="min-w-0">
                            <label className={labelClass}>Baseline date</label>
                            <input name="baselineDate" type="date" className={smallInputClass} />
                          </div>
                        </div>
                        <button type="submit" disabled={busy !== null} className={smallButtonClass}>
                          Save baseline
                        </button>
                        <p className="text-xs leading-relaxed text-slate-500 dark:text-slate-400">
                          Day-by-day data before first activation cannot be recovered from
                          sidebar totals alone, so no past daily rows are shown for that period.
                        </p>
                      </form>
                      </details>

                      {device.dailyStats.length > 0 && (
                        <>
                        <ul className="space-y-2 @4xl:hidden">
                          {[...device.dailyStats].reverse().map((day) => (
                            <li key={day.date} className="rounded-xl border border-slate-200 bg-slate-50 px-3 py-2.5 dark:border-slate-700 dark:bg-[#090D16]">
                              <div className="text-xs font-semibold tabular-nums text-slate-800 dark:text-slate-100">
                                {day.date} <span className="font-normal text-slate-500 dark:text-slate-400">(Dhaka)</span>
                              </div>
                              <dl className="mt-2 space-y-1.5 text-xs tabular-nums">
                                {([
                                  ['Sidebar counts', countsLine(day.sidebarCounts)],
                                  ['Change that day', signedCountsLine(day.changeThatDay)],
                                  ['Change since activation', signedCountsLine(day.changeSinceActivation)],
                                  ['Work / Extract / Identity', `${day.counts.work} / ${day.counts.extract} / ${day.counts.identityCheck}`],
                                  ['Last seen', formatDate(day.lastSeenAt)],
                                ] as [string, string][]).map(([label, value]) => (
                                  <div key={label} className="flex flex-wrap items-baseline justify-between gap-x-3 gap-y-0.5">
                                    <dt className="text-slate-500 dark:text-slate-400">{label}</dt>
                                    <dd className="font-semibold break-words text-slate-800 dark:text-slate-100">{value}</dd>
                                  </div>
                                ))}
                              </dl>
                            </li>
                          ))}
                        </ul>
                        <div className="hidden overflow-x-auto rounded-xl border border-slate-200 @4xl:block dark:border-slate-700">
                          <table className="w-full min-w-[720px] text-left text-xs">
                            <thead>
                              <tr className="border-b border-slate-200 bg-slate-50 text-slate-500 dark:border-slate-700 dark:bg-[#090D16] dark:text-slate-400">
                                <th className="px-3 py-2.5 text-xs font-semibold tracking-wide uppercase">Date (Dhaka)</th>
                                <th className="px-3 py-2.5 text-xs font-semibold tracking-wide uppercase">Sidebar counts</th>
                                <th className="px-3 py-2.5 text-xs font-semibold tracking-wide uppercase">Change that day</th>
                                <th className="px-3 py-2.5 text-xs font-semibold tracking-wide uppercase">Change since activation</th>
                                <th className="px-3 py-2.5 text-xs font-semibold tracking-wide uppercase">Work / Extract / Identity</th>
                                <th className="px-3 py-2.5 text-xs font-semibold tracking-wide uppercase">Last seen</th>
                              </tr>
                            </thead>
                            <tbody>
                              {[...device.dailyStats].reverse().map((day) => (
                                <tr key={day.date} className="border-b border-slate-100 transition-colors last:border-0 hover:bg-slate-50 dark:border-slate-800 dark:hover:bg-slate-800/40">
                                  <td className="px-3 py-2.5 font-medium whitespace-nowrap tabular-nums">{day.date}</td>
                                  <td className="px-3 py-2.5 whitespace-nowrap tabular-nums">{countsLine(day.sidebarCounts)}</td>
                                  <td className="px-3 py-2.5 whitespace-nowrap tabular-nums">{signedCountsLine(day.changeThatDay)}</td>
                                  <td className="px-3 py-2.5 whitespace-nowrap tabular-nums">{signedCountsLine(day.changeSinceActivation)}</td>
                                  <td className="px-3 py-2.5 whitespace-nowrap tabular-nums">
                                    {day.counts.work} / {day.counts.extract} / {day.counts.identityCheck}
                                  </td>
                                  <td className="px-3 py-2.5 whitespace-nowrap tabular-nums">{formatDate(day.lastSeenAt)}</td>
                                </tr>
                              ))}
                            </tbody>
                          </table>
                        </div>
                        </>
                      )}
                    </div>
                  </details>

                  {/* Controls (collapsible) */}
                  <details className="group rounded-xl border border-slate-200 bg-white px-3 py-1 dark:border-slate-700 dark:bg-[#111827]">
                    <summary className="flex min-h-[44px] cursor-pointer items-center justify-between text-xs font-semibold text-slate-700 select-none dark:text-slate-200">
                      Controls
                      <ChevronDown className="h-4 w-4 shrink-0 text-slate-400 transition-transform group-open:rotate-180" />
                    </summary>
                    <div className="pb-3">
                  <div className="flex flex-wrap items-center gap-2">
                    {device.status === 'off' ? (
                      <button
                        type="button"
                        disabled={busy !== null}
                        className={smallButtonClass}
                        onClick={() => void act(device, 'on',
                          () => patch(device, { status: 'active' }),
                          `Turned “${device.name}” on.`)}
                      >
                        Turn on
                      </button>
                    ) : (
                      <button
                        type="button"
                        disabled={busy !== null}
                        className={smallButtonClass}
                        onClick={() => void act(device, 'off',
                          () => patch(device, { status: 'off' }),
                          `Turned “${device.name}” off.`)}
                      >
                        Turn off
                      </button>
                    )}
                    <button
                      type="button"
                      disabled={busy !== null}
                      className={smallButtonClass}
                      onClick={() => {
                        const base = Math.max(
                          Date.now(),
                          device.expiresAt ? Date.parse(device.expiresAt) : 0,
                        );
                        void act(device, 'extend',
                          () => patch(device, {
                            expiresAt: new Date(base + 30 * 24 * 60 * 60 * 1000).toISOString(),
                          }),
                          `Extended “${device.name}” by 30 days.`);
                      }}
                    >
                      Extend +30 days
                    </button>
                    <input
                      type="date"
                      aria-label={`Set expiry date for ${device.name}`}
                      value={expiryInputs[device.id] || ''}
                      onChange={(e) => setExpiryInputs((prev) => ({ ...prev, [device.id]: e.target.value }))}
                      className="min-h-[40px] min-w-[150px] flex-1 rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-xs text-slate-900 outline-none focus:border-emerald-500 focus:ring-2 focus:ring-emerald-500/20 sm:flex-none dark:border-slate-700 dark:bg-[#111827] dark:text-slate-100"
                    />
                    <button
                      type="button"
                      disabled={busy !== null || !expiryInputs[device.id]}
                      className={smallButtonClass}
                      onClick={() => void act(device, 'expiry',
                        () => patch(device, {
                          expiresAt: new Date(`${expiryInputs[device.id]}T23:59:59`).toISOString(),
                        }),
                        `Set expiry for “${device.name}”.`)}
                    >
                      Set expiry
                    </button>
                    <button
                      type="button"
                      disabled={busy !== null}
                      className={smallButtonClass}
                      onClick={() => void act(device, 'no-expiry',
                        () => patch(device, { expiresAt: null }),
                        `Removed expiry for “${device.name}”.`)}
                    >
                      No expiry
                    </button>
                    <button
                      type="button"
                      disabled={busy !== null}
                      className={smallButtonClass}
                      onClick={() => {
                        if (!window.confirm(`Regenerate the key for “${device.name}”? The old key and the bound browser stop working immediately.`)) return;
                        void act(device, 'regenerate',
                          () => request(`/api/admin/devices/${encodeURIComponent(device.id)}/regenerate`, { method: 'POST' }),
                          `New key for “${device.name}” — copy it now, it is shown only once.`);
                      }}
                    >
                      Regenerate key
                    </button>
                    <button
                      type="button"
                      disabled={busy !== null}
                      className={smallButtonClass}
                      onClick={() => {
                        if (!window.confirm(`Unbind “${device.name}”? The current browser stops working until the key is entered again.`)) return;
                        void act(device, 'unbind',
                          () => request(`/api/admin/devices/${encodeURIComponent(device.id)}/unbind`, { method: 'POST' }),
                          `Unbound “${device.name}”.`);
                      }}
                    >
                      Unbind
                    </button>
                    <span className="w-full text-xs leading-relaxed text-slate-500 dark:text-slate-400">
                      e-Passport API key:{' '}
                      {device.epassportApiKey?.configured
                        ? `${device.epassportApiKey.prefix || 'gw_ep_'}…${device.epassportApiKey.last4 || ''}`
                          + ` · used ${device.epassportApiKey.usageCount} time(s)`
                          + ` · last used ${formatDate(device.epassportApiKey.lastUsedAt)}`
                        : 'not created'}
                      {' '}— send as x-api-key to POST /api/nid/epassport.
                    </span>
                    <button
                      type="button"
                      disabled={busy !== null}
                      className={smallButtonClass}
                      onClick={() => {
                        if (device.epassportApiKey?.configured
                          && !window.confirm(`Regenerate the e-Passport API key for “${device.name}”? The old API key stops working immediately.`)) return;
                        void act(device, 'epassport-api-key',
                          () => request(`/api/admin/devices/${encodeURIComponent(device.id)}/epassport-api-key`, { method: 'POST' }),
                          `e-Passport API key for “${device.name}” — copy it now, it is shown only once.`);
                      }}
                    >
                      {device.epassportApiKey?.configured
                        ? 'Regenerate e-Passport API key'
                        : 'Create e-Passport API key'}
                    </button>
                    {device.epassportApiKey?.configured && (
                      <button
                        type="button"
                        disabled={busy !== null}
                        className={`${smallButtonClass} border-red-200 text-red-600 hover:border-red-400 hover:text-red-700 dark:border-red-900/70 dark:text-red-400 dark:hover:border-red-400 dark:hover:text-red-300`}
                        onClick={() => {
                          if (!window.confirm(`Revoke the e-Passport API key for “${device.name}”? Projects using it stop working immediately.`)) return;
                          void act(device, 'epassport-api-key-revoke',
                            () => request(`/api/admin/devices/${encodeURIComponent(device.id)}/epassport-api-key`, { method: 'DELETE' }),
                            `Revoked e-Passport API key for “${device.name}”.`);
                        }}
                      >
                        Revoke e-Passport API key
                      </button>
                    )}
                    <button
                      type="button"
                      disabled={busy !== null}
                      className={`${smallButtonClass} border-red-200 text-red-600 hover:border-red-400 hover:text-red-700 dark:border-red-900/70 dark:text-red-400 dark:hover:border-red-400 dark:hover:text-red-300`}
                      onClick={() => {
                        if (!window.confirm(`Delete device “${device.name}” and its counts? This cannot be undone.`)) return;
                        void act(device, 'delete',
                          () => request(`/api/admin/devices/${encodeURIComponent(device.id)}`, { method: 'DELETE' }),
                          `Deleted “${device.name}”.`);
                      }}
                    >
                      Delete
                    </button>
                  </div>
                    </div>
                  </details>
                </div>
                )}
              </li>
              );
            })}
          </ul>
          )}
        </>
      )}
    </section>
  );
}
