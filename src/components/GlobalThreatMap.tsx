import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { geoGraticule10, geoNaturalEarth1, geoPath } from 'd3-geo';
import { feature } from 'topojson-client';
import type { Topology, GeometryCollection } from 'topojson-specification';
import type { Feature, FeatureCollection, Geometry } from 'geojson';
import worldAtlas from 'world-atlas/countries-110m.json';
import { Pause, Play, RotateCcw } from 'lucide-react';
import type { DashboardRoute } from '../pages/DashboardLayout';

type ThreatCategory = 'deepfake' | 'phishing' | 'url_lure' | 'automated';
type FilterValue = 'all' | ThreatCategory;

interface HubNode {
  id: string;
  city: string;
  country: string;
  region: string;
  coords: [number, number]; // [lon, lat]
}

interface SimulatedEvent {
  id: string;
  seq: number;
  source: HubNode;
  target: HubNode;
  category: ThreatCategory;
  vector: string;
  outcome: 'Intercepted' | 'Blocked' | 'Flagged';
  createdAt: number;
  progress: number; // 0..1
  durationMs: number;
}

interface SelectedInspection {
  kind: 'event' | 'hub';
  event?: SimulatedEvent;
  hub?: HubNode;
}

const MAP_WIDTH = 960;
const MAP_HEIGHT = 440;

const CATEGORY_META: Record<
  ThreatCategory,
  { label: string; shortLabel: string; color: string; textClass: string; route: DashboardRoute }
> = {
  deepfake: {
    label: 'Deepfake Media',
    shortLabel: 'Deepfake',
    color: '#22d3ee',
    textClass: 'text-cyan-300',
    route: 'image-detector',
  },
  phishing: {
    label: 'Phishing',
    shortLabel: 'Phishing',
    color: '#f59e0b',
    textClass: 'text-amber-300',
    route: 'phishing-detector',
  },
  url_lure: {
    label: 'URL Lure',
    shortLabel: 'URL Lure',
    color: '#3b82f6',
    textClass: 'text-blue-300',
    route: 'url-scanner',
  },
  automated: {
    label: 'Automated Attack',
    shortLabel: 'Automated',
    color: '#ef4444',
    textClass: 'text-red-300',
    route: 'threat-center',
  },
};

const VECTORS_BY_CATEGORY: Record<ThreatCategory, string[]> = {
  deepfake: [
    'Synthetic portrait upload',
    'Face-swap video stream',
    'AI voice clone lure',
    'Manipulated ID media',
  ],
  phishing: [
    'Executive impersonation mail',
    'SMS credential lure',
    'Payroll diversion message',
    'MFA reset pretext',
  ],
  url_lure: [
    'Punycode homograph domain',
    'OAuth consent redirect',
    'Spoofed SSO login link',
    'Shortened dropper URL',
  ],
  automated: [
    'Credential stuffing burst',
    'API rate probe',
    'Botnet scan sweep',
    'Token replay attempt',
  ],
};

const HUBS: HubNode[] = [
  { id: 'nyc', city: 'New York', country: 'US', region: 'North America', coords: [-74.0, 40.71] },
  { id: 'sfo', city: 'San Francisco', country: 'US', region: 'North America', coords: [-122.42, 37.77] },
  { id: 'tor', city: 'Toronto', country: 'CA', region: 'North America', coords: [-79.38, 43.65] },
  { id: 'gru', city: 'São Paulo', country: 'BR', region: 'South America', coords: [-46.63, -23.55] },
  { id: 'lon', city: 'London', country: 'GB', region: 'Europe', coords: [-0.12, 51.51] },
  { id: 'fra', city: 'Frankfurt', country: 'DE', region: 'Europe', coords: [8.68, 50.11] },
  { id: 'ams', city: 'Amsterdam', country: 'NL', region: 'Europe', coords: [4.9, 52.37] },
  { id: 'waw', city: 'Warsaw', country: 'PL', region: 'Europe', coords: [21.01, 52.23] },
  { id: 'dxb', city: 'Dubai', country: 'AE', region: 'Middle East', coords: [55.27, 25.2] },
  { id: 'los', city: 'Lagos', country: 'NG', region: 'Africa', coords: [3.38, 6.52] },
  { id: 'nbo', city: 'Nairobi', country: 'KE', region: 'Africa', coords: [36.82, -1.29] },
  { id: 'bom', city: 'Mumbai', country: 'IN', region: 'Asia-Pacific', coords: [72.88, 19.08] },
  { id: 'dac', city: 'Dhaka', country: 'BD', region: 'Asia-Pacific', coords: [90.41, 23.81] },
  { id: 'sin', city: 'Singapore', country: 'SG', region: 'Asia-Pacific', coords: [103.82, 1.35] },
  { id: 'tyo', city: 'Tokyo', country: 'JP', region: 'Asia-Pacific', coords: [139.69, 35.69] },
  { id: 'icn', city: 'Seoul', country: 'KR', region: 'Asia-Pacific', coords: [126.98, 37.57] },
  { id: 'syd', city: 'Sydney', country: 'AU', region: 'Asia-Pacific', coords: [151.21, -33.87] },
];

const INITIAL_TOTALS = {
  attacks: 1428,
  deepfakesIntercepted: 384,
  deepfakesTotal: 402,
  phishingBlocked: 612,
};

const INITIAL_REGIONS: Record<string, number> = {
  'North America': 462,
  Europe: 398,
  'Asia-Pacific': 341,
  'Middle East': 102,
  'South America': 71,
  Africa: 54,
};

function pickCategory(): ThreatCategory {
  const r = Math.random();
  if (r < 0.34) return 'deepfake';
  if (r < 0.62) return 'phishing';
  if (r < 0.82) return 'url_lure';
  return 'automated';
}

function createSimulatedEvent(seq: number, forcedCategory?: ThreatCategory): SimulatedEvent {
  const srcIdx = Math.floor(Math.random() * HUBS.length);
  let dstIdx = Math.floor(Math.random() * HUBS.length);
  if (dstIdx === srcIdx) dstIdx = (dstIdx + 3) % HUBS.length;

  const category = forcedCategory ?? pickCategory();
  const vectors = VECTORS_BY_CATEGORY[category];
  const vector = vectors[Math.floor(Math.random() * vectors.length)];

  const outcome: SimulatedEvent['outcome'] =
    category === 'deepfake'
      ? Math.random() < 0.94
        ? 'Intercepted'
        : 'Flagged'
      : category === 'automated'
        ? 'Blocked'
        : Math.random() < 0.86
          ? 'Blocked'
          : 'Flagged';

  return {
    id: `sim-${seq}-${Date.now()}`,
    seq,
    source: HUBS[srcIdx],
    target: HUBS[dstIdx],
    category,
    vector,
    outcome,
    createdAt: Date.now(),
    progress: 0,
    durationMs: 2600 + Math.floor(Math.random() * 1800),
  };
}

function formatClock(ts: number): string {
  return new Date(ts).toLocaleTimeString([], {
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hour12: false,
  });
}

export function GlobalThreatMap({
  onNavigate,
}: {
  onNavigate?: (route: DashboardRoute) => void;
}) {
  const [filter, setFilter] = useState<FilterValue>('all');
  const [running, setRunning] = useState(true);
  const [activeEvents, setActiveEvents] = useState<SimulatedEvent[]>([]);
  const [recentEvents, setRecentEvents] = useState<SimulatedEvent[]>([]);
  const [totals, setTotals] = useState(INITIAL_TOTALS);
  const [regionCounts, setRegionCounts] = useState<Record<string, number>>(INITIAL_REGIONS);
  const [selected, setSelected] = useState<SelectedInspection | null>(null);
  const [reducedMotion, setReducedMotion] = useState(false);
  const [liveIntelConnected, setLiveIntelConnected] = useState<boolean | null>(null);

  const seqRef = useRef(1);
  const rafRef = useRef<number | null>(null);
  const lastFrameRef = useRef<number>(0);

  // Detect user reduced-motion preference
  useEffect(() => {
    if (typeof window === 'undefined' || !window.matchMedia) return;
    const mq = window.matchMedia('(prefers-reduced-motion: reduce)');
    setReducedMotion(mq.matches);
    const onChange = (e: MediaQueryListEvent) => setReducedMotion(e.matches);
    mq.addEventListener('change', onChange);
    return () => mq.removeEventListener('change', onChange);
  }, []);

  useEffect(() => {
    let active = true;
    fetch('/api/health')
      .then((r) => r.json())
      .then((data: { providers?: { threatIntelConnected?: boolean } }) => {
        if (active && typeof data.providers?.threatIntelConnected === 'boolean') {
          setLiveIntelConnected(data.providers.threatIntelConnected);
        }
      })
      .catch(() => {
        if (active) setLiveIntelConnected(false);
      });
    return () => {
      active = false;
    };
  }, []);

  // Build Natural Earth projection & TopoJSON paths once
  const { landPaths, graticulePath, hubPoints, pathGenerator } = useMemo(() => {
    const topology = worldAtlas as unknown as Topology<{
      countries: GeometryCollection;
      land: GeometryCollection;
    }>;
    const countriesFc = feature(
      topology,
      topology.objects.countries,
    ) as FeatureCollection<Geometry>;

    // Exclude Antarctica (ISO numeric 010) to keep the map framed cleanly
    const filteredFeatures: Feature<Geometry>[] = countriesFc.features.filter(
      (f) => String(f.id) !== '010',
    );
    const fitCollection: FeatureCollection<Geometry> = {
      type: 'FeatureCollection',
      features: filteredFeatures,
    };

    const projection = geoNaturalEarth1().fitExtent(
      [
        [18, 16],
        [MAP_WIDTH - 18, MAP_HEIGHT - 16],
      ],
      fitCollection,
    );
    const generator = geoPath(projection);

    const paths = filteredFeatures
      .map((f, idx) => ({
        key: String(f.id ?? idx),
        d: generator(f) || '',
      }))
      .filter((item) => item.d.length > 0);

    const grat = generator(geoGraticule10()) || '';

    const projected = HUBS.map((hub) => {
      const pt = projection(hub.coords) || [0, 0];
      return { hub, x: pt[0], y: pt[1] };
    });

    return {
      landPaths: paths,
      graticulePath: grat,
      hubPoints: projected,
      pathGenerator: generator,
    };
  }, []);

  const pushEvent = useCallback((evt: SimulatedEvent) => {
    setActiveEvents((prev) => [...prev.slice(-11), evt]);
    setRecentEvents((prev) => [evt, ...prev].slice(0, 7));
    setTotals((prev) => ({
      attacks: prev.attacks + 1,
      deepfakesTotal: prev.deepfakesTotal + (evt.category === 'deepfake' ? 1 : 0),
      deepfakesIntercepted:
        prev.deepfakesIntercepted +
        (evt.category === 'deepfake' && evt.outcome === 'Intercepted' ? 1 : 0),
      phishingBlocked:
        prev.phishingBlocked +
        ((evt.category === 'phishing' || evt.category === 'url_lure') &&
        evt.outcome === 'Blocked'
          ? 1
          : 0),
    }));
    setRegionCounts((prev) => ({
      ...prev,
      [evt.target.region]: (prev[evt.target.region] || 0) + 1,
    }));
  }, []);

  // Seed initial arcs immediately so the map looks populated on first paint
  useEffect(() => {
    const seedEvents = [
      createSimulatedEvent(seqRef.current++, 'deepfake'),
      createSimulatedEvent(seqRef.current++, 'phishing'),
      createSimulatedEvent(seqRef.current++, 'url_lure'),
      createSimulatedEvent(seqRef.current++, 'automated'),
    ].map((evt, idx) => ({ ...evt, progress: 0.22 + idx * 0.16 }));
    setActiveEvents(seedEvents);
    setRecentEvents([...seedEvents].reverse());
  }, []);

  // Spawn simulated events on a steady cadence when running
  useEffect(() => {
    if (!running) return;
    const interval = window.setInterval(() => {
      const next = createSimulatedEvent(seqRef.current++);
      pushEvent(next);
    }, 1550);
    return () => window.clearInterval(interval);
  }, [running, pushEvent]);

  // Smooth arc animation loop
  useEffect(() => {
    if (!running || reducedMotion) {
      if (rafRef.current) cancelAnimationFrame(rafRef.current);
      return;
    }

    lastFrameRef.current = performance.now();
    const step = (now: number) => {
      const dt = Math.min(80, now - lastFrameRef.current);
      lastFrameRef.current = now;
      setActiveEvents((prev) =>
        prev
          .map((evt) => ({ ...evt, progress: evt.progress + dt / evt.durationMs }))
          .filter((evt) => evt.progress < 1.05),
      );
      rafRef.current = requestAnimationFrame(step);
    };
    rafRef.current = requestAnimationFrame(step);
    return () => {
      if (rafRef.current) cancelAnimationFrame(rafRef.current);
    };
  }, [running, reducedMotion]);

  const handleReset = () => {
    setTotals(INITIAL_TOTALS);
    setRegionCounts(INITIAL_REGIONS);
    setSelected(null);
    const fresh = [
      createSimulatedEvent(seqRef.current++, 'deepfake'),
      createSimulatedEvent(seqRef.current++, 'phishing'),
    ].map((evt, idx) => ({ ...evt, progress: 0.25 + idx * 0.2 }));
    setActiveEvents(fresh);
    setRecentEvents([...fresh].reverse());
  };

  const visibleArcs = useMemo(
    () =>
      filter === 'all'
        ? activeEvents
        : activeEvents.filter((evt) => evt.category === filter),
    [activeEvents, filter],
  );

  const visibleRecent = useMemo(
    () =>
      filter === 'all'
        ? recentEvents
        : recentEvents.filter((evt) => evt.category === filter),
    [recentEvents, filter],
  );

  const hubCoordMap = useMemo(() => {
    const map = new Map<string, { x: number; y: number; hub: HubNode }>();
    for (const item of hubPoints) {
      map.set(item.hub.id, item);
    }
    return map;
  }, [hubPoints]);

  const interceptionRate =
    totals.deepfakesTotal > 0
      ? ((totals.deepfakesIntercepted / totals.deepfakesTotal) * 100).toFixed(1)
      : '0.0';

  const topRegions = useMemo(() => {
    const entries = Object.entries(regionCounts).sort((a, b) => b[1] - a[1]);
    const maxVal = entries[0]?.[1] || 1;
    return entries.slice(0, 4).map(([region, count]) => ({
      region,
      count,
      pct: Math.round((count / maxVal) * 100),
    }));
  }, [regionCounts]);

  const hubStats = useMemo(() => {
    if (selected?.kind !== 'hub' || !selected.hub) return null;
    const id = selected.hub.id;
    const inbound = recentEvents.filter((e) => e.target.id === id).length;
    const outbound = recentEvents.filter((e) => e.source.id === id).length;
    return { inbound, outbound };
  }, [selected, recentEvents]);

  return (
    <section
      aria-label="Global threat intelligence map"
      className="bg-[#0a1222] border border-[#1a2b47] rounded-lg overflow-hidden"
    >
      {/* Header & Controls */}
      <div className="px-6 py-4 border-b border-[#16243d] flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div className="min-w-0">
          <div className="flex flex-wrap items-baseline gap-x-2.5 gap-y-0.5">
            <h2 className="text-base font-semibold text-white">
              Global Threat Intelligence Map
            </h2>
            <span className="text-xs text-amber-300 font-medium">
              Simulated Telemetry (Demo Only)
            </span>
            <span className="text-xs text-slate-400">
              · {running ? 'Simulation active' : 'Simulation paused'}
            </span>
            {liveIntelConnected !== null && (
              <span className={`text-xs font-medium ${liveIntelConnected ? 'text-emerald-400' : 'text-slate-400'}`}>
                · {liveIntelConnected ? 'Live Threat APIs Ready (IOC Lookup)' : 'Live Threat APIs Not Configured'}
              </span>
            )}
          </div>
          <p className="text-xs text-slate-400 mt-0.5">
            Simulated Telemetry (Demo Only): generated arcs, interception metrics, and events for
            demonstration only — live IOC &amp; domain lookups run separately in Threat Intelligence Center.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          {/* Interactive segmented filter */}
          <div className="flex items-center gap-1 p-1 bg-[#060c18] border border-[#16243d] rounded-md">
            {(
              [
                { id: 'all', label: 'All' },
                { id: 'deepfake', label: 'Deepfake' },
                { id: 'phishing', label: 'Phishing' },
                { id: 'url_lure', label: 'URL Lure' },
                { id: 'automated', label: 'Automated' },
              ] as Array<{ id: FilterValue; label: string }>
            ).map((tab) => {
              const active = filter === tab.id;
              return (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => setFilter(tab.id)}
                  className={`px-2.5 py-1 text-xs font-medium rounded transition-colors cursor-pointer whitespace-nowrap ${
                    active
                      ? 'bg-blue-600 text-white'
                      : 'text-slate-400 hover:text-slate-100'
                  }`}
                >
                  {tab.label}
                </button>
              );
            })}
          </div>

          <button
            type="button"
            onClick={() => setRunning((prev) => !prev)}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium bg-[#0f1a2e] hover:bg-[#172846] text-slate-200 border border-[#243859] rounded-md cursor-pointer whitespace-nowrap"
          >
            {running ? <Pause className="w-3.5 h-3.5" /> : <Play className="w-3.5 h-3.5" />}
            <span>{running ? 'Pause' : 'Resume'}</span>
          </button>

          <button
            type="button"
            onClick={handleReset}
            title="Reset simulation counters"
            className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium bg-[#0f1a2e] hover:bg-[#172846] text-slate-300 border border-[#243859] rounded-md cursor-pointer whitespace-nowrap"
          >
            <RotateCcw className="w-3.5 h-3.5" />
            <span>Reset</span>
          </button>
        </div>
      </div>

      {/* Unboxed inline KPI summary strip */}
      <div className="grid grid-cols-2 lg:grid-cols-4 divide-y lg:divide-y-0 lg:divide-x divide-[#16243d] border-b border-[#16243d] bg-[#08101f]">
        <div className="px-6 py-3.5">
          <p className="text-[11px] text-slate-400">Attacks · Simulated Telemetry (Demo Only)</p>
          <p className="text-xl font-semibold text-white font-mono tabular-nums mt-0.5">
            {totals.attacks.toLocaleString()}
          </p>
        </div>
        <div className="px-6 py-3.5">
          <p className="text-[11px] text-slate-400">Deepfakes Intercepted · Simulated (Demo Only)</p>
          <div className="flex items-baseline gap-2 mt-0.5">
            <p className="text-xl font-semibold text-cyan-300 font-mono tabular-nums">
              {totals.deepfakesIntercepted.toLocaleString()}
            </p>
            <span className="text-xs font-mono tabular-nums text-slate-400">
              {interceptionRate}% simulated
            </span>
          </div>
        </div>
        <div className="px-6 py-3.5">
          <p className="text-[11px] text-slate-400">Phishing &amp; URLs · Simulated (Demo Only)</p>
          <p className="text-xl font-semibold text-amber-300 font-mono tabular-nums mt-0.5">
            {totals.phishingBlocked.toLocaleString()}
          </p>
        </div>
        <div className="px-6 py-3.5">
          <p className="text-[11px] text-slate-400">Active Arcs · Simulated Telemetry (Demo Only)</p>
          <p className="text-xl font-semibold text-white font-mono tabular-nums mt-0.5">
            {visibleArcs.length}
          </p>
        </div>
      </div>

      {/* Main Split: World Map + Live Stream */}
      <div className="grid grid-cols-1 lg:grid-cols-12">
        {/* Map Column */}
        <div className="lg:col-span-8 flex flex-col justify-between bg-[#060c18]">
          <div className="relative w-full aspect-[960/440] overflow-hidden">
            <svg
              viewBox={`0 0 ${MAP_WIDTH} ${MAP_HEIGHT}`}
              className="w-full h-full block"
              role="img"
              aria-label="World map displaying Simulated Telemetry (Demo Only) cyber attack arcs and deepfake interceptions"
            >
              <defs>
                <radialGradient id="cgMapGlow" cx="50%" cy="48%" r="60%">
                  <stop offset="0%" stopColor="#0e2a4a" stopOpacity="0.45" />
                  <stop offset="100%" stopColor="#060c18" stopOpacity="0" />
                </radialGradient>
              </defs>

              <rect x="0" y="0" width={MAP_WIDTH} height={MAP_HEIGHT} fill="url(#cgMapGlow)" />

              {/* Subtle graticule lines */}
              <path
                d={graticulePath}
                fill="none"
                stroke="#13223a"
                strokeWidth="0.6"
                opacity="0.7"
              />

              {/* Accurate Natural Earth country polygons */}
              <g>
                {landPaths.map((country) => (
                  <path
                    key={country.key}
                    d={country.d}
                    fill="#101e36"
                    stroke="#1e3354"
                    strokeWidth="0.65"
                  />
                ))}
              </g>

              {/* Geodesic great-circle attack arcs */}
              <g>
                {visibleArcs.map((evt) => {
                  const meta = CATEGORY_META[evt.category];
                  const isSelected =
                    selected?.kind === 'event' && selected.event?.id === evt.id;
                  const arcD =
                    pathGenerator({
                      type: 'LineString',
                      coordinates: [evt.source.coords, evt.target.coords],
                    }) || '';
                  if (!arcD) return null;

                  const clamped = Math.min(1, evt.progress);
                  const tailOpacity =
                    reducedMotion
                      ? 0.58
                      : clamped < 0.85
                        ? 0.78
                        : Math.max(0, (1.05 - evt.progress) / 0.2) * 0.78;
                  const headLength = 0.22;
                  const dashStart = Math.max(0, clamped - headLength);

                  const tgt = hubCoordMap.get(evt.target.id);

                  return (
                    <g
                      key={evt.id}
                      className="cursor-pointer"
                      onMouseEnter={() => setSelected({ kind: 'event', event: evt })}
                      onClick={() => setSelected({ kind: 'event', event: evt })}
                    >
                      {/* Full faint trajectory */}
                      <path
                        d={arcD}
                        fill="none"
                        stroke={meta.color}
                        strokeWidth={isSelected ? 2 : 0.9}
                        strokeOpacity={isSelected ? 0.6 : 0.18}
                      />
                      {/* Animated traveling packet segment */}
                      <path
                        d={arcD}
                        fill="none"
                        stroke={meta.color}
                        strokeWidth={isSelected ? 3 : 2}
                        strokeLinecap="round"
                        strokeOpacity={tailOpacity}
                        pathLength={1}
                        strokeDasharray={`${Math.min(headLength, clamped)} 2`}
                        strokeDashoffset={-dashStart}
                      />
                      {/* Arrival ring at target hub */}
                      {tgt && clamped > 0.78 && (
                        <circle
                          cx={tgt.x}
                          cy={tgt.y}
                          r={4 + (clamped - 0.78) * 52}
                          fill="none"
                          stroke={meta.color}
                          strokeWidth="1.4"
                          strokeOpacity={Math.max(0, (1.05 - evt.progress) * 2.2)}
                        />
                      )}
                    </g>
                  );
                })}
              </g>

              {/* Clickable hub nodes */}
              <g>
                {hubPoints.map(({ hub, x, y }) => {
                  const isActiveNode =
                    selected?.kind === 'hub' && selected.hub?.id === hub.id;
                  const isEndpoint =
                    selected?.kind === 'event' &&
                    (selected.event?.source.id === hub.id ||
                      selected.event?.target.id === hub.id);
                  return (
                    <g
                      key={hub.id}
                      transform={`translate(${x}, ${y})`}
                      className="cursor-pointer"
                      onMouseEnter={() => setSelected({ kind: 'hub', hub })}
                      onClick={() => setSelected({ kind: 'hub', hub })}
                    >
                      <circle r={isActiveNode || isEndpoint ? 8 : 6} fill="transparent" />
                      <circle
                        r={isActiveNode || isEndpoint ? 4.2 : 2.8}
                        fill={isActiveNode || isEndpoint ? '#67e8f9' : '#93c5fd'}
                        stroke="#060c18"
                        strokeWidth="1.2"
                      />
                    </g>
                  );
                })}
              </g>
            </svg>

            {/* Anchored inspection bar inside map bottom-left when hovering/clicking an arc or hub */}
            {selected && (
              <div className="absolute left-3 bottom-3 max-w-md bg-[#0a1222]/95 border border-[#243859] rounded-md px-3.5 py-2.5 text-xs shadow-lg">
                {selected.kind === 'event' && selected.event && (
                  <div className="space-y-1">
                    <div className="flex items-center flex-wrap gap-2 text-slate-200 font-medium">
                      <span
                        className="w-2.5 h-0.5 inline-block shrink-0"
                        style={{ backgroundColor: CATEGORY_META[selected.event.category].color }}
                      />
                      <span>{CATEGORY_META[selected.event.category].label}</span>
                      <span aria-hidden="true" className="text-slate-600">·</span>
                      <span className={CATEGORY_META[selected.event.category].textClass}>
                        {selected.event.outcome}
                      </span>
                      <span className="text-[10px] text-amber-300 font-normal">
                        Simulated Telemetry (Demo Only)
                      </span>
                    </div>
                    <p className="text-slate-300 font-mono text-[11px]">
                      {selected.event.source.city}, {selected.event.source.country} →{' '}
                      {selected.event.target.city}, {selected.event.target.country}
                    </p>
                    <div className="flex items-center justify-between gap-4 pt-0.5 text-[11px] text-slate-400">
                      <span>{selected.event.vector}</span>
                      {onNavigate && (
                        <button
                          type="button"
                          onClick={() => onNavigate(CATEGORY_META[selected.event!.category].route)}
                          className="text-blue-400 hover:text-blue-300 font-medium whitespace-nowrap cursor-pointer"
                        >
                          Open tool
                        </button>
                      )}
                    </div>
                  </div>
                )}

                {selected.kind === 'hub' && selected.hub && hubStats && (
                  <div className="space-y-0.5">
                    <p className="text-slate-100 font-medium">
                      {selected.hub.city}, {selected.hub.country}
                      <span className="text-slate-500 font-normal"> · {selected.hub.region}</span>
                    </p>
                    <p className="text-[11px] text-slate-400 font-mono tabular-nums">
                      Simulated Telemetry (Demo Only) · Inbound: {hubStats.inbound} · Outbound:{' '}
                      {hubStats.outbound}
                    </p>
                  </div>
                )}
              </div>
            )}
          </div>

          {/* Clean unboxed legend */}
          <div className="px-6 py-3 border-t border-[#16243d] flex flex-wrap items-center justify-between gap-3 text-xs text-slate-400">
            <div className="flex flex-wrap items-center gap-x-5 gap-y-1.5">
              {(Object.keys(CATEGORY_META) as ThreatCategory[]).map((key) => {
                const meta = CATEGORY_META[key];
                return (
                  <span key={key} className="inline-flex items-center gap-2 whitespace-nowrap">
                    <span
                      className="w-3 h-0.5 inline-block"
                      style={{ backgroundColor: meta.color }}
                    />
                    <span>{meta.label}</span>
                  </span>
                );
              })}
            </div>
            <span className="text-[11px] text-slate-500">
              Simulated Telemetry (Demo Only) arcs · Hover or click any arc or node to inspect
            </span>
          </div>
        </div>

        {/* Right Panel: Recent Events + Region Breakdown */}
        <div className="lg:col-span-4 border-t lg:border-t-0 lg:border-l border-[#16243d] flex flex-col">
          <div className="px-5 py-3.5 border-b border-[#16243d] flex items-center justify-between">
            <h3 className="text-xs font-semibold text-slate-200">
              Simulated Telemetry Events (Demo Only)
            </h3>
            <span className="text-[11px] font-mono tabular-nums text-slate-500">
              {visibleRecent.length} shown
            </span>
          </div>

          <div className="divide-y divide-[#132138] flex-1">
            {visibleRecent.length === 0 ? (
              <p className="px-5 py-6 text-xs text-slate-500">
                Waiting for Simulated Telemetry (Demo Only) events matching the selected filter.
              </p>
            ) : (
              visibleRecent.map((evt) => {
                const meta = CATEGORY_META[evt.category];
                const isSelected =
                  selected?.kind === 'event' && selected.event?.id === evt.id;
                return (
                  <button
                    key={evt.id}
                    type="button"
                    onClick={() => setSelected({ kind: 'event', event: evt })}
                    className={`w-full text-left px-5 py-2.5 transition-colors cursor-pointer ${
                      isSelected ? 'bg-[#10203a]' : 'hover:bg-[#0d172b]'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2 text-xs">
                      <span className="text-slate-200 font-medium truncate">
                        {meta.shortLabel}
                        <span className="text-slate-500 font-normal"> · {evt.outcome}</span>
                      </span>
                      <span className="text-[11px] font-mono tabular-nums text-slate-500 shrink-0">
                        {formatClock(evt.createdAt)}
                      </span>
                    </div>
                    <p className="text-[11px] text-slate-400 font-mono truncate mt-0.5">
                      {evt.source.city} → {evt.target.city}
                      <span className="font-sans text-slate-500"> · {evt.vector}</span>
                    </p>
                  </button>
                );
              })
            )}
          </div>

          {/* Regional activity distribution */}
          <div className="px-5 py-3.5 border-t border-[#16243d] space-y-2.5 bg-[#08101f]">
            <p className="text-[11px] font-medium text-slate-400">
              Top Targeted Regions · Simulated Telemetry (Demo Only)
            </p>
            <div className="space-y-2">
              {topRegions.map((item) => (
                <div key={item.region} className="space-y-1">
                  <div className="flex items-center justify-between text-[11px]">
                    <span className="text-slate-300">{item.region}</span>
                    <span className="font-mono tabular-nums text-slate-400">
                      {item.count.toLocaleString()}
                    </span>
                  </div>
                  <div className="w-full h-1 bg-[#122038] rounded-full overflow-hidden">
                    <div
                      className="h-full bg-cyan-500/80 transition-all duration-300"
                      style={{ width: `${item.pct}%` }}
                    />
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}
