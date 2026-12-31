import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  geoDistance,
  geoGraticule10,
  geoInterpolate,
  geoNaturalEarth1,
  geoOrthographic,
  geoPath,
} from 'd3-geo';
import { feature } from 'topojson-client';
import type { GeometryCollection, Topology } from 'topojson-specification';
import type { Feature, FeatureCollection, Geometry } from 'geojson';
import worldAtlas from 'world-atlas/countries-110m.json';
import { Globe, Map as MapIcon, Pause, Play, RotateCcw } from 'lucide-react';
import type { DashboardRoute } from '../pages/DashboardLayout';

type ThreatCategory = 'deepfake' | 'phishing' | 'url_lure' | 'automated';
type FilterValue = 'all' | ThreatCategory;
type ProjectionMode = 'flat' | 'globe';

interface HubNode {
  id: string;
  city: string;
  country: string;
  region: string;
  coords: [number, number]; // [lon, lat]
}

interface VectorEvent {
  id: string;
  seq: number;
  source: HubNode;
  target: HubNode;
  category: ThreatCategory;
  vector: string;
  outcome: 'Intercepted' | 'Blocked' | 'Flagged';
  createdAt: number;
  progress: number; // 0..1.05
  durationMs: number;
}

interface SelectedInspection {
  kind: 'event' | 'hub';
  event?: VectorEvent;
  hub?: HubNode;
}

interface CountryShape {
  key: string;
  name: string;
  feature: Feature<Geometry>;
}

const MAP_WIDTH = 960;
const MAP_HEIGHT = 460;

const CATEGORY_META: Record<
  ThreatCategory,
  {
    label: string;
    shortLabel: string;
    color: string;
    textClass: string;
    route: DashboardRoute;
  }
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
    color: '#60a5fa',
    textClass: 'text-blue-300',
    route: 'url-scanner',
  },
  automated: {
    label: 'Automated Attack',
    shortLabel: 'Automated',
    color: '#f43f5e',
    textClass: 'text-rose-300',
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
  { id: 'mex', city: 'Mexico City', country: 'MX', region: 'North America', coords: [-99.13, 19.43] },
  { id: 'gru', city: 'São Paulo', country: 'BR', region: 'South America', coords: [-46.63, -23.55] },
  { id: 'bog', city: 'Bogotá', country: 'CO', region: 'South America', coords: [-74.07, 4.71] },
  { id: 'lon', city: 'London', country: 'GB', region: 'Europe', coords: [-0.12, 51.51] },
  { id: 'fra', city: 'Frankfurt', country: 'DE', region: 'Europe', coords: [8.68, 50.11] },
  { id: 'ams', city: 'Amsterdam', country: 'NL', region: 'Europe', coords: [4.9, 52.37] },
  { id: 'waw', city: 'Warsaw', country: 'PL', region: 'Europe', coords: [21.01, 52.23] },
  { id: 'dxb', city: 'Dubai', country: 'AE', region: 'Middle East', coords: [55.27, 25.2] },
  { id: 'los', city: 'Lagos', country: 'NG', region: 'Africa', coords: [3.38, 6.52] },
  { id: 'nbo', city: 'Nairobi', country: 'KE', region: 'Africa', coords: [36.82, -1.29] },
  { id: 'jnb', city: 'Johannesburg', country: 'ZA', region: 'Africa', coords: [28.04, -26.2] },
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

const INITIAL_GLOBE_ROTATION: [number, number] = [-18, -16];

function pickCategory(): ThreatCategory {
  const r = Math.random();
  if (r < 0.32) return 'deepfake';
  if (r < 0.6) return 'phishing';
  if (r < 0.8) return 'url_lure';
  return 'automated';
}

function createVectorEvent(seq: number, forcedCategory?: ThreatCategory): VectorEvent {
  const srcIdx = Math.floor(Math.random() * HUBS.length);
  let dstIdx = Math.floor(Math.random() * HUBS.length);
  if (dstIdx === srcIdx) dstIdx = (dstIdx + 5) % HUBS.length;

  const category = forcedCategory ?? pickCategory();
  const vectors = VECTORS_BY_CATEGORY[category];
  const vector = vectors[Math.floor(Math.random() * vectors.length)];

  const outcome: VectorEvent['outcome'] =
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
    id: `vec-${seq}-${Date.now()}`,
    seq,
    source: HUBS[srcIdx],
    target: HUBS[dstIdx],
    category,
    vector,
    outcome,
    createdAt: Date.now(),
    progress: 0,
    durationMs: 2400 + Math.floor(Math.random() * 1700),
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

function formatCoords([lon, lat]: [number, number]): string {
  const latLabel = `${Math.abs(lat).toFixed(1)}°${lat >= 0 ? 'N' : 'S'}`;
  const lonLabel = `${Math.abs(lon).toFixed(1)}°${lon >= 0 ? 'E' : 'W'}`;
  return `${latLabel}, ${lonLabel}`;
}

export function GlobalThreatMap({
  onNavigate,
}: {
  onNavigate?: (route: DashboardRoute) => void;
}) {
  const [filter, setFilter] = useState<FilterValue>('all');
  const [projectionMode, setProjectionMode] = useState<ProjectionMode>('flat');
  const [rotation, setRotation] = useState<[number, number]>(INITIAL_GLOBE_ROTATION);
  const [isDragging, setIsDragging] = useState(false);
  const [running, setRunning] = useState(true);
  const [activeEvents, setActiveEvents] = useState<VectorEvent[]>([]);
  const [recentEvents, setRecentEvents] = useState<VectorEvent[]>([]);
  const [totals, setTotals] = useState(INITIAL_TOTALS);
  const [regionCounts, setRegionCounts] = useState<Record<string, number>>(INITIAL_REGIONS);
  const [selected, setSelected] = useState<SelectedInspection | null>(null);
  const [hoveredCountry, setHoveredCountry] = useState<string | null>(null);
  const [reducedMotion, setReducedMotion] = useState(false);
  const [liveIntelConnected, setLiveIntelConnected] = useState<boolean | null>(null);

  const seqRef = useRef(1);
  const rafRef = useRef<number | null>(null);
  const lastFrameRef = useRef<number>(0);
  const dragStartRef = useRef<{ x: number; y: number; rot: [number, number] } | null>(null);

  // Detect user reduced-motion preference
  useEffect(() => {
    if (typeof window === 'undefined' || !window.matchMedia) return;
    const mq = window.matchMedia('(prefers-reduced-motion: reduce)');
    setReducedMotion(mq.matches);
    const onChange = (e: MediaQueryListEvent) => setReducedMotion(e.matches);
    mq.addEventListener('change', onChange);
    return () => mq.removeEventListener('change', onChange);
  }, []);

  // Real backend health check for live threat-intel API readiness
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

  // Parse TopoJSON countries once via D3 + topojson-client
  const countryShapes = useMemo<CountryShape[]>(() => {
    const topology = worldAtlas as unknown as Topology<{
      countries: GeometryCollection<{ name?: string }>;
      land: GeometryCollection;
    }>;
    const countriesFc = feature(
      topology,
      topology.objects.countries,
    ) as FeatureCollection<Geometry, { name?: string }>;

    return countriesFc.features
      .filter((f) => String(f.id) !== '010') // Exclude Antarctica for cleaner framing
      .map((f, idx) => ({
        key: String(f.id ?? idx),
        name:
          f.properties && typeof f.properties.name === 'string'
            ? f.properties.name
            : 'Region',
        feature: f,
      }));
  }, []);

  // Build active D3 projection (Flat Natural Earth OR rotatable 3D Orthographic Globe)
  const { projection, pathGenerator, graticulePath, spherePath, visibleCenter } = useMemo(() => {
    if (projectionMode === 'globe') {
      const proj = geoOrthographic()
        .scale(Math.min(MAP_WIDTH, MAP_HEIGHT) * 0.45)
        .translate([MAP_WIDTH / 2, MAP_HEIGHT / 2])
        .clipAngle(90)
        .rotate([rotation[0], rotation[1], 0]);
      const gen = geoPath(proj);
      return {
        projection: proj,
        pathGenerator: gen,
        graticulePath: gen(geoGraticule10()) || '',
        spherePath: gen({ type: 'Sphere' }) || '',
        visibleCenter: [-rotation[0], -rotation[1]] as [number, number],
      };
    }

    const fitCollection: FeatureCollection<Geometry> = {
      type: 'FeatureCollection',
      features: countryShapes.map((c) => c.feature),
    };
    const proj = geoNaturalEarth1().fitExtent(
      [
        [20, 18],
        [MAP_WIDTH - 20, MAP_HEIGHT - 18],
      ],
      fitCollection,
    );
    const gen = geoPath(proj);
    return {
      projection: proj,
      pathGenerator: gen,
      graticulePath: gen(geoGraticule10()) || '',
      spherePath: gen({ type: 'Sphere' }) || '',
      visibleCenter: null,
    };
  }, [countryShapes, projectionMode, rotation]);

  const landPaths = useMemo(
    () =>
      countryShapes
        .map((c) => ({
          key: c.key,
          name: c.name,
          d: pathGenerator(c.feature) || '',
        }))
        .filter((item) => item.d.length > 0),
    [countryShapes, pathGenerator],
  );

  const isCoordVisible = useCallback(
    (coords: [number, number]): boolean => {
      if (!visibleCenter) return true;
      return geoDistance(coords, visibleCenter) <= Math.PI / 2 - 0.01;
    },
    [visibleCenter],
  );

  const hubPoints = useMemo(() => {
    return HUBS.map((hub) => {
      const visible = isCoordVisible(hub.coords);
      const pt = visible ? projection(hub.coords) : null;
      return {
        hub,
        x: pt ? pt[0] : 0,
        y: pt ? pt[1] : 0,
        visible: Boolean(visible && pt),
      };
    });
  }, [projection, isCoordVisible]);

  const hubHeat = useMemo(() => {
    const counts = new Map<string, number>();
    for (const evt of recentEvents) {
      counts.set(evt.target.id, (counts.get(evt.target.id) || 0) + 1);
      counts.set(evt.source.id, (counts.get(evt.source.id) || 0) + 0.5);
    }
    return counts;
  }, [recentEvents]);

  const pushEvent = useCallback((evt: VectorEvent) => {
    setActiveEvents((prev) => [...prev.slice(-13), evt]);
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

  // Seed initial arcs so the vector map is alive immediately on paint
  useEffect(() => {
    const seedEvents = [
      createVectorEvent(seqRef.current++, 'deepfake'),
      createVectorEvent(seqRef.current++, 'phishing'),
      createVectorEvent(seqRef.current++, 'url_lure'),
      createVectorEvent(seqRef.current++, 'automated'),
      createVectorEvent(seqRef.current++, 'deepfake'),
    ].map((evt, idx) => ({ ...evt, progress: 0.16 + idx * 0.14 }));
    setActiveEvents(seedEvents);
    setRecentEvents([...seedEvents].reverse());
  }, []);

  // Spawn new threat vectors continuously while running
  useEffect(() => {
    if (!running) return;
    const interval = window.setInterval(() => {
      pushEvent(createVectorEvent(seqRef.current++));
    }, 1350);
    return () => window.clearInterval(interval);
  }, [running, pushEvent]);

  // Smooth animation loop for vector arcs + optional globe auto-spin
  useEffect(() => {
    if ((!running && projectionMode !== 'globe') || reducedMotion) {
      if (rafRef.current) cancelAnimationFrame(rafRef.current);
      return;
    }

    lastFrameRef.current = performance.now();
    const step = (now: number) => {
      const dt = Math.min(80, now - lastFrameRef.current);
      lastFrameRef.current = now;

      if (running) {
        setActiveEvents((prev) =>
          prev
            .map((evt) => ({ ...evt, progress: evt.progress + dt / evt.durationMs }))
            .filter((evt) => evt.progress < 1.05),
        );
      }

      if (projectionMode === 'globe' && running && !isDragging) {
        setRotation((prev) => [(prev[0] + dt * 0.008) % 360, prev[1]]);
      }

      rafRef.current = requestAnimationFrame(step);
    };
    rafRef.current = requestAnimationFrame(step);
    return () => {
      if (rafRef.current) cancelAnimationFrame(rafRef.current);
    };
  }, [running, reducedMotion, projectionMode, isDragging]);

  const handlePointerDown = (e: React.PointerEvent<SVGSVGElement>) => {
    if (projectionMode !== 'globe') return;
    e.currentTarget.setPointerCapture(e.pointerId);
    setIsDragging(true);
    dragStartRef.current = { x: e.clientX, y: e.clientY, rot: rotation };
  };

  const handlePointerMove = (e: React.PointerEvent<SVGSVGElement>) => {
    if (!isDragging || !dragStartRef.current || projectionMode !== 'globe') return;
    const dx = e.clientX - dragStartRef.current.x;
    const dy = e.clientY - dragStartRef.current.y;
    const nextLon = dragStartRef.current.rot[0] + dx * 0.32;
    const nextLat = Math.max(-55, Math.min(55, dragStartRef.current.rot[1] - dy * 0.32));
    setRotation([nextLon, nextLat]);
  };

  const handlePointerUp = (e: React.PointerEvent<SVGSVGElement>) => {
    if (!isDragging) return;
    try {
      e.currentTarget.releasePointerCapture(e.pointerId);
    } catch {
      // Ignore if pointer capture already released
    }
    setIsDragging(false);
    dragStartRef.current = null;
  };

  const handleReset = () => {
    setTotals(INITIAL_TOTALS);
    setRegionCounts(INITIAL_REGIONS);
    setSelected(null);
    setRotation(INITIAL_GLOBE_ROTATION);
    const fresh = [
      createVectorEvent(seqRef.current++, 'deepfake'),
      createVectorEvent(seqRef.current++, 'phishing'),
      createVectorEvent(seqRef.current++, 'automated'),
    ].map((evt, idx) => ({ ...evt, progress: 0.2 + idx * 0.18 }));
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
    const map = new Map<string, { x: number; y: number; visible: boolean; hub: HubNode }>();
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
    return entries.slice(0, 5).map(([region, count]) => ({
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
      aria-label="Live global cyber threat vector map"
      className="bg-[#0a1222] border border-[#1a2b47] rounded-lg overflow-hidden"
    >
      {/* Header & Controls */}
      <div className="px-6 py-4 border-b border-[#16243d] flex flex-col xl:flex-row xl:items-center justify-between gap-4">
        <div className="min-w-0">
          <div className="flex flex-wrap items-baseline gap-x-2.5 gap-y-0.5">
            <h2 className="text-base font-semibold text-white">
              Live Global Threat Vector Map
            </h2>
            <span className="text-xs text-slate-400">
              · {running ? 'Active stream' : 'Paused'}
            </span>
            <span className="text-xs text-amber-300/90">
              · Simulated vector feed
            </span>
            {liveIntelConnected !== null && (
              <span
                className={`text-xs ${
                  liveIntelConnected ? 'text-emerald-400' : 'text-slate-500'
                }`}
              >
                · {liveIntelConnected ? 'IOC API ready' : 'IOC API unconfigured'}
              </span>
            )}
          </div>
          <p className="text-xs text-slate-400 mt-0.5">
            D3 geodesic visualization of global attack trajectories, interceptions, and regional volume.
            {projectionMode === 'globe' ? ' Drag the globe to inspect any region.' : ' Hover or click any arc, node, or country to inspect.'}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          {/* D3 Projection Switcher */}
          <div
            role="group"
            aria-label="Map projection"
            className="flex items-center gap-1 p-1 bg-[#060c18] border border-[#16243d] rounded-md"
          >
            <button
              type="button"
              onClick={() => setProjectionMode('flat')}
              className={`inline-flex items-center gap-1.5 px-2.5 py-1 text-xs font-medium rounded transition-colors cursor-pointer whitespace-nowrap ${
                projectionMode === 'flat'
                  ? 'bg-[#1a2f52] text-white'
                  : 'text-slate-400 hover:text-slate-100'
              }`}
            >
              <MapIcon className="w-3.5 h-3.5" />
              <span>Map</span>
            </button>
            <button
              type="button"
              onClick={() => setProjectionMode('globe')}
              className={`inline-flex items-center gap-1.5 px-2.5 py-1 text-xs font-medium rounded transition-colors cursor-pointer whitespace-nowrap ${
                projectionMode === 'globe'
                  ? 'bg-[#1a2f52] text-white'
                  : 'text-slate-400 hover:text-slate-100'
              }`}
            >
              <Globe className="w-3.5 h-3.5" />
              <span>Globe</span>
            </button>
          </div>

          {/* Category Filter Tabs */}
          <div
            role="group"
            aria-label="Threat category filter"
            className="flex items-center gap-1 p-1 bg-[#060c18] border border-[#16243d] rounded-md"
          >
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
            title="Reset map view and counters"
            className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium bg-[#0f1a2e] hover:bg-[#172846] text-slate-300 border border-[#243859] rounded-md cursor-pointer whitespace-nowrap"
          >
            <RotateCcw className="w-3.5 h-3.5" />
            <span>Reset</span>
          </button>
        </div>
      </div>

      {/* Inline KPI Strip */}
      <div className="grid grid-cols-2 lg:grid-cols-4 divide-y lg:divide-y-0 lg:divide-x divide-[#16243d] border-b border-[#16243d] bg-[#08101f]">
        <div className="px-6 py-3.5">
          <p className="text-[11px] text-slate-400">Vectors Observed</p>
          <p className="text-xl font-semibold text-white font-mono tabular-nums mt-0.5">
            {totals.attacks.toLocaleString()}
          </p>
        </div>
        <div className="px-6 py-3.5">
          <p className="text-[11px] text-slate-400">Deepfakes Intercepted</p>
          <div className="flex items-baseline gap-2 mt-0.5">
            <p className="text-xl font-semibold text-cyan-300 font-mono tabular-nums">
              {totals.deepfakesIntercepted.toLocaleString()}
            </p>
            <span className="text-xs font-mono tabular-nums text-slate-400">
              {interceptionRate}% rate
            </span>
          </div>
        </div>
        <div className="px-6 py-3.5">
          <p className="text-[11px] text-slate-400">Phishing &amp; URL Lures Blocked</p>
          <p className="text-xl font-semibold text-amber-300 font-mono tabular-nums mt-0.5">
            {totals.phishingBlocked.toLocaleString()}
          </p>
        </div>
        <div className="px-6 py-3.5">
          <p className="text-[11px] text-slate-400">Active In-Flight Vectors</p>
          <p className="text-xl font-semibold text-white font-mono tabular-nums mt-0.5">
            {visibleArcs.length}
          </p>
        </div>
      </div>

      {/* Main Split: D3 Map Viewport + Event Stream */}
      <div className="grid grid-cols-1 lg:grid-cols-12">
        <div className="lg:col-span-8 flex flex-col justify-between bg-[#050b16]">
          <div className="relative w-full aspect-[960/460] overflow-hidden select-none">
            <svg
              viewBox={`0 0 ${MAP_WIDTH} ${MAP_HEIGHT}`}
              onPointerDown={handlePointerDown}
              onPointerMove={handlePointerMove}
              onPointerUp={handlePointerUp}
              onPointerLeave={() => {
                setHoveredCountry(null);
              }}
              className={`w-full h-full block ${
                projectionMode === 'globe'
                  ? isDragging
                    ? 'cursor-grabbing'
                    : 'cursor-grab'
                  : ''
              }`}
              role="img"
              aria-label="Interactive D3 world map displaying global cyber threat vector trajectories"
            >
              <defs>
                <radialGradient id="cgOceanGlow" cx="50%" cy="46%" r="58%">
                  <stop offset="0%" stopColor="#0e2a4a" stopOpacity="0.65" />
                  <stop offset="70%" stopColor="#071426" stopOpacity="0.88" />
                  <stop offset="100%" stopColor="#050b16" stopOpacity="1" />
                </radialGradient>
                <radialGradient id="cgGlobeRim" cx="38%" cy="32%" r="65%">
                  <stop offset="0%" stopColor="#143356" stopOpacity="0.85" />
                  <stop offset="75%" stopColor="#081529" stopOpacity="0.96" />
                  <stop offset="100%" stopColor="#040914" stopOpacity="1" />
                </radialGradient>
                <filter id="cgVectorGlow" x="-30%" y="-30%" width="160%" height="160%">
                  <feGaussianBlur stdDeviation="2.2" result="blur" />
                  <feMerge>
                    <feMergeNode in="blur" />
                    <feMergeNode in="SourceGraphic" />
                  </feMerge>
                </filter>
              </defs>

              <rect x="0" y="0" width={MAP_WIDTH} height={MAP_HEIGHT} fill="#050b16" />

              {/* Map / Globe ocean sphere */}
              {spherePath && (
                <path
                  d={spherePath}
                  fill={projectionMode === 'globe' ? 'url(#cgGlobeRim)' : 'url(#cgOceanGlow)'}
                  stroke={projectionMode === 'globe' ? '#224773' : '#162844'}
                  strokeWidth={projectionMode === 'globe' ? '1.3' : '0.8'}
                />
              )}

              {/* D3 latitude/longitude graticule */}
              <path
                d={graticulePath}
                fill="none"
                stroke="#162b4a"
                strokeWidth="0.55"
                opacity="0.72"
              />

              {/* D3 TopoJSON country polygons */}
              <g>
                {landPaths.map((country) => {
                  const isHovered = hoveredCountry === country.name;
                  return (
                    <path
                      key={country.key}
                      d={country.d}
                      fill={isHovered ? '#1a345c' : '#0f1f38'}
                      stroke={isHovered ? '#38bdf8' : '#213a5e'}
                      strokeWidth={isHovered ? '0.9' : '0.6'}
                      onMouseEnter={() => setHoveredCountry(country.name)}
                      className="transition-colors duration-150"
                    />
                  );
                })}
              </g>

              {/* Soft radial heat rings around active target hubs */}
              <g pointerEvents="none">
                {hubPoints.map(({ hub, x, y, visible }) => {
                  if (!visible) return null;
                  const heat = hubHeat.get(hub.id) || 0;
                  if (heat < 1) return null;
                  const radius = Math.min(24, 9 + heat * 4.5);
                  return (
                    <circle
                      key={`heat-${hub.id}`}
                      cx={x}
                      cy={y}
                      r={radius}
                      fill="#22d3ee"
                      fillOpacity={Math.min(0.16, 0.04 + heat * 0.03)}
                    />
                  );
                })}
              </g>

              {/* Geodesic great-circle threat vectors */}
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
                  const tailOpacity = reducedMotion
                    ? 0.65
                    : clamped < 0.84
                      ? 0.85
                      : Math.max(0, (1.05 - evt.progress) / 0.21) * 0.85;
                  const headLength = 0.24;
                  const dashStart = Math.max(0, clamped - headLength);

                  // Compute exact D3 geodesic head coordinate for the glowing packet tip
                  const interpolator = geoInterpolate(evt.source.coords, evt.target.coords);
                  const headCoord = interpolator(clamped) as [number, number];
                  const headVisible = isCoordVisible(headCoord);
                  const headPt = headVisible ? projection(headCoord) : null;

                  const tgt = hubCoordMap.get(evt.target.id);

                  return (
                    <g
                      key={evt.id}
                      className="cursor-pointer"
                      onMouseEnter={() => setSelected({ kind: 'event', event: evt })}
                      onClick={() => setSelected({ kind: 'event', event: evt })}
                    >
                      {/* Faint full geodesic trajectory */}
                      <path
                        d={arcD}
                        fill="none"
                        stroke={meta.color}
                        strokeWidth={isSelected ? 2 : 0.95}
                        strokeOpacity={isSelected ? 0.6 : 0.2}
                      />

                      {/* Animated traveling vector tail */}
                      <path
                        d={arcD}
                        fill="none"
                        stroke={meta.color}
                        strokeWidth={isSelected ? 3.1 : 2.1}
                        strokeLinecap="round"
                        strokeOpacity={tailOpacity}
                        pathLength={1}
                        strokeDasharray={`${Math.min(headLength, clamped)} 2`}
                        strokeDashoffset={-dashStart}
                        filter="url(#cgVectorGlow)"
                      />

                      {/* Bright packet head dot along geodesic curve */}
                      {headPt && clamped > 0.02 && clamped < 0.99 && (
                        <circle
                          cx={headPt[0]}
                          cy={headPt[1]}
                          r={isSelected ? 3.6 : 2.6}
                          fill="#f8fafc"
                          stroke={meta.color}
                          strokeWidth="1.6"
                          opacity={tailOpacity}
                        />
                      )}

                      {/* Target arrival impact shockwave */}
                      {tgt && tgt.visible && clamped > 0.78 && (
                        <>
                          <circle
                            cx={tgt.x}
                            cy={tgt.y}
                            r={4 + (clamped - 0.78) * 56}
                            fill="none"
                            stroke={meta.color}
                            strokeWidth="1.4"
                            strokeOpacity={Math.max(0, (1.05 - evt.progress) * 2.2)}
                          />
                          <circle
                            cx={tgt.x}
                            cy={tgt.y}
                            r={2.5 + (clamped - 0.78) * 28}
                            fill="none"
                            stroke={meta.color}
                            strokeWidth="0.9"
                            strokeOpacity={Math.max(0, (1.05 - evt.progress) * 1.4)}
                          />
                        </>
                      )}
                    </g>
                  );
                })}
              </g>

              {/* Clickable monitoring hub nodes */}
              <g>
                {hubPoints.map(({ hub, x, y, visible }) => {
                  if (!visible) return null;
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
                      <circle r={isActiveNode || isEndpoint ? 10 : 7} fill="transparent" />
                      {(isActiveNode || isEndpoint) && (
                        <circle
                          r={6.5}
                          fill="none"
                          stroke="#67e8f9"
                          strokeWidth="1"
                          opacity="0.7"
                        />
                      )}
                      <circle
                        r={isActiveNode || isEndpoint ? 4 : 2.6}
                        fill={isActiveNode || isEndpoint ? '#67e8f9' : '#93c5fd'}
                        stroke="#050b16"
                        strokeWidth="1.2"
                      />
                    </g>
                  );
                })}
              </g>
            </svg>

            {/* Subtle hovered country readout in top-left */}
            {hoveredCountry && (
              <div className="pointer-events-none absolute left-3 top-3 px-2.5 py-1 bg-[#0a1222]/90 border border-[#243859] rounded text-[11px] text-slate-200 font-medium">
                {hoveredCountry}
              </div>
            )}

            {/* Anchored inspection bar bottom-left */}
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
                    </div>
                    <p className="text-slate-200 font-mono text-[11px]">
                      {selected.event.source.city}, {selected.event.source.country} →{' '}
                      {selected.event.target.city}, {selected.event.target.country}
                    </p>
                    <p className="text-[11px] font-mono tabular-nums text-slate-500">
                      {formatCoords(selected.event.source.coords)} →{' '}
                      {formatCoords(selected.event.target.coords)}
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
                    <p className="text-[11px] font-mono tabular-nums text-slate-500">
                      {formatCoords(selected.hub.coords)}
                    </p>
                    <p className="text-[11px] text-slate-400 font-mono tabular-nums pt-0.5">
                      Recent inbound: {hubStats.inbound} · Outbound: {hubStats.outbound}
                    </p>
                  </div>
                )}
              </div>
            )}
          </div>

          {/* Unboxed legend */}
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
              D3 {projectionMode === 'globe' ? 'Orthographic' : 'Natural Earth'} projection ·
              World Atlas 110m
            </span>
          </div>
        </div>

        {/* Right Panel: Live Vector Feed & Targeted Regions */}
        <div className="lg:col-span-4 border-t lg:border-t-0 lg:border-l border-[#16243d] flex flex-col">
          <div className="px-5 py-3.5 border-b border-[#16243d] flex items-center justify-between">
            <h3 className="text-xs font-semibold text-slate-200">Recent Vector Events</h3>
            <span className="text-[11px] font-mono tabular-nums text-slate-500">
              {visibleRecent.length} shown
            </span>
          </div>

          <div className="divide-y divide-[#132138] flex-1">
            {visibleRecent.length === 0 ? (
              <p className="px-5 py-6 text-xs text-slate-500">
                Waiting for events matching the selected filter.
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
                      <span className="inline-flex items-center gap-2 text-slate-200 font-medium truncate">
                        <span
                          className="w-2 h-0.5 shrink-0 inline-block"
                          style={{ backgroundColor: meta.color }}
                        />
                        <span>{meta.shortLabel}</span>
                        <span className="text-slate-500 font-normal">· {evt.outcome}</span>
                      </span>
                      <span className="text-[11px] font-mono tabular-nums text-slate-500 shrink-0">
                        {formatClock(evt.createdAt)}
                      </span>
                    </div>
                    <p className="text-[11px] text-slate-400 font-mono truncate mt-0.5 pl-4">
                      {evt.source.city} → {evt.target.city}
                      <span className="font-sans text-slate-500"> · {evt.vector}</span>
                    </p>
                  </button>
                );
              })
            )}
          </div>

          {/* Regional activity breakdown */}
          <div className="px-5 py-3.5 border-t border-[#16243d] space-y-2.5 bg-[#08101f]">
            <p className="text-[11px] font-medium text-slate-400">Top Targeted Regions</p>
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
                      className="h-full bg-cyan-400/80 transition-all duration-300"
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
