import { useMemo } from 'react';
import { geoNaturalEarth1, geoPath } from 'd3-geo';
import { feature } from 'topojson-client';
import type { Topology, GeometryCollection } from 'topojson-specification';
import type { FeatureCollection, Geometry } from 'geojson';
import worldAtlas from 'world-atlas/countries-110m.json';
import type { WebGuardAttackEvent } from '../../shared/webGuard';

const WIDTH = 760;
const HEIGHT = 300;
const ORIGIN_EDGE: [number, number] = [-74.0, 40.71]; // US-East Edge Cluster

export interface WebGuardThreatMapProps {
  events: readonly WebGuardAttackEvent[];
  selectedId: string | null;
  onSelectEvent: (event: WebGuardAttackEvent) => void;
}

export function WebGuardThreatMap({
  events,
  selectedId,
  onSelectEvent,
}: WebGuardThreatMapProps) {
  const { countryPaths, projection, pathGen, edgePoint } = useMemo(() => {
    const topo = worldAtlas as unknown as Topology<{ countries: GeometryCollection }>;
    const countries = feature(topo, topo.objects.countries) as FeatureCollection<Geometry>;
    const proj = geoNaturalEarth1().fitExtent(
      [
        [12, 12],
        [WIDTH - 12, HEIGHT - 12],
      ],
      countries,
    );
    const pg = geoPath(proj);
    return {
      countryPaths: countries.features.map((f, idx) => ({
        id: String(f.id ?? idx),
        d: pg(f) || '',
      })),
      projection: proj,
      pathGen: pg,
      edgePoint: proj(ORIGIN_EDGE) || [WIDTH / 2, HEIGHT / 2],
    };
  }, []);

  const selected = events.find((e) => e.id === selectedId) || events[0] || null;

  return (
    <div className="bg-[#071021]/90 border border-[#192b4a] rounded-xl overflow-hidden flex flex-col">
      <div className="px-4 py-3 border-b border-[#162642] flex flex-wrap items-center justify-between gap-2">
        <div>
          <h3 className="text-sm font-semibold text-white">Threat Origin Map</h3>
          <p className="text-[11px] text-slate-400">
            Click a marker to inspect the blocked IP and targeted endpoint.
          </p>
        </div>
        <div className="flex items-center gap-4 text-[11px] text-slate-400">
          <span className="inline-flex items-center gap-1.5">
            <span className="w-2 h-2 rounded-full bg-amber-400" aria-hidden="true" />
            <span>Critical / High</span>
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="w-2 h-2 rounded-full bg-cyan-400" aria-hidden="true" />
            <span>Medium / Bot</span>
          </span>
        </div>
      </div>

      <div className="relative w-full bg-[#040a16]">
        <svg
          viewBox={`0 0 ${WIDTH} ${HEIGHT}`}
          className="w-full h-auto block"
          role="img"
          aria-label="Global map of blocked web attack origins"
        >
          <g>
            {countryPaths.map((c) => (
              <path
                key={c.id}
                d={c.d}
                fill="#0d1b33"
                stroke="#1d355a"
                strokeWidth={0.55}
              />
            ))}
          </g>

          {/* Arcs to edge cluster */}
          <g>
            {events.map((evt) => {
              const line = {
                type: 'LineString' as const,
                coordinates: [evt.coords, ORIGIN_EDGE],
              };
              const arcD = pathGen(line);
              if (!arcD) return null;
              const isSelected = evt.id === selected?.id;
              const isCritical = evt.severity === 'critical' || evt.severity === 'high';
              return (
                <path
                  key={`arc-${evt.id}`}
                  d={arcD}
                  fill="none"
                  stroke={isCritical ? '#f59e0b' : '#22d3ee'}
                  strokeWidth={isSelected ? 1.8 : 0.9}
                  strokeOpacity={isSelected ? 0.9 : 0.35}
                  strokeDasharray={isSelected ? 'none' : '3 3'}
                />
              );
            })}
          </g>

          {/* Edge Cluster Hub */}
          <g transform={`translate(${edgePoint[0]}, ${edgePoint[1]})`}>
            <circle r={6} fill="#06b6d4" fillOpacity={0.25} />
            <circle r={3} fill="#22d3ee" />
          </g>

          {/* Attack Origin Nodes */}
          <g>
            {events.map((evt) => {
              const pt = projection(evt.coords);
              if (!pt) return null;
              const isSelected = evt.id === selected?.id;
              const isCritical = evt.severity === 'critical' || evt.severity === 'high';
              const color = isCritical ? '#f59e0b' : '#22d3ee';
              return (
                <g
                  key={evt.id}
                  transform={`translate(${pt[0]}, ${pt[1]})`}
                  onClick={() => onSelectEvent(evt)}
                  className="cursor-pointer"
                >
                  <circle r={isSelected ? 10 : 6} fill={color} fillOpacity={isSelected ? 0.3 : 0.16} />
                  <circle r={isSelected ? 4.5 : 3} fill={color} stroke="#040a16" strokeWidth={1} />
                </g>
              );
            })}
          </g>
        </svg>
      </div>

      {selected && (
        <div className="px-4 py-2.5 border-t border-[#162642] flex flex-wrap items-center justify-between gap-2 text-xs">
          <div className="flex flex-wrap items-center gap-2 text-slate-300">
            <span className="font-mono text-white font-semibold">{selected.ip}</span>
            <span className="text-slate-500">·</span>
            <span>{selected.geoLabel}</span>
            <span className="text-slate-500">·</span>
            <span className={selected.severity === 'critical' || selected.severity === 'high' ? 'text-amber-300' : 'text-cyan-300'}>
              {selected.vector}
            </span>
          </div>
          <span className="font-mono text-[11px] text-slate-400 truncate max-w-[240px]">
            {selected.endpoint} · {selected.owaspRule}
          </span>
        </div>
      )}
    </div>
  );
}
