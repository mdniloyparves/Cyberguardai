import React, { useId, useMemo, useState } from 'react';
import {
  Area,
  Bar,
  CartesianGrid,
  ComposedChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { TrendingDown, TrendingUp } from 'lucide-react';
import {
  buildDarkWeb30DayTrend,
  type DarkWebScanSummary,
  type DarkWebTrendPoint,
} from '../../shared/darkWeb';

type RangeWindow = 7 | 14 | 30;
type ChartMode = 'combined' | 'credentials' | 'incidents';

interface CustomTooltipProps {
  active?: boolean;
  payload?: Array<{
    dataKey?: string;
    value?: number;
    payload?: DarkWebTrendPoint;
  }>;
}

const PEAK_BADGE_STYLES: Record<DarkWebTrendPoint['severityPeak'], string> = {
  Critical: 'bg-[#EF4444]/15 text-red-300 border-[#EF4444]/40',
  High: 'bg-amber-500/15 text-amber-300 border-amber-500/40',
  Medium: 'bg-[#06B6D4]/15 text-cyan-300 border-[#06B6D4]/40',
  None: 'bg-slate-800 text-slate-400 border-slate-700',
};

function TrendTooltip({ active, payload }: CustomTooltipProps) {
  if (!active || !payload || payload.length === 0) return null;
  const point = payload[0]?.payload;
  if (!point) return null;

  return (
    <div className="bg-[#070B14]/95 border border-slate-700 rounded-lg px-3.5 py-2.5 shadow-xl text-xs space-y-1.5 backdrop-blur-sm min-w-[180px]">
      <div className="flex items-center justify-between gap-3 border-b border-slate-800 pb-1.5">
        <span className="font-mono font-semibold text-white">{point.label}</span>
        {point.severityPeak !== 'None' && (
          <span
            className={`font-mono text-[10px] uppercase px-1.5 py-0.5 rounded border ${PEAK_BADGE_STYLES[point.severityPeak]}`}
          >
            {point.severityPeak}
          </span>
        )}
      </div>
      <div className="space-y-1 font-mono text-[11px]">
        <div className="flex items-center justify-between gap-4">
          <span className="inline-flex items-center gap-1.5 text-slate-300">
            <span className="w-2 h-2 rounded-full bg-[#8B5CF6]" />
            Credential Leaks
          </span>
          <span className="text-white font-semibold tabular-nums">{point.credentialLeaks}</span>
        </div>
        <div className="flex items-center justify-between gap-4">
          <span className="inline-flex items-center gap-1.5 text-slate-300">
            <span className="w-2 h-2 rounded-full bg-[#EF4444]" />
            Breach Events
          </span>
          <span className="text-red-300 font-semibold tabular-nums">{point.breachEvents}</span>
        </div>
        <div className="flex items-center justify-between gap-4">
          <span className="inline-flex items-center gap-1.5 text-slate-300">
            <span className="w-2 h-2 rounded-full bg-[#06B6D4]" />
            API Key Leaks
          </span>
          <span className="text-[#06B6D4] font-semibold tabular-nums">{point.apiKeyLeaks}</span>
        </div>
      </div>
    </div>
  );
}

export function DarkWebTrendsChart({ summary }: { summary: DarkWebScanSummary }) {
  const uid = useId().replace(/:/g, '');
  const credGradId = `dw-cred-grad-${uid}`;
  const apiGradId = `dw-api-grad-${uid}`;

  const [rangeDays, setRangeDays] = useState<RangeWindow>(30);
  const [chartMode, setChartMode] = useState<ChartMode>('combined');
  const [showCreds, setShowCreds] = useState(true);
  const [showEvents, setShowEvents] = useState(true);
  const [showApiKeys, setShowApiKeys] = useState(true);

  const fullSeries = useMemo(() => buildDarkWeb30DayTrend(summary), [summary]);
  const visibleData = useMemo(() => fullSeries.slice(-rangeDays), [fullSeries, rangeDays]);

  const stats = useMemo(() => {
    const totalCreds = visibleData.reduce((acc, p) => acc + p.credentialLeaks, 0);
    const totalEvents = visibleData.reduce((acc, p) => acc + p.breachEvents, 0);
    const totalApi = visibleData.reduce((acc, p) => acc + p.apiKeyLeaks, 0);
    const peakPoint = visibleData.reduce<DarkWebTrendPoint | null>(
      (best, p) => (!best || p.credentialLeaks > best.credentialLeaks ? p : best),
      null,
    );

    const mid = Math.max(1, Math.floor(visibleData.length / 2));
    const prevHalf = visibleData.slice(0, mid).reduce((acc, p) => acc + p.credentialLeaks, 0);
    const currHalf = visibleData.slice(mid).reduce((acc, p) => acc + p.credentialLeaks, 0);
    const deltaPct = prevHalf > 0 ? Math.round(((currHalf - prevHalf) / prevHalf) * 100) : 0;

    return { totalCreds, totalEvents, totalApi, peakPoint, deltaPct };
  }, [visibleData]);

  const renderCreds =
    (chartMode === 'combined' || chartMode === 'credentials') && showCreds;
  const renderEvents =
    (chartMode === 'combined' || chartMode === 'incidents') && showEvents;
  const renderApi = chartMode === 'credentials' && showApiKeys;

  return (
    <div className="bg-[#111827] border border-slate-800 rounded-xl p-5 space-y-4">
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
        <div className="space-y-0.5">
          <div className="flex flex-wrap items-center gap-2">
            <TrendingUp className="w-4 h-4 text-[#8B5CF6]" />
            <h3 className="text-sm font-semibold text-white">
              Breach Trends &amp; Credential Leak Volume ({rangeDays} Days)
            </h3>
            <span className="font-mono text-[11px] px-2 py-0.5 rounded bg-[#070B14] border border-slate-700 text-[#06B6D4]">
              {summary.target}
            </span>
          </div>
          <p className="text-xs text-slate-400">
            Daily credential exposure volume overlaid with indexed dark web breach events.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          {/* View mode switcher */}
          <div
            role="group"
            aria-label="Chart view mode"
            className="inline-flex items-center bg-[#070B14] border border-slate-800 rounded-lg p-0.5"
          >
            {(
              [
                { id: 'combined', label: 'Combined' },
                { id: 'credentials', label: 'Credentials' },
                { id: 'incidents', label: 'Incidents' },
              ] as const
            ).map((opt) => (
              <button
                key={opt.id}
                type="button"
                onClick={() => setChartMode(opt.id)}
                className={`px-2.5 py-1 text-[11px] font-mono rounded-md transition-colors cursor-pointer ${
                  chartMode === opt.id
                    ? 'bg-[#8B5CF6]/20 text-purple-200 border border-[#8B5CF6]/40'
                    : 'text-slate-400 hover:text-slate-200 border border-transparent'
                }`}
              >
                {opt.label}
              </button>
            ))}
          </div>

          {/* Range selector */}
          <div
            role="group"
            aria-label="Time window"
            className="inline-flex items-center bg-[#070B14] border border-slate-800 rounded-lg p-0.5"
          >
            {([7, 14, 30] as const).map((days) => (
              <button
                key={days}
                type="button"
                onClick={() => setRangeDays(days)}
                className={`px-2.5 py-1 text-[11px] font-mono rounded-md transition-colors cursor-pointer ${
                  rangeDays === days
                    ? 'bg-[#06B6D4]/20 text-cyan-200 border border-[#06B6D4]/40'
                    : 'text-slate-400 hover:text-slate-200 border border-transparent'
                }`}
              >
                {days}D
              </button>
            ))}
          </div>
        </div>
      </div>

      {/* Summary metrics strip */}
      <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
        <div className="bg-[#070B14] border border-slate-800 rounded-lg px-3.5 py-2.5 flex items-center justify-between gap-2">
          <div>
            <p className="text-[11px] font-mono text-slate-400">Credential Leaks ({rangeDays}d)</p>
            <p className="text-lg font-semibold font-mono text-white tabular-nums">
              {stats.totalCreds}
            </p>
          </div>
          <span
            className={`inline-flex items-center gap-1 text-[11px] font-mono px-2 py-0.5 rounded border ${
              stats.deltaPct > 0
                ? 'border-[#EF4444]/40 bg-[#EF4444]/10 text-red-300'
                : 'border-emerald-500/35 bg-emerald-500/10 text-emerald-300'
            }`}
          >
            {stats.deltaPct > 0 ? (
              <TrendingUp className="w-3 h-3" />
            ) : (
              <TrendingDown className="w-3 h-3" />
            )}
            {stats.deltaPct > 0 ? `+${stats.deltaPct}%` : `${stats.deltaPct}%`}
          </span>
        </div>

        <div className="bg-[#070B14] border border-slate-800 rounded-lg px-3.5 py-2.5 flex items-center justify-between gap-2">
          <div>
            <p className="text-[11px] font-mono text-slate-400">Breach Incidents</p>
            <p className="text-lg font-semibold font-mono text-[#EF4444] tabular-nums">
              {stats.totalEvents}
            </p>
          </div>
          <span className="text-[11px] font-mono text-slate-400">
            API keys: <span className="text-[#06B6D4]">{stats.totalApi}</span>
          </span>
        </div>

        <div className="bg-[#070B14] border border-slate-800 rounded-lg px-3.5 py-2.5 flex items-center justify-between gap-2">
          <div>
            <p className="text-[11px] font-mono text-slate-400">Peak Exposure Day</p>
            <p className="text-lg font-semibold font-mono text-[#8B5CF6] tabular-nums">
              {stats.peakPoint ? stats.peakPoint.label : '—'}
            </p>
          </div>
          {stats.peakPoint && (
            <span className="text-[11px] font-mono text-slate-300">
              {stats.peakPoint.credentialLeaks} leaks
            </span>
          )}
        </div>
      </div>

      {/* Recharts Composed Time-Series Visualization */}
      <div className="h-[260px] w-full">
        <ResponsiveContainer width="100%" height="100%">
          <ComposedChart data={visibleData} margin={{ top: 8, right: 8, left: -16, bottom: 0 }}>
            <defs>
              <linearGradient id={credGradId} x1="0" y1="0" x2="0" y2="1">
                <stop offset="5%" stopColor="#8B5CF6" stopOpacity={0.48} />
                <stop offset="95%" stopColor="#8B5CF6" stopOpacity={0.02} />
              </linearGradient>
              <linearGradient id={apiGradId} x1="0" y1="0" x2="0" y2="1">
                <stop offset="5%" stopColor="#06B6D4" stopOpacity={0.4} />
                <stop offset="95%" stopColor="#06B6D4" stopOpacity={0.02} />
              </linearGradient>
            </defs>

            <CartesianGrid stroke="#1E293B" strokeDasharray="3 3" vertical={false} />
            <XAxis
              dataKey="label"
              tick={{ fill: '#64748B', fontSize: 10, fontFamily: 'monospace' }}
              tickLine={false}
              axisLine={{ stroke: '#1E293B' }}
              minTickGap={20}
            />
            <YAxis
              yAxisId="left"
              allowDecimals={false}
              tick={{ fill: '#64748B', fontSize: 10, fontFamily: 'monospace' }}
              tickLine={false}
              axisLine={false}
            />
            <YAxis
              yAxisId="right"
              orientation="right"
              allowDecimals={false}
              tick={{ fill: '#64748B', fontSize: 10, fontFamily: 'monospace' }}
              tickLine={false}
              axisLine={false}
              hide={chartMode === 'credentials'}
            />
            <Tooltip content={<TrendTooltip />} cursor={{ stroke: '#334155', strokeDasharray: '4 4' }} />

            {renderEvents && (
              <Bar
                yAxisId={chartMode === 'incidents' ? 'left' : 'right'}
                dataKey="breachEvents"
                name="Breach Events"
                fill="#EF4444"
                fillOpacity={0.72}
                radius={[4, 4, 0, 0]}
                maxBarSize={chartMode === 'incidents' ? 22 : 12}
              />
            )}

            {renderCreds && (
              <Area
                yAxisId="left"
                type="monotone"
                dataKey="credentialLeaks"
                name="Credential Leaks"
                stroke="#8B5CF6"
                strokeWidth={2.2}
                fill={`url(#${credGradId})`}
                activeDot={{ r: 5, fill: '#8B5CF6', stroke: '#070B14', strokeWidth: 2 }}
              />
            )}

            {renderApi && (
              <Area
                yAxisId="left"
                type="monotone"
                dataKey="apiKeyLeaks"
                name="API Key Leaks"
                stroke="#06B6D4"
                strokeWidth={2}
                fill={`url(#${apiGradId})`}
                activeDot={{ r: 4, fill: '#06B6D4', stroke: '#070B14', strokeWidth: 2 }}
              />
            )}
          </ComposedChart>
        </ResponsiveContainer>
      </div>

      {/* Interactive series toggles & caption */}
      <div className="flex flex-wrap items-center justify-between gap-2 pt-2 border-t border-slate-800/80">
        <div className="flex flex-wrap items-center gap-2">
          {(chartMode === 'combined' || chartMode === 'credentials') && (
            <button
              type="button"
              onClick={() => setShowCreds((prev) => !prev)}
              className={`inline-flex items-center gap-1.5 text-[11px] font-mono px-2.5 py-1 rounded border transition-colors cursor-pointer ${
                showCreds
                  ? 'border-[#8B5CF6]/45 bg-[#8B5CF6]/10 text-purple-200'
                  : 'border-slate-800 bg-[#070B14] text-slate-500'
              }`}
            >
              <span className="w-2 h-2 rounded-full bg-[#8B5CF6]" />
              Credential Leaks
            </button>
          )}
          {(chartMode === 'combined' || chartMode === 'incidents') && (
            <button
              type="button"
              onClick={() => setShowEvents((prev) => !prev)}
              className={`inline-flex items-center gap-1.5 text-[11px] font-mono px-2.5 py-1 rounded border transition-colors cursor-pointer ${
                showEvents
                  ? 'border-[#EF4444]/45 bg-[#EF4444]/10 text-red-200'
                  : 'border-slate-800 bg-[#070B14] text-slate-500'
              }`}
            >
              <span className="w-2 h-2 rounded-sm bg-[#EF4444]" />
              Breach Events
            </button>
          )}
          {chartMode === 'credentials' && (
            <button
              type="button"
              onClick={() => setShowApiKeys((prev) => !prev)}
              className={`inline-flex items-center gap-1.5 text-[11px] font-mono px-2.5 py-1 rounded border transition-colors cursor-pointer ${
                showApiKeys
                  ? 'border-[#06B6D4]/45 bg-[#06B6D4]/10 text-cyan-200'
                  : 'border-slate-800 bg-[#070B14] text-slate-500'
              }`}
            >
              <span className="w-2 h-2 rounded-full bg-[#06B6D4]" />
              API Key Leaks
            </button>
          )}
        </div>
        <span className="text-[11px] text-slate-500 font-mono">
          Deterministic trend projection anchored to discovered breach dates
        </span>
      </div>
    </div>
  );
}
