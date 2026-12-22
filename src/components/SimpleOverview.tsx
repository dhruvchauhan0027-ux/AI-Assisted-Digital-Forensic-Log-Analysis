import { ChevronDown, ChevronRight, Download, RotateCcw } from 'lucide-react';
import { useState } from 'react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  ReferenceLine,
  ResponsiveContainer,
  Scatter,
  ScatterChart,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import {
  AnalysisResult,
  AnalyzedLogEvent,
  FEATURE_CATALOG,
  FeatureKey,
  ForensicDataset,
  IsolationForestConfig,
} from '../types/forensics';

interface SimpleOverviewProps {
  datasets: ForensicDataset[];
  activeDataset: ForensicDataset;
  onSelectDataset: (id: ForensicDataset['id']) => void;
  config: IsolationForestConfig;
  onChangeConfig: (next: IsolationForestConfig) => void;
  onResetConfig: () => void;
  result: AnalysisResult;
  onSelectEvent: (ev: AnalyzedLogEvent) => void;
  onSeeAllEvents: (query?: string, verdict?: 'all' | 'anomaly' | 'review' | 'normal') => void;
  onExportCsv: () => void;
}

function formatTimeShort(ms: number) {
  const d = new Date(ms);
  return `${d.getUTCMonth() + 1}/${d.getUTCDate()} ${String(d.getUTCHours()).padStart(2, '0')}:${String(d.getUTCMinutes()).padStart(2, '0')}`;
}

function formatSensitivity(contamination: number) {
  if (contamination <= 0.05) return 'Strict';
  if (contamination <= 0.11) return 'Balanced';
  return 'Sensitive';
}

export function SimpleOverview({
  datasets,
  activeDataset,
  onSelectDataset,
  config,
  onChangeConfig,
  onResetConfig,
  result,
  onSelectEvent,
  onSeeAllEvents,
  onExportCsv,
}: SimpleOverviewProps) {
  const [showAdvanced, setShowAdvanced] = useState(false);

  const { summary, hourlyProfile, topEntities } = result;
  const normalPoints = result.events.filter((e) => e.verdict === 'normal');
  const reviewPoints = result.events.filter((e) => e.verdict === 'review');
  const anomalyPoints = result.events.filter((e) => e.verdict === 'anomaly');

  const topFindings = [...result.events]
    .sort((a, b) => b.anomalyScore - a.anomalyScore)
    .slice(0, 7);

  const toggleFeature = (key: FeatureKey) => {
    const exists = config.enabledFeatures.includes(key);
    if (exists && config.enabledFeatures.length <= 2) return;
    const nextFeatures = exists
      ? config.enabledFeatures.filter((k) => k !== key)
      : [...config.enabledFeatures, key];
    onChangeConfig({ ...config, enabledFeatures: nextFeatures });
  };

  return (
    <div className="space-y-8">
      {/* Simple human intro */}
      <div>
        <h1 className="headline-balance text-2xl font-semibold tracking-tight text-zinc-900 sm:text-3xl">
          Find unusual activity in system logs
        </h1>
        <p className="mt-2 max-w-2xl text-sm leading-relaxed text-zinc-600">
          Pick a sample open-source log or upload your own file. The tool runs Isolation Forest right in your browser to highlight late-night logins, repeated failures, and sudden spikes.
        </p>
      </div>

      {/* Compact single-row control bar */}
      <div className="flex flex-col gap-4 border-t border-b border-zinc-200 py-4 md:flex-row md:items-center md:justify-between">
        <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:gap-6">
          <div className="flex items-center gap-2.5">
            <label htmlFor="dataset-select" className="text-xs font-medium text-zinc-600 whitespace-nowrap">
              Dataset
            </label>
            <select
              id="dataset-select"
              value={activeDataset.id}
              onChange={(e) => onSelectDataset(e.target.value as ForensicDataset['id'])}
              className="rounded-md border border-zinc-300 bg-white px-3 py-1.5 text-sm text-zinc-900 focus:border-zinc-700 focus:outline-none"
            >
              {datasets.map((ds) => (
                <option key={ds.id} value={ds.id}>
                  {ds.shortName} ({ds.events.length} lines)
                </option>
              ))}
            </select>
          </div>

          <div className="flex items-center gap-3">
            <label htmlFor="sensitivity-range" className="text-xs font-medium text-zinc-600 whitespace-nowrap">
              Sensitivity
            </label>
            <input
              id="sensitivity-range"
              type="range"
              min={0.03}
              max={0.22}
              step={0.01}
              value={config.contamination}
              onChange={(e) => onChangeConfig({ ...config, contamination: Number(e.target.value) })}
              className="w-28 accent-zinc-900"
            />
            <span className="text-xs font-medium text-zinc-800 whitespace-nowrap tabular-nums">
              {formatSensitivity(config.contamination)} ({Math.round(config.contamination * 100)}%)
            </span>
          </div>
        </div>

        <button
          onClick={onExportCsv}
          className="inline-flex items-center gap-1.5 self-start text-xs font-medium text-zinc-700 underline decoration-zinc-300 underline-offset-4 hover:text-zinc-900 hover:decoration-zinc-700 md:self-auto whitespace-nowrap shrink-0"
        >
          <Download className="h-3.5 w-3.5" />
          Download CSV
        </button>
      </div>

      {/* Plain-English summary stats (no boxy icon cards) */}
      <div className="grid grid-cols-2 gap-x-8 gap-y-5 sm:grid-cols-4">
        <div>
          <p className="text-xs text-zinc-500">Log entries</p>
          <p className="mt-1 font-mono text-2xl font-semibold text-zinc-900 tabular-nums">
            {summary.totalEvents.toLocaleString()}
          </p>
          <p className="mt-0.5 text-xs text-zinc-500 tabular-nums">
            {summary.uniqueIps} IPs · {summary.uniqueUsers} users
          </p>
        </div>
        <button onClick={() => onSeeAllEvents('', 'anomaly')} className="text-left group">
          <p className="text-xs text-zinc-500">Flagged unusual</p>
          <p className="mt-1 font-mono text-2xl font-semibold text-red-700 tabular-nums group-hover:underline">
            {summary.anomalyCount}
          </p>
          <p className="mt-0.5 text-xs text-zinc-500 tabular-nums">
            {summary.reviewCount} borderline
          </p>
        </button>
        <div>
          <p className="text-xs text-zinc-500">Late-night flags</p>
          <p className="mt-1 font-mono text-2xl font-semibold text-zinc-900 tabular-nums">
            {summary.offHoursAnomalies}
          </p>
          <p className="mt-0.5 text-xs text-zinc-500">Outside 07:00–21:00</p>
        </div>
        <div>
          <p className="text-xs text-zinc-500">Failure bursts</p>
          <p className="mt-1 font-mono text-2xl font-semibold text-zinc-900 tabular-nums">
            {summary.failureBurstAnomalies}
          </p>
          <p className="mt-0.5 text-xs text-zinc-500 tabular-nums">
            {summary.privilegeAnomalies} admin actions
          </p>
        </div>
      </div>

      {/* Main Event Timeline chart */}
      <section className="rounded-lg border border-zinc-200 bg-white p-5 sm:p-6">
        <div className="flex flex-col gap-2 sm:flex-row sm:items-baseline sm:justify-between">
          <div>
            <h2 className="text-base font-semibold text-zinc-900">Event timeline</h2>
            <p className="mt-0.5 text-xs text-zinc-500">
              Higher dots look more unusual. Click any dot to see what happened.
            </p>
          </div>
          <div className="flex items-center gap-4 text-xs text-zinc-600 whitespace-nowrap shrink-0">
            <span className="inline-flex items-center gap-1.5">
              <span className="h-2 w-2 rounded-full bg-red-600" />
              Unusual
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="h-2 w-2 rounded-full bg-amber-500" />
              Borderline
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="h-2 w-2 rounded-full bg-zinc-400" />
              Normal
            </span>
          </div>
        </div>

        <div className="mt-5 h-[290px] w-full">
          <ResponsiveContainer width="100%" height="100%">
            <ScatterChart margin={{ top: 10, right: 16, bottom: 8, left: -8 }}>
              <CartesianGrid strokeDasharray="3 3" stroke="#e4e4e7" vertical={false} />
              <XAxis
                type="number"
                dataKey="epochMs"
                domain={['dataMin', 'dataMax']}
                tickFormatter={formatTimeShort}
                tick={{ fontSize: 11, fill: '#71717a', fontFamily: 'IBM Plex Mono' }}
                stroke="#d4d4d8"
                minTickGap={48}
              />
              <YAxis
                type="number"
                dataKey="anomalyScore"
                domain={[0.3, 0.92]}
                tick={{ fontSize: 11, fill: '#71717a', fontFamily: 'IBM Plex Mono' }}
                stroke="#d4d4d8"
                width={42}
              />
              <ReferenceLine
                y={summary.thresholdScore}
                stroke="#b91c1c"
                strokeDasharray="4 4"
                label={{
                  value: `cutoff ${summary.thresholdScore.toFixed(2)}`,
                  position: 'insideTopRight',
                  fill: '#b91c1c',
                  fontSize: 11,
                  fontFamily: 'IBM Plex Mono',
                }}
              />
              <Tooltip
                cursor={{ strokeDasharray: '3 3', stroke: '#a1a1aa' }}
                content={({ active, payload }) => {
                  if (!active || !payload?.length) return null;
                  const ev = payload[0].payload as AnalyzedLogEvent;
                  return (
                    <div className="max-w-xs rounded-md border border-zinc-200 bg-white p-3 text-xs shadow-sm">
                      <p className="font-mono text-[11px] text-zinc-500">
                        {formatTimeShort(ev.epochMs)} UTC · score {ev.anomalyScore.toFixed(2)}
                      </p>
                      <p className="mt-1 font-medium text-zinc-900">{ev.primaryReason}</p>
                      <p className="mt-1 font-mono text-[11px] text-zinc-600">
                        {ev.user} · {ev.sourceIp}
                      </p>
                    </div>
                  );
                }}
              />
              <Scatter
                data={normalPoints}
                fill="#a1a1aa"
                fillOpacity={0.55}
                onClick={(n) => n?.payload && onSelectEvent(n.payload as AnalyzedLogEvent)}
                className="cursor-pointer"
              />
              <Scatter
                data={reviewPoints}
                fill="#d97706"
                fillOpacity={0.85}
                onClick={(n) => n?.payload && onSelectEvent(n.payload as AnalyzedLogEvent)}
                className="cursor-pointer"
              />
              <Scatter
                data={anomalyPoints}
                fill="#dc2626"
                fillOpacity={0.95}
                onClick={(n) => n?.payload && onSelectEvent(n.payload as AnalyzedLogEvent)}
                className="cursor-pointer"
              />
            </ScatterChart>
          </ResponsiveContainer>
        </div>
      </section>

      {/* Two clean sections side by side on desktop */}
      <div className="grid grid-cols-1 gap-8 lg:grid-cols-12">
        {/* Top suspicious events as a plain readable list */}
        <section className="lg:col-span-7">
          <div className="flex items-baseline justify-between border-b border-zinc-200 pb-2.5">
            <h2 className="text-base font-semibold text-zinc-900">What looked most unusual</h2>
            <button
              onClick={() => onSeeAllEvents('', 'all')}
              className="text-xs font-medium text-zinc-600 underline decoration-zinc-300 underline-offset-4 hover:text-zinc-900 whitespace-nowrap shrink-0"
            >
              See all {summary.totalEvents}
            </button>
          </div>
          <div className="divide-y divide-zinc-200">
            {topFindings.map((ev) => (
              <button
                key={ev.id}
                onClick={() => onSelectEvent(ev)}
                className="flex w-full items-start justify-between gap-4 py-3 text-left transition-colors hover:bg-zinc-100/70 px-2 -mx-2 rounded"
              >
                <div className="min-w-0">
                  <p className="text-sm font-medium text-zinc-900 truncate">{ev.primaryReason}</p>
                  <p className="mt-0.5 font-mono text-xs text-zinc-500 truncate">
                    {formatTimeShort(ev.epochMs)} · {ev.sourceIp} · {ev.user} · {ev.host}
                  </p>
                </div>
                <div className="text-right shrink-0">
                  <span
                    className={`font-mono text-xs font-semibold tabular-nums ${
                      ev.verdict === 'anomaly'
                        ? 'text-red-700'
                        : ev.verdict === 'review'
                          ? 'text-amber-700'
                          : 'text-zinc-500'
                    }`}
                  >
                    {ev.anomalyScore.toFixed(2)}
                  </span>
                </div>
              </button>
            ))}
          </div>
        </section>

        {/* Simple hourly chart + top IPs */}
        <section className="space-y-6 lg:col-span-5">
          <div>
            <div className="border-b border-zinc-200 pb-2.5">
              <h2 className="text-base font-semibold text-zinc-900">By hour of day (UTC)</h2>
            </div>
            <div className="mt-4 h-[190px] w-full">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={hourlyProfile} margin={{ top: 4, right: 4, bottom: 0, left: -22 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#e4e4e7" vertical={false} />
                  <XAxis
                    dataKey="hour"
                    tick={{ fontSize: 10, fill: '#71717a', fontFamily: 'IBM Plex Mono' }}
                    interval={2}
                    stroke="#d4d4d8"
                  />
                  <YAxis
                    tick={{ fontSize: 10, fill: '#71717a', fontFamily: 'IBM Plex Mono' }}
                    stroke="#d4d4d8"
                  />
                  <Tooltip contentStyle={{ borderRadius: 6, border: '1px solid #e4e4e7', fontSize: 12 }} />
                  <Bar dataKey="normal" stackId="a" fill="#d4d4d8" name="Normal" />
                  <Bar dataKey="review" stackId="a" fill="#d97706" name="Borderline" />
                  <Bar dataKey="anomaly" stackId="a" fill="#dc2626" name="Unusual" radius={[2, 2, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          </div>

          {topEntities.length > 0 && (
            <div>
              <h3 className="text-xs font-semibold text-zinc-900">Sources flagged most often</h3>
              <div className="mt-2 divide-y divide-zinc-100 border-t border-zinc-200">
                {topEntities.slice(0, 4).map((ent) => (
                  <button
                    key={`${ent.kind}-${ent.label}`}
                    onClick={() => onSeeAllEvents(ent.label, 'anomaly')}
                    className="flex w-full items-center justify-between py-2 text-left text-xs hover:text-zinc-900"
                  >
                    <span className="font-mono text-zinc-800">{ent.label}</span>
                    <span className="font-mono text-red-700 tabular-nums">{ent.anomalies} flagged</span>
                  </button>
                ))}
              </div>
            </div>
          )}
        </section>
      </div>

      {/* Collapsible Advanced Settings (keeps default page simple!) */}
      <div className="border-t border-zinc-200 pt-5">
        <button
          onClick={() => setShowAdvanced((s) => !s)}
          className="inline-flex items-center gap-1.5 text-xs font-medium text-zinc-600 hover:text-zinc-900"
        >
          {showAdvanced ? <ChevronDown className="h-3.5 w-3.5" /> : <ChevronRight className="h-3.5 w-3.5" />}
          Advanced Isolation Forest settings
        </button>

        {showAdvanced && (
          <div className="mt-4 rounded-lg border border-zinc-200 bg-white p-5 space-y-5">
            <div className="grid grid-cols-1 gap-6 sm:grid-cols-3">
              <div>
                <div className="flex justify-between text-xs">
                  <label htmlFor="trees" className="font-medium text-zinc-700">Trees</label>
                  <span className="font-mono tabular-nums text-zinc-900">{config.nEstimators}</span>
                </div>
                <input
                  id="trees"
                  type="range"
                  min={25}
                  max={250}
                  step={25}
                  value={config.nEstimators}
                  onChange={(e) => onChangeConfig({ ...config, nEstimators: Number(e.target.value) })}
                  className="mt-2 w-full accent-zinc-900"
                />
              </div>

              <div>
                <div className="flex justify-between text-xs">
                  <label htmlFor="samples" className="font-medium text-zinc-700">Sample size</label>
                  <span className="font-mono tabular-nums text-zinc-900">{config.maxSamples}</span>
                </div>
                <input
                  id="samples"
                  type="range"
                  min={32}
                  max={256}
                  step={32}
                  value={config.maxSamples}
                  onChange={(e) => onChangeConfig({ ...config, maxSamples: Number(e.target.value) })}
                  className="mt-2 w-full accent-zinc-900"
                />
              </div>

              <div className="flex items-end justify-between gap-3">
                <div>
                  <label htmlFor="seed" className="block text-xs font-medium text-zinc-700">Random seed</label>
                  <input
                    id="seed"
                    type="number"
                    min={1}
                    max={99999}
                    value={config.randomSeed}
                    onChange={(e) =>
                      onChangeConfig({ ...config, randomSeed: Math.max(1, Number(e.target.value) || 42) })
                    }
                    className="mt-1.5 w-24 rounded-md border border-zinc-300 px-2.5 py-1 font-mono text-xs tabular-nums"
                  />
                </div>
                <button
                  onClick={onResetConfig}
                  className="inline-flex items-center gap-1 rounded-md border border-zinc-200 px-2.5 py-1.5 text-xs text-zinc-700 hover:bg-zinc-50 whitespace-nowrap"
                >
                  <RotateCcw className="h-3 w-3" />
                  Reset
                </button>
              </div>
            </div>

            <div className="border-t border-zinc-100 pt-4">
              <p className="text-xs font-medium text-zinc-700">Signals used to score each event</p>
              <div className="mt-2.5 grid grid-cols-1 gap-2 sm:grid-cols-2 md:grid-cols-4">
                {FEATURE_CATALOG.map((f) => {
                  const active = config.enabledFeatures.includes(f.key);
                  return (
                    <label
                      key={f.key}
                      className="flex cursor-pointer items-center gap-2 rounded py-1 text-xs text-zinc-700"
                    >
                      <input
                        type="checkbox"
                        checked={active}
                        onChange={() => toggleFeature(f.key)}
                        className="h-3.5 w-3.5 accent-zinc-900"
                      />
                      <span className="truncate">{f.label}</span>
                    </label>
                  );
                })}
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
