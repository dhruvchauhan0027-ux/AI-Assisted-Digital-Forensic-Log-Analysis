import { Search, X } from 'lucide-react';
import { useMemo, useState } from 'react';
import { AnalysisResult, AnalyzedLogEvent } from '../types/forensics';

interface SimpleEventsProps {
  result: AnalysisResult;
  searchQuery: string;
  onSearchChange: (q: string) => void;
  verdictFilter: 'all' | 'anomaly' | 'review' | 'normal';
  onVerdictChange: (v: 'all' | 'anomaly' | 'review' | 'normal') => void;
  onSelectEvent: (ev: AnalyzedLogEvent) => void;
}

function formatTs(ms: number) {
  return new Date(ms).toISOString().replace('T', ' ').slice(5, 19);
}

export function SimpleEvents({
  result,
  searchQuery,
  onSearchChange,
  verdictFilter,
  onVerdictChange,
  onSelectEvent,
}: SimpleEventsProps) {
  const [limit, setLimit] = useState(50);

  const filtered = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return result.events
      .filter((ev) => {
        if (verdictFilter !== 'all' && ev.verdict !== verdictFilter) return false;
        if (!q) return true;
        return (
          ev.host.toLowerCase().includes(q) ||
          ev.sourceIp.toLowerCase().includes(q) ||
          ev.user.toLowerCase().includes(q) ||
          ev.message.toLowerCase().includes(q) ||
          ev.primaryReason.toLowerCase().includes(q)
        );
      })
      .sort((a, b) => b.anomalyScore - a.anomalyScore);
  }, [result.events, searchQuery, verdictFilter]);

  const rows = filtered.slice(0, limit);

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight text-zinc-900">All log events</h1>
        <p className="mt-1 text-sm text-zinc-600">
          Sorted from most unusual to most normal. Click any line to inspect the raw log entry.
        </p>
      </div>

      <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div className="inline-flex items-center gap-1 rounded-md bg-zinc-200/70 p-1">
          {([
            { id: 'all', label: `All (${result.summary.totalEvents})` },
            { id: 'anomaly', label: `Unusual (${result.summary.anomalyCount})` },
            { id: 'review', label: `Borderline (${result.summary.reviewCount})` },
            { id: 'normal', label: `Normal (${result.summary.normalCount})` },
          ] as const).map((tab) => (
            <button
              key={tab.id}
              onClick={() => onVerdictChange(tab.id)}
              className={`rounded px-2.5 py-1.5 text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                verdictFilter === tab.id ? 'bg-white text-zinc-900 shadow-xs' : 'text-zinc-600 hover:text-zinc-900'
              }`}
            >
              {tab.label}
            </button>
          ))}
        </div>

        <div className="relative w-full sm:w-64">
          <Search className="pointer-events-none absolute top-1/2 left-2.5 h-3.5 w-3.5 -translate-y-1/2 text-zinc-400" />
          <input
            type="text"
            value={searchQuery}
            onChange={(e) => onSearchChange(e.target.value)}
            placeholder="Filter by IP, user, host..."
            className="w-full rounded-md border border-zinc-300 bg-white py-1.5 pr-8 pl-8 text-xs text-zinc-900 placeholder:text-zinc-400 focus:border-zinc-700 focus:outline-none"
          />
          {searchQuery && (
            <button
              onClick={() => onSearchChange('')}
              aria-label="Clear search"
              className="absolute top-1/2 right-2 -translate-y-1/2 text-zinc-400 hover:text-zinc-700"
            >
              <X className="h-3.5 w-3.5" />
            </button>
          )}
        </div>
      </div>

      <div className="overflow-hidden rounded-lg border border-zinc-200 bg-white">
        <div className="overflow-x-auto">
          <table className="w-full border-collapse text-left text-xs">
            <thead>
              <tr className="border-b border-zinc-200 bg-zinc-50 text-[11px] font-medium text-zinc-500">
                <th className="px-4 py-2.5 whitespace-nowrap">Time (UTC)</th>
                <th className="px-3 py-2.5 whitespace-nowrap">IP / User</th>
                <th className="px-3 py-2.5">What happened</th>
                <th className="px-3 py-2.5 text-right whitespace-nowrap">Score</th>
                <th className="px-4 py-2.5 text-right whitespace-nowrap">Label</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-zinc-100">
              {rows.length === 0 ? (
                <tr>
                  <td colSpan={5} className="px-4 py-10 text-center text-sm text-zinc-500">
                    Nothing matched your search.
                    <button
                      onClick={() => {
                        onSearchChange('');
                        onVerdictChange('all');
                      }}
                      className="ml-2 font-medium text-zinc-900 underline"
                    >
                      Clear filters
                    </button>
                  </td>
                </tr>
              ) : (
                rows.map((ev) => (
                  <tr
                    key={ev.id}
                    onClick={() => onSelectEvent(ev)}
                    className={`cursor-pointer transition-colors hover:bg-zinc-50 ${
                      ev.verdict === 'anomaly' ? 'bg-red-50/35' : ''
                    }`}
                  >
                    <td className="px-4 py-2.5 font-mono text-zinc-600 tabular-nums whitespace-nowrap">
                      {formatTs(ev.epochMs)}
                    </td>
                    <td className="px-3 py-2.5 font-mono whitespace-nowrap">
                      <span className="text-zinc-900">{ev.sourceIp}</span>
                      <span className="mx-1 text-zinc-300">·</span>
                      <span className="text-zinc-600">{ev.user}</span>
                    </td>
                    <td className="px-3 py-2.5 max-w-md">
                      <p className="truncate text-zinc-800">{ev.verdict === 'normal' ? ev.message : ev.primaryReason}</p>
                    </td>
                    <td className="px-3 py-2.5 text-right font-mono font-semibold text-zinc-900 tabular-nums whitespace-nowrap">
                      {ev.anomalyScore.toFixed(2)}
                    </td>
                    <td className="px-4 py-2.5 text-right whitespace-nowrap">
                      <span
                        className={
                          ev.verdict === 'anomaly'
                            ? 'font-semibold text-red-700'
                            : ev.verdict === 'review'
                              ? 'font-medium text-amber-700'
                              : 'text-zinc-500'
                        }
                      >
                        {ev.verdict === 'anomaly' ? 'Unusual' : ev.verdict === 'review' ? 'Borderline' : 'Normal'}
                      </span>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>

        {filtered.length > rows.length && (
          <div className="border-t border-zinc-100 py-3 text-center">
            <button
              onClick={() => setLimit((n) => n + 50)}
              className="text-xs font-medium text-zinc-700 underline decoration-zinc-300 underline-offset-4 hover:text-zinc-900"
            >
              Show 50 more ({filtered.length - rows.length} left)
            </button>
          </div>
        )}
      </div>
    </div>
  );
}
