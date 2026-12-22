import { X } from 'lucide-react';
import { AnalyzedLogEvent } from '../types/forensics';

interface EventDetailDrawerProps {
  event: AnalyzedLogEvent | null;
  thresholdScore: number;
  expectedC: number;
  onClose: () => void;
  onFilterByValue: (value: string) => void;
}

export function EventDetailDrawer({
  event,
  thresholdScore,
  onClose,
  onFilterByValue,
}: EventDetailDrawerProps) {
  if (!event) return null;

  const dt = new Date(event.epochMs);
  const verdictClass =
    event.verdict === 'anomaly'
      ? 'text-red-700'
      : event.verdict === 'review'
        ? 'text-amber-700'
        : 'text-zinc-600';

  const verdictLabel =
    event.verdict === 'anomaly' ? 'Unusual' : event.verdict === 'review' ? 'Borderline' : 'Normal';

  return (
    <div className="fixed inset-0 z-50 flex justify-end bg-zinc-900/25" onClick={onClose}>
      <aside
        className="flex h-full w-full max-w-md flex-col border-l border-zinc-200 bg-white shadow-lg"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-start justify-between border-b border-zinc-200 px-6 py-4">
          <div>
            <p className="text-xs text-zinc-500">
              <span className={`font-semibold ${verdictClass}`}>{verdictLabel}</span>
              <span className="mx-1.5 text-zinc-300">·</span>
              <span className="font-mono tabular-nums">Score {event.anomalyScore.toFixed(2)}</span>
              <span className="mx-1.5 text-zinc-300">·</span>
              <span className="font-mono tabular-nums">Rank #{event.rank}</span>
            </p>
            <h2 className="mt-1 text-base font-semibold text-zinc-900">Event details</h2>
          </div>
          <button
            onClick={onClose}
            aria-label="Close event details"
            className="rounded-md p-1.5 text-zinc-500 transition-colors hover:bg-zinc-100 hover:text-zinc-900"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="flex-1 overflow-y-auto px-6 py-5 space-y-6">
          {/* Plain-English takeaway */}
          <div>
            <h3 className="text-xs font-semibold text-zinc-900">Why this stood out</h3>
            <p className="mt-1.5 text-sm leading-relaxed text-zinc-700">{event.primaryReason}</p>
            <p className="mt-1.5 text-xs text-zinc-500 tabular-nums">
              Isolation Forest flagged scores above {thresholdScore.toFixed(2)}. This entry took an average of{' '}
              {event.avgPathLength.toFixed(1)} splits to separate from the rest of the log.
            </p>
          </div>

          {/* Key facts */}
          <dl className="divide-y divide-zinc-100 border-t border-b border-zinc-200 text-xs">
            <div className="flex items-center justify-between py-2.5">
              <dt className="text-zinc-500">Time (UTC)</dt>
              <dd className="font-mono text-zinc-900 tabular-nums">
                {dt.toISOString().replace('T', ' ').slice(0, 19)}
              </dd>
            </div>
            <div className="flex items-center justify-between py-2.5">
              <dt className="text-zinc-500">Computer / Host</dt>
              <dd>
                <button
                  onClick={() => onFilterByValue(event.host)}
                  className="font-mono text-zinc-900 underline decoration-zinc-300 underline-offset-2 hover:decoration-zinc-700"
                >
                  {event.host}
                </button>
              </dd>
            </div>
            <div className="flex items-center justify-between py-2.5">
              <dt className="text-zinc-500">Source IP</dt>
              <dd>
                <button
                  onClick={() => onFilterByValue(event.sourceIp)}
                  className="font-mono text-zinc-900 underline decoration-zinc-300 underline-offset-2 hover:decoration-zinc-700"
                >
                  {event.sourceIp}
                </button>
              </dd>
            </div>
            <div className="flex items-center justify-between py-2.5">
              <dt className="text-zinc-500">Account</dt>
              <dd>
                <button
                  onClick={() => onFilterByValue(event.user)}
                  className="font-mono text-zinc-900 underline decoration-zinc-300 underline-offset-2 hover:decoration-zinc-700"
                >
                  {event.user}
                </button>
              </dd>
            </div>
            <div className="flex items-center justify-between py-2.5">
              <dt className="text-zinc-500">Failed logins (5 min)</dt>
              <dd className="font-mono text-zinc-900 tabular-nums">{event.features.failureRate5m}</dd>
            </div>
            <div className="flex items-center justify-between py-2.5">
              <dt className="text-zinc-500">Speed</dt>
              <dd className="font-mono text-zinc-900 tabular-nums">{event.features.eventsPerMin} events/min</dd>
            </div>
          </dl>

          {/* Simple comparison bars */}
          <div>
            <h3 className="text-xs font-semibold text-zinc-900">Compared to typical logs</h3>
            <div className="mt-3 space-y-2.5">
              {event.contributions.slice(0, 5).map((c) => {
                const strength = Math.min(100, Math.max(8, (Math.abs(c.zScore) / 3.5) * 100));
                const barColor =
                  Math.abs(c.zScore) >= 2
                    ? 'bg-red-600'
                    : Math.abs(c.zScore) >= 1
                      ? 'bg-amber-500'
                      : 'bg-zinc-300';
                return (
                  <div key={c.key} className="space-y-1">
                    <div className="flex items-center justify-between text-xs">
                      <span className="text-zinc-700">{c.label}</span>
                      <span className="font-mono text-zinc-600 tabular-nums">
                        {c.value.toFixed(1)} <span className="text-zinc-400">vs avg {c.mean.toFixed(1)}</span>
                      </span>
                    </div>
                    <div className="h-1.5 w-full overflow-hidden rounded-full bg-zinc-100">
                      <div className={`h-full rounded-full ${barColor}`} style={{ width: `${strength}%` }} />
                    </div>
                  </div>
                );
              })}
            </div>
          </div>

          {/* Original log line */}
          <div>
            <h3 className="text-xs font-semibold text-zinc-900">Original log line</h3>
            <pre className="mt-2 overflow-x-auto rounded-md border border-zinc-200 bg-zinc-50 p-3 font-mono text-[11px] leading-relaxed text-zinc-800 whitespace-pre-wrap break-all">
              {event.rawLine}
            </pre>
          </div>
        </div>
      </aside>
    </div>
  );
}
