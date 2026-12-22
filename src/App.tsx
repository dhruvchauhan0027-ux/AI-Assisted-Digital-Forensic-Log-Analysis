import { Upload } from 'lucide-react';
import { useMemo, useState } from 'react';
import { EventDetailDrawer } from './components/EventDetailDrawer';
import { SimpleEvents } from './components/SimpleEvents';
import { SimpleOverview } from './components/SimpleOverview';
import { SimplePython } from './components/SimplePython';
import { UploadModal } from './components/UploadModal';
import { PRESET_DATASETS } from './data/datasets';
import { runIsolationForestAnalysis } from './lib/isolationForest';
import { exportAnalyzedCsv, triggerFileDownload } from './lib/pythonGenerator';
import {
  AnalyzedLogEvent,
  DatasetId,
  ForensicDataset,
  IsolationForestConfig,
  RawLogEvent,
} from './types/forensics';

type TabId = 'analyze' | 'events' | 'python';

const DEFAULT_CONFIG: IsolationForestConfig = {
  nEstimators: 100,
  maxSamples: 128,
  contamination: 0.1,
  randomSeed: 42,
  enabledFeatures: [
    'hourOfDay',
    'isOffHours',
    'failureRate5m',
    'eventsPerMin',
    'ipRarity',
    'userRarity',
    'severityWeight',
    'eventBurstCount',
  ],
};

export default function App() {
  const [tab, setTab] = useState<TabId>('analyze');
  const [datasetId, setDatasetId] = useState<DatasetId>('loghub-openssh');
  const [customDataset, setCustomDataset] = useState<ForensicDataset | null>(null);
  const [config, setConfig] = useState<IsolationForestConfig>(DEFAULT_CONFIG);
  const [selectedEvent, setSelectedEvent] = useState<AnalyzedLogEvent | null>(null);
  const [searchQuery, setSearchQuery] = useState('');
  const [verdictFilter, setVerdictFilter] = useState<'all' | 'anomaly' | 'review' | 'normal'>('all');
  const [uploadOpen, setUploadOpen] = useState(false);

  const allDatasets = useMemo(
    () => (customDataset ? [...PRESET_DATASETS, customDataset] : PRESET_DATASETS),
    [customDataset],
  );

  const activeDataset = useMemo(
    () => allDatasets.find((d) => d.id === datasetId) ?? PRESET_DATASETS[0],
    [allDatasets, datasetId],
  );

  const analysis = useMemo(
    () => runIsolationForestAnalysis(activeDataset.events, config),
    [activeDataset, config],
  );

  const handleSeeAllEvents = (query = '', verdict: 'all' | 'anomaly' | 'review' | 'normal' = 'all') => {
    setSearchQuery(query);
    setVerdictFilter(verdict);
    setSelectedEvent(null);
    setTab('events');
  };

  const handleDatasetLoaded = (filename: string, events: RawLogEvent[]) => {
    const custom: ForensicDataset = {
      id: 'custom',
      name: filename,
      shortName: filename.length > 22 ? `${filename.slice(0, 19)}…` : filename,
      sourceLabel: 'Uploaded log file',
      sourceUrl: 'https://github.com/logpai/loghub',
      description: `Loaded ${events.length} entries from ${filename}.`,
      scenarioNotes: 'Parsed locally in the browser.',
      events,
    };
    setCustomDataset(custom);
    setDatasetId('custom');
    setSearchQuery('');
    setVerdictFilter('all');
    setTab('analyze');
  };

  const handleExportCsv = () => {
    const csv = exportAnalyzedCsv(analysis.events);
    triggerFileDownload(csv, `${activeDataset.id}_scored.csv`, 'text/csv;charset=utf-8');
  };

  return (
    <div className="min-h-screen bg-[#fafafa] text-zinc-900 flex flex-col">
      {/* Simple 3-zone top bar */}
      <header className="sticky top-0 z-20 border-b border-zinc-200 bg-white/95 backdrop-blur-xs">
        <div className="mx-auto flex h-14 max-w-5xl items-center justify-between gap-6 px-4 sm:px-6">
          <button
            onClick={() => setTab('analyze')}
            className="font-display text-base font-bold tracking-tight text-zinc-900 whitespace-nowrap shrink-0"
          >
            LogForensics
          </button>

          <nav className="flex items-center gap-5 sm:gap-7 text-sm" aria-label="Main navigation">
            {([
              { id: 'analyze', label: 'Analyze' },
              { id: 'events', label: 'Events' },
              { id: 'python', label: 'Python Code' },
            ] as const).map((item) => (
              <button
                key={item.id}
                onClick={() => setTab(item.id)}
                className={`py-1 transition-colors whitespace-nowrap shrink-0 ${
                  tab === item.id
                    ? 'font-semibold text-zinc-900 underline decoration-zinc-900 decoration-2 underline-offset-[18px]'
                    : 'text-zinc-500 hover:text-zinc-900'
                }`}
              >
                {item.label}
              </button>
            ))}
          </nav>

          <button
            onClick={() => setUploadOpen(true)}
            className="inline-flex items-center gap-1.5 rounded-md bg-zinc-900 px-3 py-1.5 text-xs font-medium text-white transition-colors hover:bg-zinc-800 whitespace-nowrap shrink-0"
          >
            <Upload className="h-3.5 w-3.5" />
            Upload log
          </button>
        </div>
      </header>

      {/* Main centered workspace */}
      <main className="mx-auto w-full max-w-5xl flex-1 px-4 py-8 sm:px-6 sm:py-10">
        {tab === 'analyze' && (
          <SimpleOverview
            datasets={allDatasets}
            activeDataset={activeDataset}
            onSelectDataset={(id) => {
              setDatasetId(id);
              setSearchQuery('');
              setVerdictFilter('all');
            }}
            config={config}
            onChangeConfig={setConfig}
            onResetConfig={() => setConfig(DEFAULT_CONFIG)}
            result={analysis}
            onSelectEvent={setSelectedEvent}
            onSeeAllEvents={handleSeeAllEvents}
            onExportCsv={handleExportCsv}
          />
        )}

        {tab === 'events' && (
          <SimpleEvents
            result={analysis}
            searchQuery={searchQuery}
            onSearchChange={setSearchQuery}
            verdictFilter={verdictFilter}
            onVerdictChange={setVerdictFilter}
            onSelectEvent={setSelectedEvent}
          />
        )}

        {tab === 'python' && (
          <SimplePython
            dataset={activeDataset}
            config={config}
            result={analysis}
          />
        )}
      </main>

      <footer className="border-t border-zinc-200 px-4 py-5 sm:px-6">
        <div className="mx-auto flex max-w-5xl flex-col gap-1 text-xs text-zinc-500 sm:flex-row sm:items-center sm:justify-between">
          <span>Runs locally in your browser using Isolation Forest</span>
          <span>Sample formats from LogHub &amp; LANL open datasets</span>
        </div>
      </footer>

      <EventDetailDrawer
        event={selectedEvent}
        thresholdScore={analysis.summary.thresholdScore}
        expectedC={analysis.summary.expectedPathLengthC}
        onClose={() => setSelectedEvent(null)}
        onFilterByValue={(val) => handleSeeAllEvents(val, 'all')}
      />

      <UploadModal
        open={uploadOpen}
        onClose={() => setUploadOpen(false)}
        onLoaded={handleDatasetLoaded}
      />
    </div>
  );
}
