import { Check, Copy, Download, ExternalLink } from 'lucide-react';
import { useState } from 'react';
import { OPEN_SOURCE_DIRECTORY } from '../data/datasets';
import { exportAnalyzedCsv, generatePythonScript, triggerFileDownload } from '../lib/pythonGenerator';
import { AnalysisResult, ForensicDataset, IsolationForestConfig } from '../types/forensics';

interface SimplePythonProps {
  dataset: ForensicDataset;
  config: IsolationForestConfig;
  result: AnalysisResult;
}

export function SimplePython({ dataset, config, result }: SimplePythonProps) {
  const [copied, setCopied] = useState(false);
  const script = generatePythonScript(dataset, config);

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(script);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1800);
    } catch {
      setCopied(false);
    }
  };

  const handleDownloadPy = () => {
    triggerFileDownload(script, 'forensic_isolation_forest.py', 'text/x-python;charset=utf-8');
  };

  const handleDownloadCsv = () => {
    const csv = exportAnalyzedCsv(result.events);
    triggerFileDownload(csv, 'forensic_logs_export.csv', 'text/csv;charset=utf-8');
  };

  return (
    <div className="space-y-8">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-zinc-900">Run this in Python</h1>
          <p className="mt-1 max-w-xl text-sm text-zinc-600">
            Same Isolation Forest steps, ready to run on your laptop with pandas and scikit-learn.
          </p>
        </div>
        <div className="flex items-center gap-2 shrink-0">
          <button
            onClick={handleDownloadCsv}
            className="inline-flex items-center gap-1.5 rounded-md border border-zinc-300 bg-white px-3 py-1.5 text-xs font-medium text-zinc-800 hover:bg-zinc-50 whitespace-nowrap"
          >
            <Download className="h-3.5 w-3.5" />
            Save CSV
          </button>
          <button
            onClick={handleDownloadPy}
            className="inline-flex items-center gap-1.5 rounded-md bg-zinc-900 px-3 py-1.5 text-xs font-medium text-white hover:bg-zinc-800 whitespace-nowrap"
          >
            <Download className="h-3.5 w-3.5" />
            Save .py
          </button>
        </div>
      </div>

      {/* Simple 3-step instructions */}
      <ol className="grid grid-cols-1 gap-4 border-t border-b border-zinc-200 py-5 md:grid-cols-3 text-xs">
        <li>
          <p className="font-semibold text-zinc-900">1. Download the CSV</p>
          <p className="mt-1 text-zinc-600 leading-relaxed">
            Click <strong>Save CSV</strong> above and put it next to your Python script.
          </p>
        </li>
        <li>
          <p className="font-semibold text-zinc-900">2. Install libraries</p>
          <code className="mt-1.5 block rounded bg-zinc-100 px-2.5 py-1.5 text-[11px] text-zinc-800">
            pip install pandas numpy scikit-learn matplotlib
          </code>
        </li>
        <li>
          <p className="font-semibold text-zinc-900">3. Run it</p>
          <code className="mt-1.5 block rounded bg-zinc-100 px-2.5 py-1.5 text-[11px] text-zinc-800">
            python forensic_isolation_forest.py
          </code>
        </li>
      </ol>

      {/* Code block */}
      <section className="overflow-hidden rounded-lg border border-zinc-200 bg-white">
        <div className="flex items-center justify-between border-b border-zinc-200 bg-zinc-50 px-4 py-2.5">
          <span className="font-mono text-xs text-zinc-700">forensic_isolation_forest.py</span>
          <button
            onClick={handleCopy}
            className="inline-flex items-center gap-1.5 text-xs font-medium text-zinc-700 hover:text-zinc-900 whitespace-nowrap"
          >
            {copied ? <Check className="h-3.5 w-3.5 text-emerald-700" /> : <Copy className="h-3.5 w-3.5" />}
            {copied ? 'Copied' : 'Copy'}
          </button>
        </div>
        <pre className="max-h-[440px] overflow-auto bg-zinc-950 p-5 font-mono text-xs leading-relaxed text-zinc-100">
          {script}
        </pre>
      </section>

      {/* Free datasets list */}
      <section>
        <h2 className="border-b border-zinc-200 pb-2.5 text-base font-semibold text-zinc-900">
          Free open-source datasets
        </h2>
        <div className="divide-y divide-zinc-200">
          {OPEN_SOURCE_DIRECTORY.map((ds) => (
            <div key={ds.name} className="flex flex-col gap-1 py-3.5 sm:flex-row sm:items-center sm:justify-between">
              <div className="min-w-0">
                <p className="text-sm font-medium text-zinc-900">{ds.name}</p>
                <p className="text-xs text-zinc-500">
                  {ds.maintainer} · {ds.format}
                </p>
              </div>
              <a
                href={ds.url}
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex items-center gap-1 text-xs font-medium text-zinc-700 underline decoration-zinc-300 underline-offset-4 hover:text-zinc-900 whitespace-nowrap shrink-0"
              >
                Visit site
                <ExternalLink className="h-3 w-3" />
              </a>
            </div>
          ))}
        </div>
      </section>
    </div>
  );
}
