import { FileUp, X } from 'lucide-react';
import { ChangeEvent, DragEvent, useRef, useState } from 'react';
import { parseUploadedLogFile } from '../lib/logParser';
import { RawLogEvent } from '../types/forensics';

interface UploadModalProps {
  open: boolean;
  onClose: () => void;
  onLoaded: (filename: string, events: RawLogEvent[]) => void;
}

export function UploadModal({ open, onClose, onLoaded }: UploadModalProps) {
  const inputRef = useRef<HTMLInputElement | null>(null);
  const [dragging, setDragging] = useState(false);
  const [error, setError] = useState<string | null>(null);

  if (!open) return null;

  const processFile = async (file: File) => {
    setError(null);
    try {
      const text = await file.text();
      const events = parseUploadedLogFile(text, file.name);
      onLoaded(file.name, events);
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not read that file. Try a CSV, JSON, or .log file.');
    }
  };

  const handleFileChange = (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (file) processFile(file);
  };

  const handleDrop = (e: DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    setDragging(false);
    const file = e.dataTransfer.files?.[0];
    if (file) processFile(file);
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-zinc-900/30 p-4" onClick={onClose}>
      <div
        className="w-full max-w-md rounded-lg border border-zinc-200 bg-white p-6 shadow-lg"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-start justify-between">
          <div>
            <h2 className="text-base font-semibold text-zinc-900">Upload a log file</h2>
            <p className="mt-1 text-xs text-zinc-500">
              Everything stays in your browser. Works with CSV, JSON, or Linux/SSH text logs (up to 2,000 lines).
            </p>
          </div>
          <button
            onClick={onClose}
            aria-label="Close upload dialog"
            className="rounded-md p-1 text-zinc-400 hover:bg-zinc-100 hover:text-zinc-700"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div
          onDragOver={(e) => {
            e.preventDefault();
            setDragging(true);
          }}
          onDragLeave={() => setDragging(false)}
          onDrop={handleDrop}
          onClick={() => inputRef.current?.click()}
          className={`mt-5 flex cursor-pointer flex-col items-center justify-center rounded-lg border border-dashed px-6 py-9 text-center transition-colors ${
            dragging ? 'border-zinc-700 bg-zinc-100' : 'border-zinc-300 bg-zinc-50 hover:bg-zinc-100/70'
          }`}
        >
          <FileUp className="h-6 w-6 text-zinc-400" />
          <p className="mt-2.5 text-sm font-medium text-zinc-800">Drop a file here, or click to pick one</p>
          <p className="mt-1 font-mono text-[11px] text-zinc-500">.csv · .json · .jsonl · .log · .txt</p>
          <input
            ref={inputRef}
            type="file"
            accept=".csv,.json,.jsonl,.log,.txt"
            onChange={handleFileChange}
            className="hidden"
          />
        </div>

        {error && (
          <p className="mt-3 rounded-md bg-red-50 px-3 py-2 text-xs text-red-700">{error}</p>
        )}

        <div className="mt-4 flex justify-end">
          <button
            onClick={onClose}
            className="rounded-md border border-zinc-200 bg-white px-3.5 py-1.5 text-xs font-medium text-zinc-700 hover:bg-zinc-50"
          >
            Cancel
          </button>
        </div>
      </div>
    </div>
  );
}
