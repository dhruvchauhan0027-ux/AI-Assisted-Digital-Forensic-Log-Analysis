import { EventCategory, RawLogEvent } from '../types/forensics';

function inferCategory(text: string): EventCategory {
  const lower = text.toLowerCase();
  if (lower.includes('invalid user') || lower.includes('unknown user')) return 'invalid_user';
  if (lower.includes('sudo') || lower.includes('privilege') || lower.includes('useradd') || lower.includes('chmod') || lower.includes('adminticket') || lower.includes('su:')) {
    return 'privilege_escalation';
  }
  if (lower.includes('lateral') || lower.includes('pass-the-hash')) return 'lateral_move';
  if (lower.includes('fail') || lower.includes('denied') || lower.includes('error 401') || lower.includes('bad password') || lower.includes('authentication failure')) {
    return 'auth_failure';
  }
  if (lower.includes('segfault') || lower.includes('error') || lower.includes('panic') || lower.includes('crash') || lower.includes('unloaded') || lower.includes('critical')) {
    return 'system_error';
  }
  if (lower.includes('accepted') || lower.includes('login success') || lower.includes('logon') || lower.includes('started')) {
    return 'auth_success';
  }
  return 'session_change';
}

function parseTimestamp(raw: string, fallbackMs: number): Date {
  const direct = Date.parse(raw);
  if (!Number.isNaN(direct)) return new Date(direct);

  // Epoch seconds or milliseconds
  if (/^\d{10,13}$/.test(raw.trim())) {
    const num = Number(raw.trim());
    return new Date(num < 1e12 ? num * 1000 : num);
  }

  // Syslog format e.g. "Dec 10 06:55:46"
  const syslogMatch = raw.match(/^(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})/i);
  if (syslogMatch) {
    const months: Record<string, number> = {
      jan: 0, feb: 1, mar: 2, apr: 3, may: 4, jun: 5,
      jul: 6, aug: 7, sep: 8, oct: 9, nov: 10, dec: 11,
    };
    const now = new Date();
    return new Date(
      Date.UTC(
        now.getUTCFullYear(),
        months[syslogMatch[1].toLowerCase()],
        Number(syslogMatch[2]),
        Number(syslogMatch[3]),
        Number(syslogMatch[4]),
        Number(syslogMatch[5]),
      ),
    );
  }

  return new Date(fallbackMs);
}

function splitCsvLine(line: string): string[] {
  const out: string[] = [];
  let cur = '';
  let inQuotes = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (ch === '"') {
      inQuotes = !inQuotes;
    } else if (ch === ',' && !inQuotes) {
      out.push(cur.trim());
      cur = '';
    } else {
      cur += ch;
    }
  }
  out.push(cur.trim());
  return out;
}

export function parseUploadedLogFile(content: string, filename: string): RawLogEvent[] {
  const trimmed = content.trim();
  if (!trimmed) {
    throw new Error('The uploaded file is empty.');
  }

  const lowerName = filename.toLowerCase();
  const baseFallback = Date.now() - 3600 * 1000;

  // JSON or JSONL
  if (lowerName.endsWith('.json') || lowerName.endsWith('.jsonl') || trimmed.startsWith('[')) {
    let rows: Record<string, unknown>[] = [];
    if (trimmed.startsWith('[')) {
      const parsed = JSON.parse(trimmed);
      if (!Array.isArray(parsed)) throw new Error('JSON file must be an array of log objects.');
      rows = parsed;
    } else {
      rows = trimmed
        .split(/\r?\n/)
        .map((l) => l.trim())
        .filter(Boolean)
        .map((l) => JSON.parse(l));
    }

    return rows.slice(0, 2000).map((row, idx) => {
      const msg = String(row.message ?? row.msg ?? row.event ?? row.raw ?? JSON.stringify(row));
      const tsStr = String(row.timestamp ?? row.time ?? row.date ?? '');
      const dt = parseTimestamp(tsStr, baseFallback + idx * 5000);
      return {
        id: `custom-json-${idx}`,
        timestamp: dt.toISOString(),
        epochMs: dt.getTime(),
        host: String(row.host ?? row.hostname ?? row.node ?? 'host-01'),
        sourceIp: String(row.sourceIp ?? row.source_ip ?? row.ip ?? row.src_ip ?? '0.0.0.0'),
        user: String(row.user ?? row.username ?? row.account ?? 'unknown'),
        service: String(row.service ?? row.component ?? row.process ?? 'syslog'),
        category: inferCategory(`${row.category ?? ''} ${row.status ?? ''} ${msg}`),
        message: msg,
        rawLine: JSON.stringify(row),
      };
    });
  }

  const lines = trimmed.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);

  // CSV
  if (lowerName.endsWith('.csv') || (lines.length > 1 && lines[0].includes(',') && /time|date|host|ip|user|message|event/i.test(lines[0]))) {
    const headers = splitCsvLine(lines[0]).map((h) => h.toLowerCase().replace(/[^a-z0-9]/g, ''));
    const findIdx = (candidates: string[]) => headers.findIndex((h) => candidates.some((c) => h.includes(c)));
    const tsIdx = findIdx(['timestamp', 'time', 'date']);
    const hostIdx = findIdx(['host', 'node', 'computer', 'machine']);
    const ipIdx = findIdx(['sourceip', 'srcip', 'ip', 'rhost', 'address']);
    const userIdx = findIdx(['user', 'account', 'login']);
    const svcIdx = findIdx(['service', 'component', 'process', 'protocol', 'app']);
    const msgIdx = findIdx(['message', 'event', 'content', 'detail', 'action', 'status']);

    return lines.slice(1, 2001).map((line, idx) => {
      const cols = splitCsvLine(line);
      const dt = parseTimestamp(tsIdx >= 0 ? cols[tsIdx] ?? '' : '', baseFallback + idx * 5000);
      const msg = msgIdx >= 0 ? cols[msgIdx] ?? line : line;
      return {
        id: `custom-csv-${idx}`,
        timestamp: dt.toISOString(),
        epochMs: dt.getTime(),
        host: hostIdx >= 0 && cols[hostIdx] ? cols[hostIdx] : 'host-01',
        sourceIp: ipIdx >= 0 && cols[ipIdx] ? cols[ipIdx] : '0.0.0.0',
        user: userIdx >= 0 && cols[userIdx] ? cols[userIdx] : 'unknown',
        service: svcIdx >= 0 && cols[svcIdx] ? cols[svcIdx] : 'csv',
        category: inferCategory(msg),
        message: msg,
        rawLine: line,
      };
    });
  }

  // Raw Syslog / OpenSSH / text log lines
  const events: RawLogEvent[] = lines.slice(0, 2000).map((line, idx) => {
    const syslogMatch = line.match(
      /^((?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?)\s+(\S+)\s+([^\s[:]+)(?:\[\d+\])?:\s*(.*)$/i,
    );
    const ipMatch = line.match(/\b(\d{1,3}(?:\.\d{1,3}){3})\b/);
    const userMatch =
      line.match(/(?:for invalid user|invalid user|for user|for|user=)\s*([a-zA-Z0-9_.@-]+)/i);

    const tsStr = syslogMatch ? syslogMatch[1] : '';
    const dt = parseTimestamp(tsStr, baseFallback + idx * 5000);
    const host = syslogMatch ? syslogMatch[2] : 'syslog-host';
    const service = syslogMatch ? syslogMatch[3] : 'syslog';
    const msg = syslogMatch ? syslogMatch[4] : line;

    return {
      id: `custom-log-${idx}`,
      timestamp: dt.toISOString(),
      epochMs: dt.getTime(),
      host,
      sourceIp: ipMatch ? ipMatch[1] : 'local',
      user: userMatch ? userMatch[1] : 'system',
      service,
      category: inferCategory(msg),
      message: msg,
      rawLine: line,
    };
  });

  if (events.length === 0) {
    throw new Error('Could not parse any log entries from this file.');
  }

  return events.sort((a, b) => a.epochMs - b.epochMs);
}
