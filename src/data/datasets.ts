import { EventCategory, ForensicDataset, RawLogEvent } from '../types/forensics';

function createRng(seed: number) {
  let state = seed >>> 0;
  return () => {
    state = (1664525 * state + 1013904223) >>> 0;
    return state / 0xffffffff;
  };
}

function pick<T>(arr: T[], rand: () => number): T {
  return arr[Math.floor(rand() * arr.length)];
}

function pad2(n: number) {
  return String(n).padStart(2, '0');
}

function formatSyslogDate(date: Date) {
  const months = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
  return `${months[date.getUTCMonth()]} ${String(date.getUTCDate()).padStart(2, ' ')} ${pad2(date.getUTCHours())}:${pad2(date.getUTCMinutes())}:${pad2(date.getUTCSeconds())}`;
}

function buildOpenSSHDataset(): ForensicDataset {
  const rand = createRng(202601);
  const events: RawLogEvent[] = [];
  const baseDate = new Date('2025-11-10T00:00:00Z').getTime();
  const normalUsers = ['arjun', 'meera', 'dev', 'kiran', 'rohan', 'deploy', 'analyst'];
  const normalIps = ['10.24.12.14', '10.24.12.18', '10.24.12.22', '10.24.15.7', '192.168.10.45'];
  const hosts = ['bastion-01', 'app-srv-02', 'db-node-01'];

  // 220 normal workday SSH sessions across 2 days
  for (let i = 0; i < 220; i++) {
    const dayOffset = i < 110 ? 0 : 1;
    const hour = 8 + Math.floor(rand() * 11); // 08:00–18:59
    const minute = Math.floor(rand() * 60);
    const second = Math.floor(rand() * 60);
    const epochMs = baseDate + dayOffset * 86400000 + (hour * 3600 + minute * 60 + second) * 1000;
    const dt = new Date(epochMs);
    const user = pick(normalUsers, rand);
    const ip = pick(normalIps, rand);
    const host = pick(hosts, rand);
    const port = 49152 + Math.floor(rand() * 14000);
    const isOccasionalFail = rand() < 0.06;
    const category: EventCategory = isOccasionalFail ? 'auth_failure' : rand() < 0.12 ? 'session_change' : 'auth_success';
    const message =
      category === 'auth_success'
        ? `Accepted publickey for ${user} from ${ip} port ${port} ssh2`
        : category === 'auth_failure'
          ? `Failed password for ${user} from ${ip} port ${port} ssh2`
          : `pam_unix(sshd:session): session closed for user ${user}`;
    const rawLine = `${formatSyslogDate(dt)} ${host} sshd[${14200 + (i % 900)}]: ${message}`;
    events.push({
      id: `ssh-${i}`,
      timestamp: dt.toISOString(),
      epochMs,
      host,
      sourceIp: ip,
      user,
      service: 'sshd',
      category,
      message,
      rawLine,
    });
  }

  // Incident 1: Midnight brute-force dictionary attack from external IP (Day 1, 02:14–02:17 UTC)
  const attackerIp1 = '185.220.101.47';
  const bruteUsers = ['root', 'admin', 'oracle', 'ubuntu', 'test', 'postgres', 'support', 'root'];
  for (let i = 0; i < 16; i++) {
    const epochMs = baseDate + (2 * 3600 + 14 * 60) * 1000 + i * 9500;
    const dt = new Date(epochMs);
    const targetUser = bruteUsers[i % bruteUsers.length];
    const isSuccessBreach = i === 15;
    const category: EventCategory = isSuccessBreach
      ? 'auth_success'
      : targetUser === 'oracle' || targetUser === 'support' || targetUser === 'test'
        ? 'invalid_user'
        : 'auth_failure';
    const message = isSuccessBreach
      ? `Accepted password for root from ${attackerIp1} port 44812 ssh2`
      : category === 'invalid_user'
        ? `Invalid user ${targetUser} from ${attackerIp1} port ${44700 + i}`
        : `Failed password for ${targetUser} from ${attackerIp1} port ${44700 + i} ssh2`;
    events.push({
      id: `ssh-inc1-${i}`,
      timestamp: dt.toISOString(),
      epochMs,
      host: 'bastion-01',
      sourceIp: attackerIp1,
      user: targetUser,
      service: 'sshd',
      category,
      message,
      rawLine: `${formatSyslogDate(dt)} bastion-01 sshd[${29100 + i}]: ${message}`,
    });
  }

  // Incident 2: Post-breach off-hours privilege escalation + lateral SSH jump (Day 1, 02:19 UTC)
  const postEvents: { offsetSec: number; host: string; ip: string; user: string; service: string; cat: EventCategory; msg: string }[] = [
    { offsetSec: 0, host: 'bastion-01', ip: attackerIp1, user: 'root', service: 'sudo', cat: 'privilege_escalation', msg: 'root : PWD=/root ; USER=root ; COMMAND=/usr/bin/cat /etc/shadow' },
    { offsetSec: 18, host: 'bastion-01', ip: attackerIp1, user: 'svc_backup', service: 'useradd', cat: 'privilege_escalation', msg: 'new user: name=svc_backup, UID=0, GID=0, home=/tmp/.cache' },
    { offsetSec: 45, host: 'db-node-01', ip: attackerIp1, user: 'svc_backup', service: 'sshd', cat: 'lateral_move', msg: `Accepted password for svc_backup from ${attackerIp1} port 51204 ssh2` },
  ];
  postEvents.forEach((p, idx) => {
    const epochMs = baseDate + (2 * 3600 + 19 * 60 + p.offsetSec) * 1000;
    const dt = new Date(epochMs);
    events.push({
      id: `ssh-inc2-${idx}`,
      timestamp: dt.toISOString(),
      epochMs,
      host: p.host,
      sourceIp: p.ip,
      user: p.user,
      service: p.service,
      category: p.cat,
      message: p.msg,
      rawLine: `${formatSyslogDate(dt)} ${p.host} ${p.service}[${30110 + idx}]: ${p.msg}`,
    });
  });

  // Incident 3: Late-night credential spray from second external IP (Day 2, 03:42 UTC)
  const attackerIp2 = '203.0.113.92';
  for (let i = 0; i < 8; i++) {
    const epochMs = baseDate + 86400000 + (3 * 3600 + 42 * 60) * 1000 + i * 14000;
    const dt = new Date(epochMs);
    const u = i % 2 === 0 ? 'admin' : 'guest';
    const cat: EventCategory = i % 2 === 0 ? 'auth_failure' : 'invalid_user';
    const msg =
      cat === 'invalid_user'
        ? `Invalid user ${u} from ${attackerIp2} port ${39200 + i}`
        : `Failed password for ${u} from ${attackerIp2} port ${39200 + i} ssh2`;
    events.push({
      id: `ssh-inc3-${i}`,
      timestamp: dt.toISOString(),
      epochMs,
      host: 'app-srv-02',
      sourceIp: attackerIp2,
      user: u,
      service: 'sshd',
      category: cat,
      message: msg,
      rawLine: `${formatSyslogDate(dt)} app-srv-02 sshd[${31200 + i}]: ${msg}`,
    });
  }

  events.sort((a, b) => a.epochMs - b.epochMs);

  return {
    id: 'loghub-openssh',
    name: 'OpenSSH Auth Log (LogHub format)',
    shortName: 'OpenSSH Auth',
    sourceLabel: 'Inspired by LogHub SSH_2k.log',
    sourceUrl: 'https://github.com/logpai/loghub',
    description: 'Linux SSH authentication logs capturing workday publickey logins alongside a 02:14 UTC brute-force sequence, root login breach, and 03:42 UTC credential spray.',
    scenarioNotes: 'Contains 247 chronological SSH/sudo events across 48 hours with 2 planted attack bursts and post-compromise privilege escalation.',
    events,
  };
}

function buildLinuxSyslogDataset(): ForensicDataset {
  const rand = createRng(408211);
  const events: RawLogEvent[] = [];
  const baseDate = new Date('2025-11-12T00:00:00Z').getTime();
  const users = ['priya', 'anand', 'sara', 'ops', 'nginx', 'cron'];
  const ips = ['10.10.4.11', '10.10.4.12', '10.10.4.25', '10.10.4.30', '127.0.0.1'];
  const hosts = ['web-01', 'web-02', 'combo'];

  for (let i = 0; i < 215; i++) {
    const dayOffset = i < 108 ? 0 : 1;
    const hour = 7 + Math.floor(rand() * 12);
    const minute = Math.floor(rand() * 60);
    const second = Math.floor(rand() * 60);
    const epochMs = baseDate + dayOffset * 86400000 + (hour * 3600 + minute * 60 + second) * 1000;
    const dt = new Date(epochMs);
    const user = pick(users, rand);
    const ip = pick(ips, rand);
    const host = pick(hosts, rand);
    const r = rand();
    let service = 'pam_unix';
    let category: EventCategory = 'session_change';
    let message = `session opened for user ${user}(uid=1001) by (uid=0)`;

    if (r < 0.25) {
      service = 'systemd';
      category = 'auth_success';
      message = `Started User Session for ${user} from ${ip}`;
    } else if (r < 0.34) {
      service = 'pam_unix';
      category = 'auth_failure';
      message = `authentication failure; rhost=${ip} user=${user}`;
    } else if (r < 0.40) {
      service = 'kernel';
      category = 'system_error';
      message = `audit: type=1100 pid=${1800 + i} comm="cron" res=success`;
    }

    events.push({
      id: `lnx-${i}`,
      timestamp: dt.toISOString(),
      epochMs,
      host,
      sourceIp: ip,
      user,
      service,
      category,
      message,
      rawLine: `${formatSyslogDate(dt)} ${host} ${service}[${1100 + (i % 500)}]: ${message}`,
    });
  }

  // Incident 1: Off-hours PAM brute force + kernel segfault storm on host 'combo'
  const badIp = '198.51.100.73';
  for (let i = 0; i < 12; i++) {
    const epochMs = baseDate + (1 * 3600 + 28 * 60) * 1000 + i * 7500;
    const dt = new Date(epochMs);
    const isErr = i >= 9;
    const cat: EventCategory = isErr ? 'system_error' : 'auth_failure';
    const service = isErr ? 'kernel' : 'pam_unix';
    const msg = isErr
      ? `sshd[${4400 + i}]: segfault at 00007fff ip 00007f3a error 4 in libpam.so`
      : `authentication failure; logname= uid=0 euid=0 tty=NODEVssh rhost=${badIp} user=root`;
    events.push({
      id: `lnx-inc1-${i}`,
      timestamp: dt.toISOString(),
      epochMs,
      host: 'combo',
      sourceIp: badIp,
      user: 'root',
      service,
      category: cat,
      message: msg,
      rawLine: `${formatSyslogDate(dt)} combo ${service}[${4400 + i}]: ${msg}`,
    });
  }

  // Incident 2: Unexpected su/sudo escalation burst at 23:51 UTC
  const escEvents = [
    'su: (to root) temp_audit on pts/4',
    'sudo: temp_audit : COMMAND=/bin/chmod +s /tmp/helper',
    'sudo: temp_audit : COMMAND=/usr/sbin/iptables -F',
    'pam_unix: session opened for user root by temp_audit(uid=1092)',
    'cron: CRON job added to /etc/cron.d/syshealth by root',
    'kernel: Firewall module nf_conntrack unloaded unexpectedly',
  ];
  escEvents.forEach((msg, idx) => {
    const epochMs = baseDate + 86400000 + (23 * 3600 + 51 * 60 + idx * 16) * 1000;
    const dt = new Date(epochMs);
    const svc = msg.split(':')[0];
    events.push({
      id: `lnx-inc2-${idx}`,
      timestamp: dt.toISOString(),
      epochMs,
      host: 'web-01',
      sourceIp: '203.0.113.19',
      user: 'temp_audit',
      service: svc,
      category: idx < 4 ? 'privilege_escalation' : 'system_error',
      message: msg,
      rawLine: `${formatSyslogDate(dt)} web-01 ${svc}[${9200 + idx}]: ${msg}`,
    });
  });

  events.sort((a, b) => a.epochMs - b.epochMs);

  return {
    id: 'loghub-linux',
    name: 'Linux System Log (LogHub format)',
    shortName: 'Linux Syslog',
    sourceLabel: 'Inspired by LogHub Linux_2k.log',
    sourceUrl: 'https://github.com/logpai/loghub',
    description: 'Combined PAM authentication, systemd session, sudo/su privilege elevation, and kernel error events from multi-node Linux servers.',
    scenarioNotes: 'Includes 233 syslog records featuring an early-morning PAM failure burst with libpam segfaults and a late-night firewall tamper sequence.',
    events,
  };
}

function buildLanlDataset(): ForensicDataset {
  const rand = createRng(993104);
  const events: RawLogEvent[] = [];
  const baseDate = new Date('2025-11-15T00:00:00Z').getTime();
  const users = ['U104@CORP', 'U219@CORP', 'U302@CORP', 'U411@CORP', 'U588@CORP', 'U612@CORP'];
  const hosts = ['C101', 'C104', 'C208', 'C312', 'C405', 'DC01'];
  const normalIps = ['172.16.1.14', '172.16.1.22', '172.16.2.18', '172.16.2.45', '172.16.3.9'];

  for (let i = 0; i < 200; i++) {
    const dayOffset = i < 100 ? 0 : 1;
    const hour = 8 + Math.floor(rand() * 10);
    const minute = Math.floor(rand() * 60);
    const second = Math.floor(rand() * 60);
    const epochMs = baseDate + dayOffset * 86400000 + (hour * 3600 + minute * 60 + second) * 1000;
    const dt = new Date(epochMs);
    const user = pick(users, rand);
    const host = pick(hosts, rand);
    const ip = pick(normalIps, rand);
    const isFail = rand() < 0.05;
    const isLogOff = !isFail && rand() < 0.35;
    const cat: EventCategory = isFail ? 'auth_failure' : isLogOff ? 'session_change' : 'auth_success';
    const msg =
      cat === 'auth_success'
        ? `Kerberos LogOn succeeded for ${user} on ${host} from ${ip}`
        : cat === 'auth_failure'
          ? `NTLM LogOn failed for ${user} on ${host} from ${ip}`
          : `LogOff recorded for ${user} on ${host}`;
    events.push({
      id: `lanl-${i}`,
      timestamp: dt.toISOString(),
      epochMs,
      host,
      sourceIp: ip,
      user,
      service: cat === 'auth_failure' ? 'NTLM' : 'Kerberos',
      category: cat,
      message: msg,
      rawLine: `${Math.floor(epochMs / 1000)},${user},${user},${host},${host},${cat === 'auth_failure' ? 'NTLM' : 'Kerberos'},Network,${cat === 'auth_failure' ? 'LogOn Fail' : cat === 'session_change' ? 'LogOff' : 'LogOn'},${ip}`,
    });
  }

  // Incident: Lateral movement sweep across 6 hosts using compromised service account at 04:08 UTC
  const lateralHosts = ['C104', 'C208', 'C312', 'C405', 'FS02', 'DC01', 'DC02', 'DB09'];
  lateralHosts.forEach((h, idx) => {
    const epochMs = baseDate + 86400000 + (4 * 3600 + 8 * 60 + idx * 11) * 1000;
    const dt = new Date(epochMs);
    const ip = '172.16.99.214';
    const isDc = h.startsWith('DC') || h.startsWith('DB');
    const cat: EventCategory = isDc ? 'privilege_escalation' : 'lateral_move';
    const msg = isDc
      ? `Pass-the-hash Kerberos ticket request by SVC_MIGRATE@CORP on ${h} from ${ip}`
      : `Lateral network LogOn by SVC_MIGRATE@CORP moving to ${h} from ${ip}`;
    events.push({
      id: `lanl-inc-${idx}`,
      timestamp: dt.toISOString(),
      epochMs,
      host: h,
      sourceIp: ip,
      user: 'SVC_MIGRATE@CORP',
      service: 'NTLM',
      category: cat,
      message: msg,
      rawLine: `${Math.floor(epochMs / 1000)},SVC_MIGRATE@CORP,SVC_MIGRATE@CORP,C999,${h},NTLM,Network,${isDc ? 'AdminTicket' : 'LogOn'},${ip}`,
    });
  });

  // Incident 2: Password spraying across multiple user accounts
  const sprayUsers = ['U901@CORP', 'U902@CORP', 'U903@CORP', 'U904@CORP', 'U905@CORP', 'U906@CORP', 'U907@CORP'];
  sprayUsers.forEach((u, idx) => {
    const epochMs = baseDate + (22 * 3600 + 16 * 60 + idx * 8) * 1000;
    const dt = new Date(epochMs);
    const ip = '10.99.4.88';
    events.push({
      id: `lanl-spray-${idx}`,
      timestamp: dt.toISOString(),
      epochMs,
      host: 'DC01',
      sourceIp: ip,
      user: u,
      service: 'NTLM',
      category: 'auth_failure',
      message: `NTLM LogOn failed (wrong password) for ${u} on DC01 from ${ip}`,
      rawLine: `${Math.floor(epochMs / 1000)},${u},${u},EXT01,DC01,NTLM,Network,LogOn Fail,${ip}`,
    });
  });

  events.sort((a, b) => a.epochMs - b.epochMs);

  return {
    id: 'lanl-auth',
    name: 'Enterprise Auth Graph (LANL format)',
    shortName: 'LANL Auth',
    sourceLabel: 'Inspired by LANL Comprehensive Multi-Source Cyber Events',
    sourceUrl: 'https://csr.lanl.gov/data/cyber1/',
    description: 'Enterprise domain authentication records modeled on Los Alamos National Laboratory auth logs, highlighting lateral movement and NTLM password spraying.',
    scenarioNotes: 'Contains 215 Kerberos/NTLM events with an off-hours lateral sweep toward DC01/DB09 and a rapid 7-account password spray.',
    events,
  };
}

export const PRESET_DATASETS: ForensicDataset[] = [
  buildOpenSSHDataset(),
  buildLinuxSyslogDataset(),
  buildLanlDataset(),
];

export const OPEN_SOURCE_DIRECTORY = [
  {
    name: 'LogHub (OpenSSH, Linux, HDFS, BGL)',
    maintainer: 'LogPAI Research',
    format: 'Raw .log & structured .csv',
    bestFor: 'SSH brute-force, syslog anomalies, and system failure timeline research.',
    url: 'https://github.com/logpai/loghub',
  },
  {
    name: 'LANL Comprehensive Multi-Source Cyber-Security Events',
    maintainer: 'Los Alamos National Laboratory',
    format: 'Comma-separated auth.txt.gz',
    bestFor: 'Enterprise authentication timelines, lateral movement, and rare host-user detection.',
    url: 'https://csr.lanl.gov/data/cyber1/',
  },
  {
    name: 'Mordor / Security Datasets',
    maintainer: 'Open Threat Research',
    format: 'JSONL / EVTX',
    bestFor: 'Simulated Windows & Linux attack playbooks aligned to MITRE ATT&CK.',
    url: 'https://securitydatasets.com/',
  },
  {
    name: 'CIC-IDS 2017 / UNSW-NB15',
    maintainer: 'Canadian Institute for Cybersecurity',
    format: 'Labeled CSV flows',
    bestFor: 'Evaluating Isolation Forest precision/recall against ground-truth intrusion labels.',
    url: 'https://www.unb.ca/cic/datasets/ids-2017.html',
  },
];
