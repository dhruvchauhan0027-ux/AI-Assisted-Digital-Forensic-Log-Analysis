import { AnalyzedLogEvent, FEATURE_CATALOG, ForensicDataset, IsolationForestConfig } from '../types/forensics';

export function generatePythonScript(dataset: ForensicDataset, config: IsolationForestConfig): string {
  const pyFeatures = FEATURE_CATALOG.filter((f) => config.enabledFeatures.includes(f.key)).map(
    (f) => `    "${f.pythonName}",`,
  );

  return `"""
AI-Assisted Digital Log Forensics using Isolation Forest
Dataset preset: ${dataset.name} (${dataset.sourceLabel})
Open-source reference: ${dataset.sourceUrl}

Quick start:
    pip install pandas numpy scikit-learn matplotlib
    python forensic_isolation_forest.py
"""

import pandas as pd
import numpy as np
import matplotlib.pyplot as plt
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

# ------------------------------------------------------------------
# 1. Load forensic log data (replace path with LogHub / LANL CSV)
# ------------------------------------------------------------------
CSV_PATH = "forensic_logs_export.csv"  # Export directly from LogForensics Lab

df = pd.read_csv(CSV_PATH)
df["timestamp"] = pd.to_datetime(df["timestamp"], utc=True)
df = df.sort_values("timestamp").reset_index(drop=True)

# ------------------------------------------------------------------
# 2. Engineer simple, explainable forensic features
# ------------------------------------------------------------------
df["hour_of_day"] = df["timestamp"].dt.hour
df["is_off_hours"] = ((df["hour_of_day"] < 7) | (df["hour_of_day"] >= 21)).astype(int)

# Map event categories to a numeric risk weight
severity_map = {
    "session_change": 0.0,
    "auth_success": 1.0,
    "auth_failure": 3.0,
    "system_error": 3.5,
    "invalid_user": 4.0,
    "lateral_move": 4.5,
    "privilege_escalation": 5.0,
}
df["event_risk_weight"] = df["category"].map(severity_map).fillna(1.0)

# Rare source IP and account frequency (higher = rarer)
ip_freq = df["source_ip"].value_counts(normalize=True)
user_freq = df["user"].value_counts(normalize=True)
df["ip_rarity_score"] = df["source_ip"].map(lambda ip: 1.0 - ip_freq.get(ip, 0.0))
df["user_rarity_score"] = df["user"].map(lambda u: 1.0 - user_freq.get(u, 0.0))

# Rolling time-window failure and burst counts (beginner-friendly & safe for duplicate timestamps)
df["is_failure"] = df["category"].isin(["auth_failure", "invalid_user"]).astype(int)

def rolling_group_stat(frame, group_col, value_col, window, agg):
    result = pd.Series(0.0, index=frame.index)
    for _, grp in frame.groupby(group_col):
        series = grp.set_index("timestamp")[value_col].rolling(window)
        vals = series.sum() if agg == "sum" else series.count()
        result.loc[grp.index] = vals.to_numpy()
    return result

df["failures_5m"] = rolling_group_stat(df, "source_ip", "is_failure", "5min", "sum")
df["events_per_min"] = rolling_group_stat(df, "source_ip", "is_failure", "60s", "count")
df["host_burst_count"] = rolling_group_stat(df, "host", "is_failure", "3min", "count")

FEATURE_COLUMNS = [
${pyFeatures.join('\n')}
]

X = df[FEATURE_COLUMNS].fillna(0)
X_scaled = StandardScaler().fit_transform(X)

# ------------------------------------------------------------------
# 3. Train Isolation Forest model (unsupervised anomaly detection)
# ------------------------------------------------------------------
model = IsolationForest(
    n_estimators=${config.nEstimators},
    max_samples=${config.maxSamples},
    contamination=${config.contamination},
    random_state=${config.randomSeed},
)

df["prediction"] = model.fit_predict(X_scaled)          # -1 = Anomaly, 1 = Normal
df["decision_score"] = model.decision_function(X_scaled) # Lower = more anomalous
df["anomaly_flag"] = np.where(df["prediction"] == -1, "Anomaly", "Normal")

# ------------------------------------------------------------------
# 4. Print forensic summary & top suspicious events
# ------------------------------------------------------------------
anomalies = df[df["prediction"] == -1].sort_values("decision_score")
print(f"Total log events analyzed : {len(df)}")
print(f"Anomalies detected        : {len(anomalies)} ({len(anomalies)/len(df):.1%})")
print("\\nTop 10 anomalous events:")
print(anomalies[["timestamp", "host", "source_ip", "user", "category", "failures_5m", "decision_score"]].head(10).to_string(index=False))

# Save full scored output
df.to_csv("scored_forensic_timeline.csv", index=False)
print("\\nSaved scored timeline to scored_forensic_timeline.csv")

# ------------------------------------------------------------------
# 5. Plot event timeline & anomaly scores
# ------------------------------------------------------------------
plt.figure(figsize=(12, 4.5))
normal_df = df[df["prediction"] == 1]
anom_df = df[df["prediction"] == -1]

plt.scatter(normal_df["timestamp"], -normal_df["decision_score"], s=18, alpha=0.55, label="Normal", color="#64748b")
plt.scatter(anom_df["timestamp"], -anom_df["decision_score"], s=36, alpha=0.9, label="Anomaly", color="#dc2626")

plt.title("Digital Log Forensics — Isolation Forest Event Timeline")
plt.xlabel("Event Timestamp (UTC)")
plt.ylabel("Inverted Anomaly Score (higher = rarer)")
plt.legend()
plt.tight_layout()
plt.savefig("forensic_timeline.png", dpi=150)
plt.show()
`;
}

export function triggerFileDownload(content: string, filename: string, mimeType: string) {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  URL.revokeObjectURL(url);
}

function escapeCsvCell(val: string | number): string {
  const s = String(val);
  if (s.includes(',') || s.includes('"') || s.includes('\n')) {
    return `"${s.replace(/"/g, '""')}"`;
  }
  return s;
}

export function exportAnalyzedCsv(events: AnalyzedLogEvent[]): string {
  const headers = [
    'timestamp',
    'host',
    'source_ip',
    'user',
    'service',
    'category',
    'verdict',
    'anomaly_score',
    'avg_path_length',
    'hour_of_day',
    'is_off_hours',
    'failures_5m',
    'events_per_min',
    'ip_rarity_score',
    'user_rarity_score',
    'primary_reason',
    'message',
  ];

  const rows = events.map((ev) =>
    [
      ev.timestamp,
      ev.host,
      ev.sourceIp,
      ev.user,
      ev.service,
      ev.category,
      ev.verdict,
      ev.anomalyScore,
      ev.avgPathLength,
      ev.features.hourOfDay,
      ev.features.isOffHours,
      ev.features.failureRate5m,
      ev.features.eventsPerMin,
      ev.features.ipRarity,
      ev.features.userRarity,
      ev.primaryReason,
      ev.message,
    ]
      .map(escapeCsvCell)
      .join(','),
  );

  return [headers.join(','), ...rows].join('\n');
}
