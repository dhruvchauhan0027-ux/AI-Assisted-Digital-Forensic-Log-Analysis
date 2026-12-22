import {
  AnalysisResult,
  AnalyzedLogEvent,
  EngineeredFeatures,
  EventCategory,
  FEATURE_CATALOG,
  FeatureContribution,
  FeatureKey,
  IsolationForestConfig,
  RawLogEvent,
  VerdictLabel,
} from '../types/forensics';

const SEVERITY_MAP: Record<EventCategory, number> = {
  session_change: 0,
  auth_success: 1,
  auth_failure: 3,
  system_error: 3.5,
  invalid_user: 4,
  lateral_move: 4.5,
  privilege_escalation: 5,
};

// Mulberry32 deterministic PRNG so hyperparameter comparisons are reproducible
function createSeededRandom(seed: number) {
  let a = seed >>> 0;
  return () => {
    a |= 0;
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

// Average path length of unsuccessful search in BST (Liu, Ting & Zhou 2008)
function harmonicC(n: number): number {
  if (n <= 1) return 0;
  if (n === 2) return 1;
  const eulerGamma = 0.5772156649;
  return 2 * (Math.log(n - 1) + eulerGamma) - (2 * (n - 1)) / n;
}

interface IsoNode {
  leaf: boolean;
  size: number;
  splitFeature?: number;
  splitValue?: number;
  left?: IsoNode;
  right?: IsoNode;
}

function buildIsoTree(
  points: number[][],
  indices: number[],
  depth: number,
  maxDepth: number,
  numFeatures: number,
  rand: () => number,
): IsoNode {
  if (depth >= maxDepth || indices.length <= 1) {
    return { leaf: true, size: indices.length };
  }

  // Pick a random feature that has non-zero spread
  const featureOrder = Array.from({ length: numFeatures }, (_, i) => i);
  for (let i = featureOrder.length - 1; i > 0; i--) {
    const j = Math.floor(rand() * (i + 1));
    [featureOrder[i], featureOrder[j]] = [featureOrder[j], featureOrder[i]];
  }

  let chosenFeature = -1;
  let minVal = 0;
  let maxVal = 0;
  for (const f of featureOrder) {
    let lo = Infinity;
    let hi = -Infinity;
    for (const idx of indices) {
      const v = points[idx][f];
      if (v < lo) lo = v;
      if (v > hi) hi = v;
    }
    if (hi > lo) {
      chosenFeature = f;
      minVal = lo;
      maxVal = hi;
      break;
    }
  }

  if (chosenFeature === -1) {
    return { leaf: true, size: indices.length };
  }

  const splitValue = minVal + rand() * (maxVal - minVal);
  const left: number[] = [];
  const right: number[] = [];
  for (const idx of indices) {
    if (points[idx][chosenFeature] < splitValue) {
      left.push(idx);
    } else {
      right.push(idx);
    }
  }

  if (left.length === 0 || right.length === 0) {
    return { leaf: true, size: indices.length };
  }

  return {
    leaf: false,
    size: indices.length,
    splitFeature: chosenFeature,
    splitValue,
    left: buildIsoTree(points, left, depth + 1, maxDepth, numFeatures, rand),
    right: buildIsoTree(points, right, depth + 1, maxDepth, numFeatures, rand),
  };
}

function pathLength(point: number[], node: IsoNode, depth: number): number {
  if (node.leaf || node.splitFeature === undefined || node.splitValue === undefined) {
    return depth + harmonicC(node.size);
  }
  if (point[node.splitFeature] < node.splitValue) {
    return pathLength(point, node.left!, depth + 1);
  }
  return pathLength(point, node.right!, depth + 1);
}

function engineerFeatures(rawEvents: RawLogEvent[]): EngineeredFeatures[] {
  const sorted = rawEvents;
  const ipCounts = new Map<string, number>();
  const userCounts = new Map<string, number>();

  for (const ev of sorted) {
    ipCounts.set(ev.sourceIp, (ipCounts.get(ev.sourceIp) ?? 0) + 1);
    userCounts.set(ev.user, (userCounts.get(ev.user) ?? 0) + 1);
  }

  const isFailure = (cat: EventCategory) => cat === 'auth_failure' || cat === 'invalid_user';

  return sorted.map((ev, i) => {
    const dt = new Date(ev.epochMs);
    const hourOfDay = dt.getUTCHours();
    const isOffHours = hourOfDay < 7 || hourOfDay >= 21 ? 1 : 0;

    let failureRate5m = 0;
    let eventsPerMin = 0;
    let eventBurstCount = 0;

    // Look backward up to 5 minutes
    for (let j = i; j >= 0; j--) {
      const diff = ev.epochMs - sorted[j].epochMs;
      if (diff > 300000) break;
      if (sorted[j].sourceIp === ev.sourceIp && isFailure(sorted[j].category)) {
        failureRate5m += 1;
      }
      if (diff <= 180000 && sorted[j].host === ev.host) {
        eventBurstCount += 1;
      }
      if (diff <= 60000 && sorted[j].sourceIp === ev.sourceIp) {
        eventsPerMin += 1;
      }
    }

    // Look slightly forward (30s) for burst velocity symmetry
    for (let j = i + 1; j < sorted.length; j++) {
      const diff = sorted[j].epochMs - ev.epochMs;
      if (diff > 60000) break;
      if (sorted[j].sourceIp === ev.sourceIp) {
        eventsPerMin += 1;
      }
    }

    const ipFreq = (ipCounts.get(ev.sourceIp) ?? 1) / Math.max(1, sorted.length);
    const userFreq = (userCounts.get(ev.user) ?? 1) / Math.max(1, sorted.length);

    // Rarity scaled nicely in [0, 1] where very rare IPs/users approach 1.0
    const ipRarity = Number(Math.min(1, 1 - ipFreq).toFixed(4));
    const userRarity = Number(Math.min(1, 1 - userFreq).toFixed(4));

    return {
      hourOfDay,
      isOffHours,
      failureRate5m,
      eventsPerMin,
      ipRarity,
      userRarity,
      severityWeight: SEVERITY_MAP[ev.category] ?? 1,
      eventBurstCount,
    };
  });
}

function buildPrimaryReason(ev: RawLogEvent, features: EngineeredFeatures, contributions: FeatureContribution[]): string {
  const parts: string[] = [];
  const hrStr = `${String(features.hourOfDay).padStart(2, '0')}:00 UTC`;

  if (ev.category === 'privilege_escalation') {
    parts.push('Privilege escalation action');
  } else if (ev.category === 'lateral_move') {
    parts.push('Lateral movement across hosts');
  } else if (features.failureRate5m >= 4) {
    parts.push(`${features.failureRate5m} failed attempts in 5 min`);
  } else if (ev.category === 'invalid_user') {
    parts.push(`Invalid user probe (${ev.user})`);
  }

  if (features.isOffHours === 1) {
    parts.push(`Off-hours activity (${hrStr})`);
  }
  if (features.eventsPerMin >= 5 && parts.length < 2) {
    parts.push(`High velocity (${features.eventsPerMin} ev/min)`);
  }
  if (parts.length < 2 && features.ipRarity >= 0.96) {
    parts.push(`Rare source IP (${ev.sourceIp})`);
  }
  if (parts.length === 0) {
    const top = contributions[0];
    if (top) {
      parts.push(`Unusual ${top.label.toLowerCase()} (${top.value.toFixed(1)})`);
    } else {
      parts.push('Typical baseline pattern');
    }
  }
  return parts.join(' · ');
}

export function runIsolationForestAnalysis(
  inputEvents: RawLogEvent[],
  config: IsolationForestConfig,
): AnalysisResult {
  const startTime = performance.now();
  const sorted = [...inputEvents].sort((a, b) => a.epochMs - b.epochMs);
  const n = sorted.length;

  const activeFeatures: FeatureKey[] =
    config.enabledFeatures.length > 0 ? config.enabledFeatures : ['hourOfDay', 'failureRate5m', 'eventsPerMin', 'severityWeight'];

  const featureRows = engineerFeatures(sorted);
  const matrix = featureRows.map((row) => activeFeatures.map((k) => row[k]));

  // Compute feature mean & std for human-readable z-score explanations
  const stats = new Map<FeatureKey, { mean: number; std: number }>();
  for (const meta of FEATURE_CATALOG) {
    const vals = featureRows.map((r) => r[meta.key]);
    const mean = vals.reduce((a, b) => a + b, 0) / Math.max(1, n);
    const variance = vals.reduce((sum, v) => sum + (v - mean) ** 2, 0) / Math.max(1, n);
    const std = Math.sqrt(variance) || 1;
    stats.set(meta.key, { mean, std });
  }

  // Build Isolation Forest ensemble
  const rand = createSeededRandom(config.randomSeed);
  const sampleSize = Math.max(8, Math.min(config.maxSamples, n));
  const maxDepth = Math.ceil(Math.log2(sampleSize));
  const expectedC = harmonicC(sampleSize) || 1;
  const trees: IsoNode[] = [];

  for (let t = 0; t < config.nEstimators; t++) {
    // Subsample without replacement via partial Fisher-Yates
    const pool = Array.from({ length: n }, (_, i) => i);
    for (let i = 0; i < sampleSize; i++) {
      const j = i + Math.floor(rand() * (n - i));
      [pool[i], pool[j]] = [pool[j], pool[i]];
    }
    const subIndices = pool.slice(0, sampleSize);
    trees.push(buildIsoTree(matrix, subIndices, 0, maxDepth, activeFeatures.length, rand));
  }

  // Score every point
  const rawScores = matrix.map((point) => {
    let totalPath = 0;
    for (let t = 0; t < trees.length; t++) {
      totalPath += pathLength(point, trees[t], 0);
    }
    const avgPath = totalPath / trees.length;
    const score = Math.pow(2, -avgPath / expectedC);
    return { score, avgPath };
  });

  // Determine contamination quantile thresholds
  const sortedScores = rawScores.map((r) => r.score).sort((a, b) => b - a);
  const anomCutoffIdx = Math.max(0, Math.min(n - 1, Math.floor(n * config.contamination)));
  const reviewCutoffIdx = Math.max(0, Math.min(n - 1, Math.floor(n * Math.min(0.4, config.contamination * 2.1))));
  const thresholdScore = sortedScores[anomCutoffIdx] ?? 0.65;
  const reviewThresholdScore = sortedScores[reviewCutoffIdx] ?? 0.55;

  // Build rank lookup
  const scoreIndices = rawScores.map((r, i) => ({ score: r.score, i })).sort((a, b) => b.score - a.score);
  const rankByIdx = new Array<number>(n);
  scoreIndices.forEach((item, pos) => {
    rankByIdx[item.i] = pos + 1;
  });

  const analyzedEvents: AnalyzedLogEvent[] = sorted.map((ev, idx) => {
    const f = featureRows[idx];
    const { score, avgPath } = rawScores[idx];
    const verdict: VerdictLabel =
      score >= thresholdScore && score > 0.52
        ? 'anomaly'
        : score >= reviewThresholdScore && score > 0.48
          ? 'review'
          : 'normal';

    const contributions: FeatureContribution[] = FEATURE_CATALOG.filter((meta) =>
      activeFeatures.includes(meta.key),
    )
      .map((meta) => {
        const s = stats.get(meta.key)!;
        const val = f[meta.key];
        const z = (val - s.mean) / s.std;
        return {
          key: meta.key,
          label: meta.label,
          value: val,
          mean: Number(s.mean.toFixed(2)),
          zScore: Number(z.toFixed(2)),
          direction: (Math.abs(z) < 0.75 ? 'normal' : z > 0 ? 'high' : 'low') as 'high' | 'low' | 'normal',
        };
      })
      .sort((a, b) => Math.abs(b.zScore) - Math.abs(a.zScore));

    return {
      ...ev,
      features: f,
      anomalyScore: Number(score.toFixed(4)),
      avgPathLength: Number(avgPath.toFixed(2)),
      verdict,
      rank: rankByIdx[idx],
      primaryReason: verdict === 'normal' ? 'Within normal baseline behavior' : buildPrimaryReason(ev, f, contributions),
      contributions,
    };
  });

  const anomalyEvents = analyzedEvents.filter((e) => e.verdict === 'anomaly');
  const reviewEvents = analyzedEvents.filter((e) => e.verdict === 'review');

  // Top feature signal averages across anomalies
  const topFeatureSignals = FEATURE_CATALOG.filter((meta) => activeFeatures.includes(meta.key))
    .map((meta) => {
      const target = anomalyEvents.length > 0 ? anomalyEvents : analyzedEvents;
      const sumZ = target.reduce((acc, ev) => {
        const c = ev.contributions.find((x) => x.key === meta.key);
        return acc + (c ? Math.abs(c.zScore) : 0);
      }, 0);
      return {
        key: meta.key,
        label: meta.label,
        meanAbsZInAnomalies: Number((sumZ / Math.max(1, target.length)).toFixed(2)),
      };
    })
    .sort((a, b) => b.meanAbsZInAnomalies - a.meanAbsZInAnomalies);

  // Score histogram (10 bins between 0.30 and 0.90+)
  const binEdges = [0.3, 0.36, 0.42, 0.48, 0.54, 0.6, 0.66, 0.72, 0.78, 0.84, 1.01];
  const scoreHistogram = binEdges.slice(0, -1).map((start, idx) => {
    const end = binEdges[idx + 1];
    const inBin = analyzedEvents.filter((e) => {
      if (idx === 0) return e.anomalyScore < end;
      return e.anomalyScore >= start && e.anomalyScore < end;
    });
    return {
      range: `${start.toFixed(2)}–${Math.min(1, end).toFixed(2)}`,
      start,
      normal: inBin.filter((e) => e.verdict === 'normal').length,
      review: inBin.filter((e) => e.verdict === 'review').length,
      anomaly: inBin.filter((e) => e.verdict === 'anomaly').length,
    };
  });

  // Hourly profile (0–23 UTC)
  const hourlyProfile = Array.from({ length: 24 }, (_, hourNum) => {
    const bucket = analyzedEvents.filter((e) => e.features.hourOfDay === hourNum);
    const avgScore = bucket.length > 0 ? bucket.reduce((a, b) => a + b.anomalyScore, 0) / bucket.length : 0;
    return {
      hour: `${String(hourNum).padStart(2, '0')}h`,
      hourNum,
      normal: bucket.filter((e) => e.verdict === 'normal').length,
      review: bucket.filter((e) => e.verdict === 'review').length,
      anomaly: bucket.filter((e) => e.verdict === 'anomaly').length,
      avgScore: Number(avgScore.toFixed(3)),
    };
  });

  // Event timeline buckets (24 chronological slices across the dataset span)
  const minMs = sorted[0]?.epochMs ?? Date.now();
  const maxMs = sorted[sorted.length - 1]?.epochMs ?? minMs + 3600000;
  const span = Math.max(60000, maxMs - minMs);
  const numBuckets = 28;
  const bucketSize = span / numBuckets;
  const timelineBuckets = Array.from({ length: numBuckets }, (_, b) => {
    const bStart = minMs + b * bucketSize;
    const bEnd = b === numBuckets - 1 ? maxMs + 1 : bStart + bucketSize;
    const inBucket = analyzedEvents.filter((e) => e.epochMs >= bStart && e.epochMs < bEnd);
    const dt = new Date(bStart);
    const label = `${dt.getUTCMonth() + 1}/${dt.getUTCDate()} ${String(dt.getUTCHours()).padStart(2, '0')}:${String(dt.getUTCMinutes()).padStart(2, '0')}`;
    return {
      label,
      epochMs: Math.round(bStart),
      total: inBucket.length,
      anomalies: inBucket.filter((e) => e.verdict === 'anomaly').length,
      reviews: inBucket.filter((e) => e.verdict === 'review').length,
      maxScore: inBucket.length > 0 ? Math.max(...inBucket.map((e) => e.anomalyScore)) : 0,
      avgScore:
        inBucket.length > 0
          ? Number((inBucket.reduce((acc, e) => acc + e.anomalyScore, 0) / inBucket.length).toFixed(3))
          : 0,
    };
  });

  // Top anomalous entities (IPs and Users)
  const entityMap = new Map<string, { label: string; kind: 'ip' | 'user' | 'host'; total: number; anomalies: number; maxScore: number }>();
  const touchEntity = (kind: 'ip' | 'user' | 'host', label: string, ev: AnalyzedLogEvent) => {
    const key = `${kind}:${label}`;
    const existing = entityMap.get(key) ?? { label, kind, total: 0, anomalies: 0, maxScore: 0 };
    existing.total += 1;
    if (ev.verdict === 'anomaly') existing.anomalies += 1;
    if (ev.anomalyScore > existing.maxScore) existing.maxScore = ev.anomalyScore;
    entityMap.set(key, existing);
  };
  for (const ev of analyzedEvents) {
    touchEntity('ip', ev.sourceIp, ev);
    touchEntity('user', ev.user, ev);
    touchEntity('host', ev.host, ev);
  }
  const topEntities = [...entityMap.values()]
    .filter((e) => e.anomalies > 0)
    .sort((a, b) => b.anomalies - a.anomalies || b.maxScore - a.maxScore)
    .slice(0, 8);

  const uniqueIps = new Set(sorted.map((e) => e.sourceIp)).size;
  const uniqueUsers = new Set(sorted.map((e) => e.user)).size;
  const uniqueHosts = new Set(sorted.map((e) => e.host)).size;

  const runtimeMs = Number((performance.now() - startTime).toFixed(1));

  return {
    events: analyzedEvents,
    summary: {
      totalEvents: n,
      anomalyCount: anomalyEvents.length,
      reviewCount: reviewEvents.length,
      normalCount: n - anomalyEvents.length - reviewEvents.length,
      thresholdScore: Number(thresholdScore.toFixed(3)),
      reviewThresholdScore: Number(reviewThresholdScore.toFixed(3)),
      expectedPathLengthC: Number(expectedC.toFixed(2)),
      uniqueIps,
      uniqueUsers,
      uniqueHosts,
      offHoursAnomalies: anomalyEvents.filter((e) => e.features.isOffHours === 1).length,
      failureBurstAnomalies: anomalyEvents.filter((e) => e.features.failureRate5m >= 3).length,
      privilegeAnomalies: anomalyEvents.filter((e) => e.category === 'privilege_escalation' || e.category === 'lateral_move').length,
      rareSourceAnomalies: anomalyEvents.filter((e) => e.features.ipRarity >= 0.94).length,
      timeSpanStart: sorted[0]?.timestamp ?? '',
      timeSpanEnd: sorted[sorted.length - 1]?.timestamp ?? '',
      runtimeMs,
      topFeatureSignals,
    },
    scoreHistogram,
    hourlyProfile,
    timelineBuckets,
    topEntities,
  };
}
