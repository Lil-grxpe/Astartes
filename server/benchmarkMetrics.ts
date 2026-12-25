/**
 * Métriques pures du mini-benchmark déterministe (aucun I/O, aucun LLM).
 */

export interface ClassificationSample {
  actual: boolean;
  predicted: boolean;
}

export interface ClassificationMetrics {
  total: number;
  tp: number;
  fp: number;
  tn: number;
  fn: number;
  precision: number;
  recall: number;
  f1: number;
  accuracy: number;
}

export interface TimingSummary {
  n: number;
  min: number;
  max: number;
  mean: number;
  median: number;
  q1: number;
  q3: number;
  iqr: number;
}

function finiteSorted(values: readonly number[]): number[] {
  return values.filter((v) => typeof v === 'number' && Number.isFinite(v)).sort((a, b) => a - b);
}

/** Quantile empirique (méthode R-7 / interpolation linéaire). */
export function quantile(values: readonly number[], p: number): number | null {
  const sorted = finiteSorted(values);
  if (sorted.length === 0) return null;
  const clamped = Math.max(0, Math.min(1, Number.isFinite(p) ? p : 0));
  const pos = (sorted.length - 1) * clamped;
  const lo = Math.floor(pos);
  const hi = Math.ceil(pos);
  if (lo === hi) return sorted[lo];
  const weight = pos - lo;
  return sorted[lo] * (1 - weight) + sorted[hi] * weight;
}

export function median(values: readonly number[]): number | null {
  return quantile(values, 0.5);
}

export function summarizeTimings(values: readonly number[]): TimingSummary | null {
  const sorted = finiteSorted(values);
  if (sorted.length === 0) return null;
  const q1 = quantile(sorted, 0.25) as number;
  const q3 = quantile(sorted, 0.75) as number;
  const med = quantile(sorted, 0.5) as number;
  const sum = sorted.reduce((acc, v) => acc + v, 0);
  return {
    n: sorted.length,
    min: sorted[0],
    max: sorted[sorted.length - 1],
    mean: sum / sorted.length,
    median: med,
    q1,
    q3,
    iqr: q3 - q1,
  };
}

function safeRatio(numerator: number, denominator: number): number {
  if (denominator <= 0) return 0;
  const ratio = numerator / denominator;
  return Number.isFinite(ratio) ? ratio : 0;
}

/** Précision / rappel / F1 / exactitude sur des verdicts binaires « vulnérable ». */
export function computeClassificationMetrics(samples: readonly ClassificationSample[]): ClassificationMetrics {
  let tp = 0;
  let fp = 0;
  let tn = 0;
  let fn = 0;
  for (const sample of samples) {
    if (sample.actual && sample.predicted) tp++;
    else if (!sample.actual && sample.predicted) fp++;
    else if (!sample.actual && !sample.predicted) tn++;
    else fn++;
  }
  const precision = safeRatio(tp, tp + fp);
  const recall = safeRatio(tp, tp + fn);
  const f1 = precision + recall > 0 ? (2 * precision * recall) / (precision + recall) : 0;
  const accuracy = safeRatio(tp + tn, samples.length);
  return { total: samples.length, tp, fp, tn, fn, precision, recall, f1, accuracy };
}

/** Taux de faux positifs : FP / (FP + TN), 0 quand aucun cas négatif n'existe. */
export function falsePositiveRate(samples: readonly ClassificationSample[]): number {
  const metrics = computeClassificationMetrics(samples);
  return safeRatio(metrics.fp, metrics.fp + metrics.tn);
}

/**
 * Médiane des temps jusqu'au premier crash. Les cibles sans crash sont
 * ignorées (null) ; la valeur retournée est null si aucune n'a de temps.
 */
export function medianTimeToFirstCrash(values: readonly (number | null | undefined)[]): number | null {
  const crashes = values.filter((v): v is number => typeof v === 'number' && Number.isFinite(v));
  return median(crashes);
}

export type FoundStatus = 'oui' | 'partiel' | 'non';

/** Compte les statuts de découverte d'un mode aveugle. */
export function countFoundStatuses(statuses: readonly FoundStatus[]): Record<FoundStatus, number> {
  const counts: Record<FoundStatus, number> = { oui: 0, partiel: 0, non: 0 };
  for (const status of statuses) {
    if (status === 'oui' || status === 'partiel' || status === 'non') counts[status] += 1;
  }
  return counts;
}

function escapeMarkdownCell(value: unknown): string {
  return String(value ?? '')
    .replace(/\|/g, '\\|')
    .replace(/\r?\n/g, ' ');
}

export function formatMarkdownTable(headers: readonly string[], rows: readonly (readonly unknown[])[]): string {
  if (headers.length === 0) return '';
  const lines = [
    `| ${headers.map(escapeMarkdownCell).join(' | ')} |`,
    `| ${headers.map(() => '---').join(' | ')} |`,
  ];
  for (const row of rows) {
    const cells = headers.map((_, index) => escapeMarkdownCell(row[index]));
    lines.push(`| ${cells.join(' | ')} |`);
  }
  return lines.join('\n');
}

export function formatMetric(value: number | null | undefined, digits = 2): string {
  if (value === null || value === undefined || !Number.isFinite(value)) return 'n/a';
  return value.toFixed(digits);
}
