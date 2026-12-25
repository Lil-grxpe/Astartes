import test from 'node:test';
import assert from 'node:assert/strict';
import {
  computeClassificationMetrics,
  countFoundStatuses,
  falsePositiveRate,
  formatMarkdownTable,
  formatMetric,
  median,
  medianTimeToFirstCrash,
  quantile,
  summarizeTimings,
} from './benchmarkMetrics';

test('computeClassificationMetrics calcule précision, rappel, F1 et exactitude', () => {
  const metrics = computeClassificationMetrics([
    { actual: true, predicted: true },
    { actual: true, predicted: true },
    { actual: true, predicted: false },
    { actual: false, predicted: true },
    { actual: false, predicted: false },
    { actual: false, predicted: false },
  ]);
  assert.equal(metrics.total, 6);
  assert.equal(metrics.tp, 2);
  assert.equal(metrics.fn, 1);
  assert.equal(metrics.fp, 1);
  assert.equal(metrics.tn, 2);
  assert.ok(Math.abs(metrics.precision - 2 / 3) < 1e-12);
  assert.ok(Math.abs(metrics.recall - 2 / 3) < 1e-12);
  assert.ok(Math.abs(metrics.f1 - 2 / 3) < 1e-12);
  assert.ok(Math.abs(metrics.accuracy - 4 / 6) < 1e-12);
});

test('computeClassificationMetrics gère les divisions par zéro et un jeu vide', () => {
  const empty = computeClassificationMetrics([]);
  assert.deepEqual(empty, {
    total: 0,
    tp: 0,
    fp: 0,
    tn: 0,
    fn: 0,
    precision: 0,
    recall: 0,
    f1: 0,
    accuracy: 0,
  });
  const allNegatives = computeClassificationMetrics([
    { actual: false, predicted: false },
    { actual: false, predicted: false },
  ]);
  assert.equal(allNegatives.precision, 0);
  assert.equal(allNegatives.recall, 0);
  assert.equal(allNegatives.f1, 0);
  assert.equal(allNegatives.accuracy, 1);
  const falsePositives = computeClassificationMetrics([{ actual: false, predicted: true }]);
  assert.equal(falsePositives.fp, 1);
  assert.equal(falsePositives.f1, 0);
});

test('median et quantile (R-7) gèrent pair, impair, vide et valeurs non finies', () => {
  assert.equal(median([]), null);
  assert.equal(median([5]), 5);
  assert.equal(median([3, 1, 2]), 2);
  assert.equal(median([1, 2, 3, 4]), 2.5);
  assert.equal(quantile([1, 2, 3, 4], 0.25), 1.75);
  assert.equal(quantile([1, 2, 3, 4], 0.75), 3.25);
  assert.equal(quantile([], 0.5), null);
  assert.equal(median([1, Number.NaN, 3, Number.POSITIVE_INFINITY]), 2);
});

test('summarizeTimings calcule min, max, moyenne, médiane et IQR', () => {
  const summary = summarizeTimings([10, 20, 30, 40]);
  assert.deepEqual(summary, {
    n: 4,
    min: 10,
    max: 40,
    mean: 25,
    median: 25,
    q1: 17.5,
    q3: 32.5,
    iqr: 15,
  });
  const single = summarizeTimings([42]);
  assert.equal(single?.median, 42);
  assert.equal(single?.iqr, 0);
  assert.equal(summarizeTimings([]), null);
});

test('formatMarkdownTable échappe les pipes et les retours ligne', () => {
  const table = formatMarkdownTable(['Nom', 'Valeur'], [['a|b', 'ligne 1\nligne 2']]);
  assert.equal(table, ['| Nom | Valeur |', '| --- | --- |', '| a\\|b | ligne 1 ligne 2 |'].join('\n'));
  assert.equal(formatMarkdownTable([], []), '');
  assert.equal(formatMetric(1 / 3, 3), '0.333');
  assert.equal(formatMetric(null), 'n/a');
});

test('falsePositiveRate ne compte que les négatifs mal classés', () => {
  assert.equal(falsePositiveRate([]), 0);
  assert.equal(falsePositiveRate([{ actual: true, predicted: true }]), 0);
  // 1 faux positif sur 2 négatifs (1 FP + 1 TN)
  assert.equal(falsePositiveRate([
    { actual: false, predicted: true },
    { actual: false, predicted: false },
    { actual: true, predicted: true },
  ]), 0.5);
  // aucun négatif : taux défini à 0 plutôt que NaN
  assert.equal(falsePositiveRate([{ actual: true, predicted: false }]), 0);
  // tous les négatifs signalés
  assert.equal(falsePositiveRate([
    { actual: false, predicted: true },
    { actual: false, predicted: true },
  ]), 1);
});

test('medianTimeToFirstCrash ignore les cibles sans crash', () => {
  assert.equal(medianTimeToFirstCrash([]), null);
  assert.equal(medianTimeToFirstCrash([null, undefined]), null);
  assert.equal(medianTimeToFirstCrash([null, 120]), 120);
  assert.equal(medianTimeToFirstCrash([100, null, 300, 200]), 200);
  assert.equal(medianTimeToFirstCrash([100, 200]), 150);
  assert.equal(medianTimeToFirstCrash([Number.NaN, Number.POSITIVE_INFINITY, 42]), 42);
});

test('countFoundStatuses agrège oui/partiel/non', () => {
  assert.deepEqual(countFoundStatuses([]), { oui: 0, partiel: 0, non: 0 });
  assert.deepEqual(
    countFoundStatuses(['oui', 'non', 'oui', 'partiel', 'non', 'non']),
    { oui: 2, partiel: 1, non: 3 },
  );
});
