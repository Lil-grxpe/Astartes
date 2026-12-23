import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { runCoverageGuidedFuzzing } from './fuzzEngine';
import { JediStore } from './storage';

test('runCoverageGuidedFuzzing discovers and shrinks real TypeScript counter-examples with V8 coverage', async () => {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'jedi-fuzz-ts-'));
  const store = new JediStore(tmpDir);
  try {
    const buggyTs = `
export interface Item {
  price: number;
  qty: number;
}

export function calculateTotal(items: Item[], coupon?: string): { total: number } {
  let sum = 0;
  for (const item of items) {
    sum += item.price * item.qty;
  }
  if (coupon === 'VIP50') {
    sum = sum * 0.5;
  }
  return { total: sum };
}
`;

    const report = await runCoverageGuidedFuzzing({
      projectName: 'FuzzCheckout',
      language: 'typescript',
      sourceCode: buggyTs,
      targetFunction: 'calculateTotal',
      budgetMs: 1200,
      maxExecutions: 120,
      seed: 42,
      store,
    });

    assert.ok(report.totalExecutions >= 20, `Expected >=20 executions, got ${report.totalExecutions}`);
    assert.ok(report.peakLineCoveragePct > 50, `Expected >50% coverage, got ${report.peakLineCoveragePct}`);
    assert.ok(report.counterExamples.length >= 1, 'Expected fuzzer to discover negative/null/NaN failure');
    assert.ok(report.newSeedsPersisted >= 1, 'Expected interesting seeds persisted to SQLite/CAS');

    // Second run should reload persisted seeds from CAS corpus
    const report2 = await runCoverageGuidedFuzzing({
      projectName: 'FuzzCheckout',
      language: 'typescript',
      sourceCode: buggyTs,
      targetFunction: 'calculateTotal',
      budgetMs: 600,
      maxExecutions: 50,
      seed: 42,
      store,
    });
    assert.ok(report2.corpusInitialSize > report.corpusInitialSize);
  } finally {
    store.close();
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
});

test('runCoverageGuidedFuzzing discovers real Python ZeroDivisionError and shrinks input', async () => {
  const buggyPy = `
def compute_ratio(total: int, count: int) -> float:
    if total < 0:
        return 0.0
    return total / count
`;

  const report = await runCoverageGuidedFuzzing({
    projectName: 'PyRatio',
    language: 'python',
    sourceCode: buggyPy,
    targetFunction: 'compute_ratio',
    budgetMs: 1200,
    maxExecutions: 100,
    seed: 7,
    store: null,
  });

  assert.ok(report.totalExecutions >= 15);
  assert.ok(report.peakLineCoveragePct > 60);
  assert.ok(
    report.counterExamples.some((ce) => ce.errorType === 'ZeroDivisionError' || ce.errorType === 'TypeError'),
    `Expected ZeroDivisionError or TypeError, got ${JSON.stringify(report.counterExamples)}`,
  );
});
