import test from 'node:test';
import assert from 'node:assert/strict';
import { generateCandidateMutants, runMutationTestingInSandbox } from './mutationTester.ts';

test('generateCandidateMutants produces targeted operators in target function', () => {
  const src = `export function clampPositive(x: number): number {\n  if (x <= 0) {\n    return 0;\n  }\n  return x + 1;\n}`;
  const muts = generateCandidateMutants(src, 'typescript', 'clampPositive', 4);
  assert.ok(muts.length >= 2);
  assert.equal(muts[0].operator, 'REL_LTE_TO_LT');
});

test('runMutationTestingInSandbox kills mutants covered by strong assertions', async () => {
  const src = `export function adjustScore(x: number): number {\n  if (x < 0) {\n    return -1;\n  }\n  if (x > 100) {\n    return 200;\n  }\n  return x + 10;\n}`;
  const testCode = `import test from 'node:test';
import assert from 'node:assert/strict';
import { adjustScore } from './target.ts';

test('[SC-01] borne zero exact', () => {
  assert.equal(adjustScore(0), 10);
  assert.equal(adjustScore(-1), -1);
});

test('[SC-02] borne 100 et calcul', () => {
  assert.equal(adjustScore(100), 110);
  assert.equal(adjustScore(101), 200);
  assert.equal(adjustScore(42), 52);
});`;

  const report = await runMutationTestingInSandbox({
    language: 'typescript',
    sourceCode: src,
    testCode,
    targetFunction: 'adjustScore',
    scenarios: [],
    maxMutants: 4,
  });

  assert.ok(report.totalMutants >= 2);
  assert.ok(report.killed >= 1);
  assert.ok(report.mutationScorePct > 0);
});
