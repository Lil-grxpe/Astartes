import test from 'node:test';
import assert from 'node:assert/strict';
import type { AuditRunResult } from '../types/audit';
import { formatReproducerScript, formatSarifReport } from './exportFormats';

const SAMPLE_AUDIT: AuditRunResult = {
  id: 'audit-export-test-1',
  projectName: 'Checkout',
  createdAt: '2026-01-01T00:00:00.000Z',
  language: 'typescript',
  profile: 'targeted',
  providerId: 'local',
  modelId: 'none',
  targetFunction: 'calculateCheckoutTotal',
  suspicionNotes: 'Discount edge case',
  sourceCode: 'export function calculateCheckoutTotal(x: number) { return x; }',
  architectureRaw: 'Checkout -> Pricing',
  parsedArchitecture: { rawInput: 'Checkout -> Pricing', nodes: [], edges: [] },
  sandboxToolsInstalled: [],
  provisionSteps: [],
  generatedTestCode: 'export const ok = true;',
  scenarios: [],
  testResults: [],
  bugReports: [
    {
      id: 'bug-1',
      testId: 'test-discount-negative',
      title: 'Negative total on stacked coupon',
      severity: 'elevee',
      category: 'logic',
      affectedFunction: 'calculateCheckoutTotal',
      dependencyImpact: ['Pricing'],
      rootCause: 'Discount is not clamped to zero.',
      reproductionSteps: ['Apply VIP50 twice'],
      failingInput: 'VIP50',
      observedBehavior: 'Returns -10',
      expectedBehavior: 'Returns 0',
      recommendedPatch: 'Clamp total with Math.max(0, total).',
      confidenceNote: 'Reproduced in sandbox.',
    },
  ],
  executiveSummary: 'One high-severity logic defect reproduced.',
  rawRunnerOutput: 'FAIL test-discount-negative',
  exitCode: 1,
  totalDurationMs: 25,
};

test('formatSarifReport produces valid OASIS SARIF 2.1.0 payload', () => {
  const sarifText = formatSarifReport(SAMPLE_AUDIT);
  const parsed = JSON.parse(sarifText) as {
    version: string;
    runs: Array<{ tool: { driver: { name: string; rules: unknown[] } }; results: unknown[] }>;
  };

  assert.equal(parsed.version, '2.1.0');
  assert.equal(parsed.runs[0].tool.driver.name, 'Jedi');
  assert.equal(parsed.runs[0].tool.driver.rules.length, SAMPLE_AUDIT.bugReports.length);
  assert.equal(parsed.runs[0].results.length, SAMPLE_AUDIT.bugReports.length);
});

test('formatReproducerScript produces standalone bash repro.sh with chmod 0444 and test filter', () => {
  const bug = SAMPLE_AUDIT.bugReports[0];
  const script = formatReproducerScript(SAMPLE_AUDIT, bug);
  assert.ok(script.startsWith('#!/usr/bin/env bash'));
  assert.ok(script.includes('chmod 0444'));
  assert.ok(script.includes(bug.testId));
  assert.ok(script.includes('JEDI_RANDOM_SEED='));
});

test('formatReproducerScript emits consistent C harness filename for binary audits', () => {
  const bug = SAMPLE_AUDIT.bugReports[0];
  const script = formatReproducerScript({ ...SAMPLE_AUDIT, language: 'binary' }, bug);
  assert.ok(script.includes('> "target_disasm.asm"'));
  assert.ok(script.includes('> "test_target.c"'));
  assert.ok(script.includes('gcc -Wall -g -fsanitize=address,undefined test_target.c'));
  assert.ok(!script.includes('target.ts'));
  assert.ok(!script.includes('target.test.ts'));
});
