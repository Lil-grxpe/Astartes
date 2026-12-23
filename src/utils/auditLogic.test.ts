import test from 'node:test';
import assert from 'node:assert/strict';
import {
  analyzeStaticMetrics,
  applyTargetFunctionPatch,
  computeTestStats,
  detectLanguageFromCode,
  extractArchitectureEgoGraph,
  extractFunctionCandidates,
  formatBugReportMarkdown,
  mergeCoverageTests,
  parseArchitectureContext,
  validateAuditInput,
} from './auditLogic';
import type { AuditRunResult } from '../types/audit';

test('validateAuditInput rejects empty project name, short code, or missing target function', () => {
  const emptyRes = validateAuditInput({
    projectName: '',
    sourceCode: 'const x = 1;',
    targetFunction: '',
  });
  assert.equal(emptyRes.valid, false);
  assert.equal(emptyRes.errors.length, 3);

  const validRes = validateAuditInput({
    projectName: 'Billing Engine',
    sourceCode: 'export function calculateTotal(a: number) { return a * 1.2; }',
    targetFunction: 'calculateTotal',
  });
  assert.equal(validRes.valid, true);
  assert.equal(validRes.errors.length, 0);
});

test('detectLanguageFromCode identifies TypeScript, Python, C, and JavaScript', () => {
  assert.equal(
    detectLanguageFromCode('export function sum(a: number, b: number): number { return a + b; }'),
    'typescript',
  );
  assert.equal(
    detectLanguageFromCode('def verify_token(payload: dict) -> bool:\n    return True'),
    'python',
  );
  assert.equal(
    detectLanguageFromCode('#include <stdlib.h>\nint ring_push(int *buf, int len) { return 0; }'),
    'c',
  );
  assert.equal(
    detectLanguageFromCode('function greet(name) { return "hi " + name; }'),
    'javascript',
  );
});

test('extractFunctionCandidates finds functions across JS/TS, Python, and C', () => {
  const tsFns = extractFunctionCandidates(
    'export async function processOrder(id: string) {}\nconst helper = (x: number) => x;',
    'typescript',
  );
  assert.deepEqual(tsFns, ['processOrder', 'helper']);

  const pyFns = extractFunctionCandidates(
    'def __init__(self):\n    pass\ndef verify_claims(token):\n    return True',
    'python',
  );
  assert.deepEqual(pyFns, ['verify_claims']);

  const cFns = extractFunctionCandidates(
    'int ring_buffer_push(RingBuffer *rb, int val) {\n  return 0;\n}',
    'c',
  );
  assert.deepEqual(cFns, ['ring_buffer_push']);
});

test('analyzeStaticMetrics computes cyclomatic complexity and risk hotspots', () => {
  const code = `export function calc(x: number, total: number) {
  if (x > 0 && total > 0) {
    return total / x;
  }
  return 0;
}`;
  const metrics = analyzeStaticMetrics(code, 'typescript');
  assert.equal(metrics.totalLines, 6);
  assert.ok(metrics.cyclomaticComplexity >= 3);
  assert.ok(metrics.riskHotspots.length >= 1);
});

test('applyTargetFunctionPatch cleanly replaces target function in TS (including object return types) and Python', () => {
  const tsSrc = `export interface Item { price: number; }\nexport function calc(x: number): { total: number; ok: boolean } {\n  return { total: x - 10, ok: true };\n}\n`;
  const patchedTs = applyTargetFunctionPatch(
    tsSrc,
    'calc',
    `export function calc(x: number): { total: number; ok: boolean } {\n  return { total: Math.max(0, x - 10), ok: true };\n}`,
  );
  assert.ok(patchedTs && patchedTs.includes('Math.max(0, x - 10)'));
  assert.ok(!patchedTs?.includes('return { total: x - 10'));
  assert.ok(patchedTs && patchedTs.includes('export interface Item'));

  const pySrc = `import time\n\ndef verify(tok: str) -> bool:\n    return True\n`;
  const patchedPy = applyTargetFunctionPatch(
    pySrc,
    'verify',
    `def verify(tok: str) -> bool:\n    if not tok:\n        raise ValueError("empty")\n    return True`,
  );
  assert.ok(patchedPy && patchedPy.includes('raise ValueError'));
  assert.ok(patchedPy && patchedPy.includes('import time'));
});

test('parseArchitectureContext parses JSON graphs and arrow text notation', () => {
  const jsonInput = JSON.stringify({
    summary: 'Module de paiement',
    nodes: [
      { id: 'calculateOrderTotal', kind: 'function', riskNote: 'Suspect' },
      { id: 'taxService', kind: 'external' },
    ],
    edges: [{ from: 'calculateOrderTotal', to: 'taxService', relation: 'requiert taux TVA', critical: true }],
  });
  const jsonCtx = parseArchitectureContext(jsonInput, 'calculateOrderTotal');
  assert.equal(jsonCtx.nodes.length, 2);
  assert.equal(jsonCtx.edges.length, 1);
  assert.equal(jsonCtx.edges[0].critical, true);

  const arrowInput = `checkoutController -> calculateOrderTotal : transmet panier\ncalculateOrderTotal -> redisCouponCache : lit remises (critique)`;
  const arrowCtx = parseArchitectureContext(arrowInput, 'calculateOrderTotal');
  assert.equal(arrowCtx.nodes.length, 3);
  assert.equal(arrowCtx.edges.length, 2);
  assert.equal(arrowCtx.edges[1].critical, true);
});

test('extractArchitectureEgoGraph slices large architecture JSON to local k-hop neighborhood', () => {
  const nodes = Array.from({ length: 20 }, (_, i) => ({
    id: `svc_${i}`,
    name: `svc_${i}`,
    kind: 'module' as const,
  }));
  nodes.push({ id: 'targetFn', name: 'targetFn', kind: 'module' as const });
  const edges = [
    { from: 'svc_0', to: 'targetFn', relation: 'appelle' },
    { from: 'targetFn', to: 'svc_1', relation: 'lit', critical: true },
    { from: 'svc_1', to: 'svc_2', relation: 'écrit', critical: true },
    { from: 'svc_10', to: 'svc_11', relation: 'indépendant' },
    { from: 'svc_12', to: 'svc_13', relation: 'indépendant' },
  ];
  const ego = extractArchitectureEgoGraph({ rawInput: '{}', nodes, edges }, 'targetFn', 2);
  assert.equal(ego.sliced, true);
  assert.equal(ego.totalNodesInFullGraph, 21);
  assert.equal(ego.nodes.length, 4);
  assert.ok(!ego.nodes.some((n) => n.id === 'svc_10'));
});

test('mergeCoverageTests deduplicates imports when appending TS coverage gap tests', () => {
  const existing = `import test from 'node:test';\nimport assert from 'node:assert/strict';\nimport { fn } from './target.ts';\ntest('[SC-01] ok', () => {});`;
  const additional = `import test from 'node:test';\nimport { fn } from './target.ts';\ntest('[COV-01] branch', () => { assert.equal(fn(), 1); });`;
  const merged = mergeCoverageTests('typescript', existing, additional);
  assert.equal(merged.match(/from 'node:test'/g)?.length, 1);
  assert.ok(merged.includes('[COV-01]'));
});

test('computeTestStats computes pass/fail counts and failureRate accurately', () => {
  const stats = computeTestStats([
    { id: '1', title: 't1', category: 'nominal', status: 'passed', durationMs: 12, stdout: '', stderr: '' },
    { id: '2', title: 't2', category: 'boundary', status: 'failed', durationMs: 8, stdout: '', stderr: '' },
    { id: '3', title: 't3', category: 'security', status: 'timeout', durationMs: 5000, stdout: '', stderr: '' },
  ]);
  assert.equal(stats.total, 3);
  assert.equal(stats.passed, 1);
  assert.equal(stats.failed, 1);
  assert.equal(stats.timedOutOrErrored, 1);
  assert.equal(stats.failingTotal, 2);
  assert.equal(stats.failureRate, 67);
  assert.equal(stats.totalDurationMs, 5020);
});

test('formatBugReportMarkdown produces complete report with sorted severities', () => {
  const sample: AuditRunResult = {
    id: 'run-1',
    projectName: 'CheckoutCore',
    createdAt: '2026-12-13T10:00:00.000Z',
    language: 'typescript',
    profile: 'pbt_fuzz',
    providerId: 'google',
    modelId: 'gemini-4-hydrogen',
    targetFunction: 'calculateOrderTotal',
    suspicionNotes: 'Dépassement de remise',
    sourceCode: 'export function calculateOrderTotal() {}',
    architectureRaw: '',
    parsedArchitecture: { rawInput: '', nodes: [], edges: [] },
    sandboxToolsInstalled: ['node:test', 'tsx'],
    provisionSteps: [],
    generatedTestCode: '',
    scenarios: [],
    testResults: [
      { id: 'SC-01', title: 'Nominal', category: 'nominal', status: 'passed', durationMs: 5, stdout: '', stderr: '' },
      { id: 'SC-02', title: 'Remise négative', category: 'boundary', status: 'failed', durationMs: 7, stdout: '', stderr: '' },
    ],
    bugReports: [
      {
        id: 'BUG-1',
        testId: 'SC-02',
        title: 'Total négatif autorisé',
        severity: 'critique',
        category: 'Validation des bornes',
        affectedFunction: 'calculateOrderTotal',
        dependencyImpact: ['paymentGateway'],
        rootCause: 'Aucune borne inférieure sur la remise.',
        reproductionSteps: ['Appeler avec remise = 200%'],
        failingInput: 'discountPercent = 200',
        observedBehavior: 'Retourne -50.00',
        expectedBehavior: 'Lève une erreur ou borne à 0',
        recommendedPatch: 'if (discount > 100) throw new Error("Invalid");',
        confidenceNote: 'Confirmé par échec unitaire SC-02',
      },
    ],
    executiveSummary: '1 faille critique confirmée.',
    rawRunnerOutput: '',
    exitCode: 1,
    totalDurationMs: 12,
  };

  const md = formatBugReportMarkdown(sample);
  assert.match(md, /CheckoutCore/);
  assert.match(md, /Total négatif autorisé \[CRITIQUE\]/);
  assert.match(md, /1\/2 tests réussis/);
});
