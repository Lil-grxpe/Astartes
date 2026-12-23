import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import type { SoftwareProject } from '../src/types/architecture.ts';
import type { AuditRunResult } from '../src/types/audit.ts';
import { formatMarkdownReport } from '../src/utils/exportFormats.ts';
import { getFirecrawlConfig, saveFirecrawlConfig } from './deepWebResearch.ts';
import { generateAuditDiagrams } from './diagramGenerator.ts';
import { JediStore } from './storage.ts';
import { attachWebSurfaceToProject, extractWebRoutesFromFiles } from './webRouteExtractor.ts';

test('webRouteExtractor extracts Express and OpenAPI routes and attaches WebSurface', () => {
  const files = [
    {
      path: 'src/routes/orders.ts',
      content: `
        import express from 'express';
        const router = express.Router();
        router.post('/api/orders/refund', requireAuth, async (req, res) => res.json({ ok: true }));
        router.get('/api/health', (req, res) => res.send('ok'));
      `,
    },
    {
      path: 'openapi.json',
      content: JSON.stringify({
        openapi: '3.0.3',
        paths: {
          '/v1/tokens': {
            post: { operationId: 'issueToken', security: [{ bearerAuth: [] }] },
          },
        },
      }),
    },
  ];

  const extracted = extractWebRoutesFromFiles(files);
  assert.equal(extracted.openApiSpec, true);
  assert.ok(extracted.routes.some((r) => r.method === 'POST' && r.path === '/api/orders/refund' && r.authGuarded));
  assert.ok(extracted.routes.some((r) => r.method === 'POST' && r.path === '/v1/tokens'));

  const baseProject: SoftwareProject = {
    id: 'proj-web-1',
    name: 'Orders API',
    language: 'TypeScript',
    description: 'Service test',
    strata: [{ id: 'api', label: 'API', order: 0, description: 'Routes HTTP' }],
    nodes: [],
    edges: [],
    createdAt: new Date().toISOString(),
  };

  const enriched = attachWebSurfaceToProject(baseProject, files);
  assert.ok(enriched.webSurface);
  assert.ok(enriched.webSurface.routes.length >= 3);
});

test('diagramGenerator & formatMarkdownReport emit Source-to-Sink, Sequence, State Comparison, and CVE sections', () => {
  const sampleRun: AuditRunResult = {
    id: 'run-test-1',
    createdAt: '2026-12-13T00:00:00.000Z',
    projectName: 'Refund Gateway',
    targetFunction: 'processRefund',
    suspicionNotes: 'Vérifier montants négatifs sur processRefund',
    language: 'typescript',
    profile: 'targeted',
    providerId: 'gemini',
    modelId: 'gemini-3-flash-preview',
    sourceCode: 'export function processRefund(amount: number) { return amount; }',
    architectureRaw: 'httpEntry -> processRefund',
    generatedTestCode: 'test("negative amount", () => {});',
    parsedArchitecture: {
      rawInput: 'httpEntry -> processRefund',
      nodes: [
        { id: 'n1', name: 'httpEntry', kind: 'function', file: 'api.ts', riskNote: 'entry' },
        { id: 'n2', name: 'processRefund', kind: 'function', file: 'refund.ts', riskNote: 'sink' },
      ],
      edges: [{ from: 'n1', to: 'n2', relation: 'calls', critical: true }],
    },
    sandboxToolsInstalled: [],
    provisionSteps: [],
    scenarios: [],
    testResults: [
      {
        id: 'T1',
        title: 'negative_amount_bypass',
        category: 'security',
        status: 'failed',
        durationMs: 12,
        stdout: '',
        stderr: 'Expected error on -500',
        errorMessage: 'Accepted negative refund',
      },
    ],
    bugReports: [
      {
        id: 'BUG-01',
        title: 'Negative refund accepted',
        severity: 'critique',
        category: 'Business Logic',
        affectedFunction: 'processRefund',
        failingInput: '{"amount": -500}',
        expectedBehavior: 'Throw validation error',
        observedBehavior: 'Credited +500',
        rootCause: 'Missing amount <= 0 check',
        reproductionSteps: ['Call processRefund(-500)'],
        dependencyImpact: ['ledger.credit'],
        recommendedPatch: 'if (amount <= 0) throw new Error("invalid");',
        testId: 'T1',
        confidenceNote: 'Reproduced in sandbox',
      },
    ],
    patchVerifications: {
      'BUG-01': {
        bugId: 'BUG-01',
        verified: true,
        gate1CounterExampleFixed: true,
        gate2RegressionSuitePassed: true,
        gate3DifferentialFuzzPassed: true,
        beforePassed: 0,
        beforeFailed: 1,
        afterPassed: 2,
        afterFailed: 0,
        durationMs: 25,
        rawOutput: 'OK',
        patchedSourceCode: 'export function processRefund(amount: number) { if (amount <= 0) throw new Error("invalid"); return amount; }',
      },
    },
    cveFindings: [
      {
        cveId: 'CVE-2024-99999',
        packageName: 'express',
        ecosystem: 'npm',
        severity: 'elevee',
        cvssScore: 7.5,
        cweIds: ['CWE-601'],
        summary: 'Sample advisory match',
        certainty: 'probable',
        sourceEngine: 'osv',
        references: ['https://osv.dev'],
        codeComparison: 'Unvalidated parameter forwarded to redirect.',
      },
    ],
    executiveSummary: 'Faille critique de logique métier reproduite en sandbox.',
    rawRunnerOutput: 'FAIL T1',
    exitCode: 1,
    totalDurationMs: 120,
  };

  const diagrams = generateAuditDiagrams(sampleRun);
  assert.equal(diagrams.length, 3);
  assert.deepEqual(
    diagrams.map((d) => d.kind),
    ['source_to_sink', 'sequence', 'state_comparison'],
  );
  assert.ok(diagrams[0].mermaidCode.includes('flowchart'));
  assert.ok(diagrams[1].mermaidCode.includes('sequenceDiagram'));
  assert.ok(diagrams[2].mermaidCode.includes('Avant Patch'));

  sampleRun.diagrams = diagrams;
  const md = formatMarkdownReport(sampleRun);
  assert.ok(md.includes('CVE-2024-99999'));
  assert.ok(md.includes('```mermaid'));
  assert.ok(md.includes('VALIDÉ EN SANDBOX'));
});

test('JediStore persists Firecrawl config and Atlas projects/node codes/renames across instances', async () => {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'jedi-fusion-store-'));
  const store1 = new JediStore(tmpDir);
  try {
    saveFirecrawlConfig({ apiUrl: 'http://127.0.0.1:4002/', apiKey: 'fc-local', enabled: true }, store1);
    const project: SoftwareProject = {
      id: 'atlas-test-1',
      name: 'Binary Firmware',
      language: 'ELF',
      description: 'Test persistence',
      strata: [{ id: 's1', label: 'Core', order: 0, description: 'Core text' }],
      nodes: [
        {
          id: 'n1',
          name: 'parse_frame',
          path: 'bin#text',
          stratumId: 's1',
          kind: 'service',
          loc: 20,
          exports: ['parse_frame'],
          summary: 'Parses frame',
          hasFullCode: true,
          codeLanguage: 'c',
        },
      ],
      edges: [],
      createdAt: new Date().toISOString(),
    };
    store1.saveAtlasProject(project, { n1: 'int parse_frame(void) { return 0; }' });
    store1.saveAtlasAiRenames(project.id, [
      {
        nodeId: 'n1',
        suggestedName: 'parse_frame_safe',
        confidence: 'haute',
        rationale: 'Validates header frame length',
        roleTag: 'parser',
      },
    ]);
    store1.close();

    const store2 = new JediStore(tmpDir);
    const cfg = getFirecrawlConfig(store2);
    assert.equal(cfg.apiUrl, 'http://127.0.0.1:4002');
    assert.equal(cfg.apiKey, 'fc-local');
    assert.equal(cfg.enabled, true);

    const loaded = store2.getAtlasProject(project.id);
    assert.ok(loaded);
    assert.equal(loaded.name, 'Binary Firmware');
    assert.equal(store2.getAtlasNodeCode(project.id, 'n1'), 'int parse_frame(void) { return 0; }');
    assert.equal(store2.getAtlasAiRenames(project.id).n1.suggestedName, 'parse_frame_safe');
    store2.close();
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
});
