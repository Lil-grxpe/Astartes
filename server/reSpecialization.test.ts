import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { formatCompactToolSchemas, formatPlaybooksForPrompt, selectRePlaybooks } from './rePlaybooks.ts';
import { parseReCorpusSourceManifest, ReKnowledgeBase } from './reKnowledgeBase.ts';
import {
  BUILTIN_EVAL_CASES,
  evaluateTrajectoriesAgainstSuite,
  extractTrajectoriesFromRuns,
  loadEvalSuiteFromDirectory,
  runExecutableEvalCase,
} from './reTrajectoryEval.ts';
import { dispatchSubagents } from './subagentDispatcher.ts';
import type { AuditRunResult } from '../src/types/audit.ts';

test('Playbooks RE et schémas compacts pour providers non-Google', () => {
  const playbooks = selectRePlaybooks('patch diff v1 v2 puis AFL++ harness crash', 3);
  assert.ok(playbooks.some((p) => p.id === 'patch_diff'));
  assert.ok(playbooks.some((p) => p.id === 'harness_fuzz'));
  const formatted = formatPlaybooksForPrompt(playbooks);
  assert.ok(formatted.includes('PLAYBOOKS RE ACTIFS'));
  assert.ok(formatted.includes('arrêt:'));

  const schemas = formatCompactToolSchemas(
    [
      {
        name: 'diff_binaries',
        description: 'Compare deux versions d’un binaire.',
        parameters: {
          properties: { binaryPathA: { type: 'string' }, binaryPathB: { type: 'string' }, useGhidra: { type: 'boolean' } },
          required: ['binaryPathA', 'binaryPathB'],
        },
      },
    ],
    [{ name: 'r2', tools: [{ name: 'disasm', description: 'Désassemble une fonction' }] }],
  );
  assert.ok(
    schemas.includes('diff_binaries(binaryPathA*: string, binaryPathB*: string, useGhidra: boolean)'),
  );
  assert.ok(schemas.includes('Compare deux versions'));
  assert.ok(schemas.includes('MCP r2: disasm'));
});

test('RAG local SQLite FTS5 : seed, recherche BM25, et import Markdown', async () => {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'jedi-re-kb-'));
  const dbPath = path.join(tmpDir, 'kb.sqlite');
  const mdPath = path.join(tmpDir, 'writeup.md');
  const kb = new ReKnowledgeBase(dbPath);
  try {
    assert.ok(kb.count() >= 8);
    const heapHits = kb.search({ query: 'tcache safe-linking', limit: 3 });
    assert.ok(heapHits.length >= 1);
    assert.equal(heapHits[0].id, 'kb-uaf-tcache');
    assert.ok(heapHits[0].source.length > 0);

    await fs.writeFile(
      mdPath,
      '# Bypass parser PDF Adobe\nUn débordement entier dans le champ length de la table xref permet un heap overflow avant memcpy.\n',
      'utf8',
    );
    const imported = kb.importMarkdownFile(mdPath, { category: 'writeup', tags: ['pdf', 'adobe', 'cwe-190'] });
    assert.equal(imported, 1);
    const pdfHits = kb.search({ query: 'Adobe xref', category: 'writeup', limit: 2 });
    assert.equal(pdfHits.length, 1);
    assert.ok(pdfHits[0].title.includes('PDF'));

    const corpusDir = path.join(tmpDir, 'corpus');
    await fs.mkdir(corpusDir, { recursive: true });
    await fs.writeFile(
      path.join(corpusDir, 'note.md'),
      '# Synacktiv heap tip\nVérifier les chunks unsorted bin et tcache avant toute exploitation glibc.\n',
      'utf8',
    );
    const dirImp = kb.importCorpusDirectory(corpusDir, { category: 'writeup', tags: ['synacktiv'] });
    assert.equal(dirImp.files, 1);
    assert.equal(dirImp.entries, 1);
    assert.ok(kb.count() >= 16);
  } finally {
    kb.close();
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
});

test('RAG local : import URL sûr (Markdown/HTML/redirections), cache et manifeste', async () => {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'jedi-re-url-'));
  const dbPath = path.join(tmpDir, 'kb.sqlite');
  const cacheDir = path.join(tmpDir, 'cache');
  const server = http.createServer((req, res) => {
    if (req.url === '/writeup.md') {
      res.writeHead(200, { 'Content-Type': 'text/markdown; charset=utf-8' });
      res.end(
        '# Parser PDF Adobe\nUn débordement entier dans le champ xref permet un heap overflow avant memcpy sur le parser PDF.\n',
      );
      return;
    }
    if (req.url === '/page.html') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(
        '<!doctype html><html><head><title>Veille HTML</title></head><body><h1>Format string</h1>' +
          '<p>Une faille de format string dans le journaliseur permet une lecture mémoire via %p et une écriture via %n.</p>' +
          '<p>Vérifier aussi la pile avec le parseur de messages.</p></body></html>',
      );
      return;
    }
    if (req.url === '/redirect-doc') {
      res.writeHead(302, { Location: '/writeup.md' });
      res.end();
      return;
    }
    if (req.url === '/redirect-metadata') {
      res.writeHead(302, { Location: 'http://169.254.169.254/latest/meta-data/' });
      res.end();
      return;
    }
    res.writeHead(404);
    res.end('not found');
  });
  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => resolve());
  });
  const { port } = server.address() as AddressInfo;
  const kb = new ReKnowledgeBase(dbPath);
  try {
    const mdUrl = `http://127.0.0.1:${port}/writeup.md`;
    // HTTP local refusé par défaut (anti-SSRF)
    await assert.rejects(() => kb.importUrl(mdUrl), /locales ou privées|autorisées/i);

    const res = await kb.importUrl(mdUrl, {
      category: 'writeup',
      tags: ['adobe', 'pdf'],
      cacheDir,
      allowLocal: true,
    });
    assert.equal(res.entries, 1);
    assert.equal(res.category, 'writeup');
    assert.ok(res.tags.includes('adobe'));
    assert.ok(res.cachedFile);
    await fs.access(res.cachedFile);
    const pdfHits = kb.search({ query: 'Adobe xref PDF', category: 'writeup', limit: 3 });
    assert.ok(pdfHits.some((h) => h.source === mdUrl && h.title.includes('PDF')));

    // HTML → titres Markdown + texte lisible
    const htmlRes = await kb.importUrl(`http://127.0.0.1:${port}/page.html`, {
      category: 'writeup',
      tags: ['html'],
      allowLocal: true,
    });
    assert.ok(htmlRes.entries >= 1);
    const htmlHits = kb.search({ query: 'format string journaliseur', limit: 5 });
    assert.ok(htmlHits.some((h) => h.title.includes('Format string') && h.body.includes('%p')));

    // Redirection locale valide suivie
    const redirRes = await kb.importUrl(`http://127.0.0.1:${port}/redirect-doc`, { allowLocal: true });
    assert.ok(redirRes.entries >= 1);
    assert.ok(redirRes.finalUrl.endsWith('/writeup.md'));

    // Redirection vers link-local/metadata bloquée à chaque saut
    await assert.rejects(
      () => kb.importUrl(`http://127.0.0.1:${port}/redirect-metadata`, { allowLocal: true }),
      /metadata|link-local/i,
    );

    // Manifeste : parser + import multi-sources avec échec isolé
    const parsed = parseReCorpusSourceManifest(
      '# comment\nhttps://example.org/a.md\nfuzzing|afl,harness|Doc AFL|https://example.org/b.md',
    );
    assert.equal(parsed.length, 2);
    assert.equal(parsed[0].category, 'writeup');
    assert.deepEqual(parsed[1].tags, ['afl', 'harness']);
    const manifestPath = path.join(tmpDir, 'urls.txt');
    await fs.writeFile(
      manifestPath,
      [
        '# cat|tags|titre|url',
        `writeup|html,test|Page HTML|http://127.0.0.1:${port}/page.html`,
        `fuzzing|afl,test|Doc MD|http://127.0.0.1:${port}/writeup.md`,
        'writeup|test|Lien mort|http://127.0.0.1:1/missing.md',
      ].join('\n'),
      'utf8',
    );
    const manifestRes = await kb.importUrlManifest(manifestPath, {
      allowLocal: true,
      cacheDir,
      concurrency: 2,
      timeoutMs: 1500,
    });
    assert.equal(manifestRes.totalSources, 3);
    assert.equal(manifestRes.importedSources, 2);
    assert.equal(manifestRes.failedSources, 1);
    assert.ok(manifestRes.entries >= 2);
    assert.equal(manifestRes.failures.length, 1);
  } finally {
    kb.close();
    await new Promise<void>((resolve) => {
      server.close(() => resolve());
      server.closeAllConnections?.();
    });
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
});

test('Sous-agent re-specialist intégré à dispatchSubagents', async () => {
  const res = await dispatchSubagents({
    runId: 're-spec-test',
    language: 'c',
    sourceCode: 'int parse_hdr(char *s) { char b[16]; strcpy(b, s); return b[0]; }',
    fullArchitecture: { rawInput: '', nodes: [], edges: [] },
    targetFunction: 'parse_hdr',
    suspicionNotes: 'buffer overflow strcpy stack',
    subagentProviderId: 'google',
    subagentModelId: 'gemini-2.5-flash',
    offlineOnly: true,
    allowToolInstall: false,
  });
  const spec = res.subagentTasks.find((t) => t.role === 're-specialist');
  assert.ok(spec, 'Le sous-agent re-specialist doit être exécuté');
  assert.ok(res.reBriefing.playbooks.length >= 1);
  assert.ok(res.reBriefing.knowledgeHits.length >= 1);
  assert.ok(res.reBriefing.formattedPrompt.includes('PLAYBOOKS RE ACTIFS'));
});

test('Export trajectoires pocVerified et évaluation contre suites benchmark', () => {
  const mkRun = (id: string, verified: boolean, cmd: string): AuditRunResult => ({
    id,
    projectName: 'demo',
    createdAt: new Date().toISOString(),
    language: 'binary',
    profile: 'targeted',
    providerId: 'local',
    modelId: 'local',
    targetFunction: 'parse',
    suspicionNotes: '',
    sourceCode: '',
    architectureRaw: '',
    parsedArchitecture: { rawInput: '', nodes: [], edges: [] },
    sandboxToolsInstalled: [],
    provisionSteps: [],
    generatedTestCode: '',
    scenarios: [],
    testResults: [],
    sandboxCommands: [
      { id: 'c1', cmd, args: [], exitCode: 0, durationMs: 1, stdout: '', stderr: '', networkIsolated: true, triggeredBy: 'orchestrator' },
    ],
    bugReports: [
      {
        id: 'BUG-01',
        testId: 'T1',
        title: 'BOF',
        severity: 'critique',
        category: 'bof',
        affectedFunction: 'parse',
        dependencyImpact: [],
        rootCause: 'strcpy',
        reproductionSteps: verified ? ['PoC exécuté : ./vuln < poc'] : ['Théorique'],
        failingInput: 'AAAA',
        observedBehavior: 'SIGSEGV',
        expectedBehavior: 'rejet',
        recommendedPatch: 'strncpy',
        confidenceNote: verified ? 'PoC vérifié en sandbox (./vuln)' : 'non vérifié',
      },
    ],
    executiveSummary: 'ok',
    rawRunnerOutput: '',
    exitCode: 1,
    totalDurationMs: 1,
  });

  const filtered = extractTrajectoriesFromRuns(
    [mkRun('run-ok-01', true, 'find_crash_offset'), mkRun('run-fake-02', false, 'run_coverage_fuzz')],
    { onlyVerifiedPoc: true },
  );
  assert.equal(filtered.length, 1);
  assert.equal(filtered[0].id, 'run-ok-01');

  const evalRes = evaluateTrajectoriesAgainstSuite(filtered, BUILTIN_EVAL_CASES);
  assert.equal(evalRes.totalCases, BUILTIN_EVAL_CASES.length);
  assert.equal(evalRes.passed, 1);
  assert.ok(evalRes.details.find((d) => d.id === 'eval-bof-01')?.ok);

  assert.equal(typeof loadEvalSuiteFromDirectory, 'function');
  assert.equal(typeof runExecutableEvalCase, 'function');
});
