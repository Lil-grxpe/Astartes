import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { runFullAuditPipeline } from './orchestrator.ts';
import { JediStore } from './storage.ts';
import {
  dispatchWorkerJobsForAudit,
  generateAndStoreWorkerToken,
  getWorkerAuthStatus,
  mergeWorkerJobIntoAudit,
  recommendWorkerJobsForAudit,
  verifyWorkerBearerToken,
} from './workerManager.ts';
import { formatMarkdownReport, formatSarifReport } from '../src/utils/exportFormats.ts';

test('Worker scrypt token auth rejects invalid tokens and validates paired bearer token', async () => {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'jedi-worker-auth-'));
  const store = new JediStore(tmpDir);
  const prevEnv = process.env.JEDI_WORKER_TOKEN;
  delete process.env.JEDI_WORKER_TOKEN;

  try {
    assert.equal(getWorkerAuthStatus(store).configured, false);

    const { token } = generateAndStoreWorkerToken(store);
    assert.ok(token.startsWith('jwk_'));
    assert.equal(getWorkerAuthStatus(store).configured, true);
    assert.equal(getWorkerAuthStatus(store).source, 'sqlite_hash');

    assert.equal(verifyWorkerBearerToken(undefined, undefined, store).ok, false);
    assert.equal(verifyWorkerBearerToken('Bearer wrong_token', undefined, store).ok, false);
    assert.equal(verifyWorkerBearerToken(`Bearer ${token}`, undefined, store).ok, true);
    assert.equal(verifyWorkerBearerToken(undefined, token, store).ok, true);
  } finally {
    if (prevEnv !== undefined) process.env.JEDI_WORKER_TOKEN = prevEnv;
    store.close();
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
});

test('System 1 + System 2 dual-system dispatch, atomic worker claim, and consolidated verdict merge', async () => {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'jedi-dual-system-'));
  const store = new JediStore(tmpDir);

  try {
    const rustSource = `use std::cmp;\npub fn compute_fee(amount: i32) -> i32 {\n  let mut fee = cmp::max(0, amount);\n  if amount < 0 { fee = 0; }\n  fee * 2\n}\n`;
    const audit = await runFullAuditPipeline({
      projectName: 'rust-dual-audit',
      language: 'c',
      profile: 'targeted',
      providerId: 'google',
      modelId: 'gemini-2.5-flash',
      sourceCode: rustSource,
      targetFunction: 'compute_fee',
      offlineOnly: true,
      store,
    });

    assert.ok(audit.limitations?.some((l) => l.id === 'LIM-LANG-RUNTIME'));

    const recs = recommendWorkerJobsForAudit(audit, 'https://staging.example.test');
    assert.ok(recs.some((r) => r.kind === 'toolchain_test' && r.requiredCapabilities.includes('rust')));
    assert.ok(recs.some((r) => r.kind === 'playwright_crawl' && r.requiredCapabilities.includes('playwright')));

    // Register a System 2 Heavy Worker node
    const worker = store.upsertWorkerNode({
      id: 'worker-docker-01',
      name: 'Docker Heavy Runner',
      hostname: 'linux-worker-vm',
      platform: 'linux-x64',
      capabilities: ['rust', 'ghidra', 'playwright'],
      versions: { rust: 'rustc 1.84.0', ghidra: '11.3.1', playwright: 'chromium-headless' },
    });
    assert.equal(worker.status, 'online');

    // Dispatch jobs for System 2
    const { createdJobs } = dispatchWorkerJobsForAudit({
      store,
      audit,
      kinds: ['toolchain_test', 'playwright_crawl'],
      stagingUrl: 'https://staging.example.test',
    });
    assert.equal(createdJobs.length, 2);

    // Worker claims job 1 (toolchain_test)
    const claim1 = store.claimNextWorkerJob(worker.id, worker.name, worker.capabilities);
    assert.ok(claim1);
    assert.equal(claim1.job.kind, 'toolchain_test');
    assert.equal(claim1.job.status, 'running');

    const completed1 = store.completeWorkerJob({
      jobId: claim1.job.id,
      workerId: worker.id,
      status: 'completed',
      result: {
        summary: 'Exécution Rust native réussie sur Système 2.',
        exitCode: 0,
        durationMs: 420,
        executedTools: ['rustc'],
        testResults: [
          {
            id: 'S2-RUST-01',
            title: 'Exécution Rust native (compute_fee)',
            category: 'nominal',
            status: 'passed',
            durationMs: 420,
            stdout: 'test result: ok. 1 passed',
            stderr: '',
          },
        ],
        stdout: 'test result: ok. 1 passed',
        stderr: '',
      },
    });
    assert.ok(completed1);
    mergeWorkerJobIntoAudit(store, completed1);

    // Worker claims job 2 (playwright_crawl)
    const claim2 = store.claimNextWorkerJob(worker.id, worker.name, worker.capabilities);
    assert.ok(claim2);
    assert.equal(claim2.job.kind, 'playwright_crawl');

    const completed2 = store.completeWorkerJob({
      jobId: claim2.job.id,
      workerId: worker.id,
      status: 'completed',
      result: {
        summary: 'Playwright Chromium : 1 anomalie XSS détectée.',
        exitCode: 0,
        durationMs: 850,
        executedTools: ['Playwright Chromium'],
        webFindings: [
          {
            id: 'PW-01',
            method: 'GET',
            path: '/?q=%3Cimg%20src%3Dx%3E',
            probeKind: 'dom_xss_reflection',
            statusCode: 200,
            vulnerable: true,
            detail: 'Charge HTML/XSS reflétée dans le DOM.',
          },
        ],
        screenshotsMeta: [{ url: 'https://staging.example.test', title: 'App', status: 200, consoleErrors: 0 }],
        stdout: '{}',
        stderr: '',
      },
    });
    assert.ok(completed2);
    const consolidated = mergeWorkerJobIntoAudit(store, completed2);
    assert.ok(consolidated);

    assert.equal(consolidated.consolidatedVerdict?.system2Status, 'completed');
    assert.equal(consolidated.consolidatedVerdict?.playwrightFindingsCount, 1);
    assert.ok(consolidated.consolidatedVerdict?.resolvedLimitationIds.includes('LIM-LANG-RUNTIME'));
    assert.ok(consolidated.consolidatedVerdict?.resolvedLimitationIds.includes('LIM-WEB-PROBE'));
    assert.ok(consolidated.testResults.some((t) => t.id === 'S2-RUST-01'));
    assert.ok(consolidated.bugReports.some((b) => b.id === 'BUG-PW-PW-01'));

    const md = formatMarkdownReport(consolidated);
    assert.ok(md.includes('Système 2 — Worker Lourd Externe'));
    assert.ok(md.includes('RÉSOLU PAR SYSTÈME 2'));

    const sarif = JSON.parse(formatSarifReport(consolidated)) as {
      runs: Array<{ invocations: Array<{ properties: { consolidatedVerdict?: unknown } }> }>;
    };
    assert.ok(sarif.runs[0].invocations[0].properties.consolidatedVerdict);
  } finally {
    store.close();
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
});

test('Worker daemon module detectCapabilities runs cleanly without throwing', async () => {
  const workerMod = await import('../worker/jedi-worker.mjs');
  const probed = await workerMod.detectCapabilities();
  assert.ok(Array.isArray(probed.capabilities));
  assert.equal(typeof probed.versions, 'object');
});
