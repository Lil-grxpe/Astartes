import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import type { SoftwareProject } from '../src/types/architecture';
import type { AuditRunResult } from '../src/types/audit';
import { JediStore } from './storage';

const SAMPLE_AUDIT: AuditRunResult = {
  id: 'audit-storage-test-1',
  projectName: 'Checkout',
  createdAt: '2026-01-01T00:00:00.000Z',
  language: 'typescript',
  profile: 'targeted',
  providerId: 'local',
  modelId: 'none',
  targetFunction: 'calculateCheckoutTotal',
  suspicionNotes: 'Discount overflow check',
  sourceCode: 'export function calculateCheckoutTotal(a: number) { return a; }',
  architectureRaw: 'Checkout -> Pricing',
  parsedArchitecture: { rawInput: 'Checkout -> Pricing', nodes: [], edges: [] },
  sandboxToolsInstalled: [],
  provisionSteps: [],
  generatedTestCode: 'import test from "node:test"; test("ok", () => {});',
  scenarios: [],
  testResults: [],
  bugReports: [],
  executiveSummary: 'Test run for SQLite WAL storage verification.',
  rawRunnerOutput: 'ok',
  exitCode: 0,
  totalDurationMs: 12,
};

test('JediStore persists audit runs in SQLite WAL and stores CAS artifacts', async () => {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'jedi-store-test-'));
  const store = new JediStore(tmpDir);
  try {
    const saved = store.saveAuditRun(SAMPLE_AUDIT);
    assert.equal(saved.persistedToSqlite, true);
    assert.ok((saved.casArtifacts?.length ?? 0) >= 2);

    const loaded = store.getAuditRun(SAMPLE_AUDIT.id);
    assert.ok(loaded);
    assert.equal(loaded.projectName, SAMPLE_AUDIT.projectName);

    const list = store.listAuditRuns(10);
    assert.equal(list.length, 1);

    const casHash = saved.casArtifacts![0].sha256;
    const blob = store.getCasObject(casHash);
    assert.ok(blob && blob.length > 0);

    const stats = store.getStorageStats();
    assert.equal(stats.journalMode.toLowerCase(), 'wal');
    assert.equal(stats.totalRuns, 1);
    assert.ok(stats.totalCasObjects >= 2);

    assert.equal(store.deleteAuditRun(SAMPLE_AUDIT.id), true);
    assert.equal(store.getAuditRun(SAMPLE_AUDIT.id), null);
  } finally {
    store.close();
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
});

test('JediStore deduplicates and retrieves continuous fuzzing corpus seeds', async () => {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'jedi-corpus-test-'));
  const store = new JediStore(tmpDir);
  try {
    const first = store.saveCorpusSeed({
      projectName: 'Checkout',
      targetFunction: 'calculateCheckoutTotal',
      language: 'typescript',
      source: 'constraint_solver',
      linesCovered: 18,
      input: [[{ price: 10, qty: 2 }], 'VIP50'],
    });
    assert.equal(first.isNew, true);

    const duplicate = store.saveCorpusSeed({
      projectName: 'Checkout',
      targetFunction: 'calculateCheckoutTotal',
      language: 'typescript',
      source: 'mutator',
      linesCovered: 22,
      input: [[{ price: 10, qty: 2 }], 'VIP50'],
    });
    assert.equal(duplicate.isNew, false);
    assert.equal(duplicate.sha256, first.sha256);

    const seeds = store.loadCorpusSeeds('Checkout', 'calculateCheckoutTotal', 'typescript', 10);
    assert.equal(seeds.length, 1);
    assert.equal(seeds[0].linesCovered, 22);
  } finally {
    store.close();
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
});

function makeLargeAtlasProject(id: string, nodeCount: number): SoftwareProject {
  return {
    id,
    name: 'Large Atlas Project',
    language: 'x86asm',
    description: 'Regression test project for preserveDisplayGraph',
    strata: [{ id: 'internal', label: 'Interne', order: 0, description: '' }],
    nodes: Array.from({ length: nodeCount }, (_, i) => ({
      id: `fn-${i}`,
      name: `sub_${i}`,
      path: `0x${(0x401000 + i * 16).toString(16)}`,
      stratumId: 'internal',
      kind: 'domain' as const,
      loc: 10,
      exports: [],
      summary: `Function ${i}`,
      hasFullCode: false,
      codeLanguage: 'x86asm',
    })),
    edges: [],
    createdAt: '2026-01-01T00:00:00.000Z',
  };
}

test('saveAtlasProject preserves existing full display graph when preserveDisplayGraph is set', async () => {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'jedi-preserve-graph-'));
  const store = new JediStore(tmpDir);
  try {
    const fullProject = makeLargeAtlasProject('proj-preserve-1', 260);
    const savedCompact = store.saveAtlasProject(fullProject);
    assert.equal(savedCompact.nodes.length, 200);
    assert.equal(store.getAtlasDisplayGraph('proj-preserve-1')?.totalNodes, 260);

    const reloaded = store.getAtlasProject('proj-preserve-1');
    assert.ok(reloaded);
    assert.equal(reloaded.nodes.length, 200);

    store.saveAtlasProject(
      { ...reloaded, description: 'Updated via emulate/import' },
      undefined,
      { preserveDisplayGraph: true },
    );
    assert.equal(store.getAtlasDisplayGraph('proj-preserve-1')?.totalNodes, 260);

    // If no display graph exists yet, preserveDisplayGraph must still build one.
    const legacy = makeLargeAtlasProject('proj-legacy-1', 12);
    store.saveAtlasProject(legacy, undefined, { preserveDisplayGraph: true });
    assert.equal(store.getAtlasDisplayGraph('proj-legacy-1')?.totalNodes, 12);
  } finally {
    store.close();
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
});

test('pruneOrphanArtifacts tracks structured JSON references including chat attachments', async () => {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'jedi-prune-test-'));
  const store = new JediStore(tmpDir);
  try {
    const artAtlas = store.saveBinaryArtifactFromBuffer(Buffer.from('atlas-bin'), 'atlas.bin');
    const artAudit = store.saveBinaryArtifactFromBuffer(Buffer.from('audit-bin'), 'audit.bin');
    const artWorker = store.saveBinaryArtifactFromBuffer(Buffer.from('worker-bin'), 'worker.bin');
    const artChat = store.saveBinaryArtifactFromBuffer(Buffer.from('chat-bin'), 'chat.bin');
    const artOrphan = store.saveBinaryArtifactFromBuffer(Buffer.from('orphan-bin'), 'orphan.bin');

    store.saveAtlasProject({
      ...makeLargeAtlasProject('proj-art-ref', 1),
      binaryArtifactId: artAtlas.id,
    });

    store.saveAuditRun({
      ...SAMPLE_AUDIT,
      id: 'audit-art-ref',
      // Plain substring mention of artOrphan.id outside structured artifactId keys must NOT pin it.
      suspicionNotes: `Unrelated note mentioning ${artOrphan.id}`,
      binaryInspection: {
        artifactId: artAudit.id,
        fileName: 'audit.bin',
        format: 'ELF',
        arch: 'x86_64',
        elfType: 'ET_DYN',
        fileSizeBytes: 9,
        sha256: artAudit.sha256,
        sections: [],
        definedSymbols: [],
        importedSymbols: [],
        rodataStrings: [],
        targetedSliceAsm: '',
        targetedSliceSymbols: [],
        hiddenDependencies: [],
        jsonMatchedDependencies: [],
      },
    });

    store.createWorkerJob({
      auditId: 'audit-art-ref',
      projectName: 'Checkout',
      kind: 'toolchain_test',
      targetFunction: 'main',
      language: 'binary',
      requiredCapabilities: ['pwn_tools'],
      payloadSummary: 'worker ref test',
      executionPayload: { artifactId: artWorker.id },
    });

    const thread = store.createChatThread('Artifact reference check');
    store.appendChatMessage({
      threadId: thread.id,
      role: 'user',
      content: 'Attach binary for analysis',
      attachments: [
        {
          id: 'att-1',
          kind: 'binary',
          name: 'chat.bin',
          sizeBytes: 8,
          binaryArtifactId: artChat.id,
        },
      ],
    });

    const res = store.pruneOrphanArtifacts(0);
    assert.equal(res.deletedCount, 1);
    assert.equal(res.freedBytes, artOrphan.sizeBytes);

    assert.ok(store.getBinaryArtifact(artAtlas.id));
    assert.ok(store.getBinaryArtifact(artAudit.id));
    assert.ok(store.getBinaryArtifact(artWorker.id));
    assert.ok(store.getBinaryArtifact(artChat.id));
    assert.equal(store.getBinaryArtifact(artOrphan.id), null);
  } finally {
    store.close();
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
});

test('isArtifactReferencedByActiveJob uses structured JSON matching including libcArtifactId and 64-bit IDs', async () => {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'jedi-active-ref-'));
  const store = new JediStore(tmpDir);
  try {
    const artLibc = store.saveBinaryArtifactFromBuffer(Buffer.from('libc-bin'), 'libc.so.6');
    const artDecoy = store.saveBinaryArtifactFromBuffer(Buffer.from('decoy-bin'), 'decoy.bin');

    const job = store.createWorkerJob({
      auditId: 'audit-active-ref',
      projectName: 'HeapTarget',
      kind: 'heap_analysis',
      targetFunction: 'free',
      language: 'binary',
      requiredCapabilities: ['pwn_tools'],
      payloadSummary: 'heap ref test',
      executionPayload: {
        libcArtifactId: artLibc.id,
        // Unrelated text field containing decoy ID must NOT pin it as referenced.
        note: `not a ref: ${artDecoy.id}`,
      },
    });

    assert.match(job.id, /^WJOB-[0-9A-F]{16}$/);
    assert.equal(store.isArtifactReferencedByActiveJob(artLibc.id), true);
    assert.equal(store.isArtifactReferencedByActiveJob(artDecoy.id), false);

    // libcArtifactId must also be protected from orphan pruning.
    const pruned = store.pruneOrphanArtifacts(0);
    assert.equal(pruned.deletedCount, 1);
    assert.ok(store.getBinaryArtifact(artLibc.id));
    assert.equal(store.getBinaryArtifact(artDecoy.id), null);
  } finally {
    store.close();
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
});

test('listWorkerNodes and listWorkerJobs survive malformed JSON and keep reads side-effect free', async () => {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'jedi-safe-json-'));
  const store = new JediStore(tmpDir);
  try {
    const db = (store as unknown as { db: { prepare: (sql: string) => { run: (...args: unknown[]) => void } } }).db;
    const oldTs = '2020-01-01T00:00:00.000Z';
    db.prepare(
      `INSERT INTO worker_nodes (id, name, hostname, platform, capabilities_json, versions_json, last_heartbeat_at, registered_at, active_job_id)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    ).run('w-corrupt', 'corrupt-node', 'localhost', 'linux', '{bad', '{bad', oldTs, oldTs, 'j-stale');

    db.prepare(
      `INSERT INTO worker_jobs (id, audit_id, project_name, kind, target_function, language, status, assigned_worker_id, assigned_worker_name, required_capabilities_json, payload_summary, staging_url, payload_json, result_json, error, created_at, started_at, finished_at)
       VALUES (?, ?, ?, ?, ?, ?, 'running', ?, ?, ?, ?, NULL, ?, ?, NULL, ?, ?, NULL)`,
    ).run('j-stale', 'audit-1', 'Proj', 'toolchain_test', 'fn', 'binary', 'w-corrupt', 'corrupt-node', '{bad', 'sum', '{bad', '{bad', oldTs, oldTs);

    const nodes = store.listWorkerNodes();
    assert.equal(nodes.length, 1);
    assert.deepEqual(nodes[0].capabilities, []);
    assert.deepEqual(nodes[0].versions, {});

    // listWorkerJobs must remain read-only (stale running job stays running until reclaimStaleWorkerJobs runs).
    const jobs = store.listWorkerJobs('audit-1');
    assert.equal(jobs.length, 1);
    assert.equal(jobs[0].status, 'running');
    assert.deepEqual(jobs[0].requiredCapabilities, []);
    assert.equal(jobs[0].result, undefined);

    const reclaimed = store.reclaimStaleWorkerJobs();
    assert.equal(reclaimed, 1);
    assert.equal(store.listWorkerJobs('audit-1')[0].status, 'queued');
  } finally {
    store.close();
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
});
