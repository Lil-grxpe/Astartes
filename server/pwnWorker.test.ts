import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { promisify } from 'node:util';
import type { AuditRunResult, BinaryInspectionSummary } from '../src/types/audit.ts';
import { runGhidraAnalysis } from './ghidraRunner.ts';
import { probeWebRoutesInSandbox } from './webApiSandbox.ts';
import { JediStore } from './storage.ts';
import {
  dispatchWorkerJobsForAudit,
  mergeWorkerJobIntoAudit,
  recommendWorkerJobsForAudit,
} from './workerManager.ts';

const execFileAsync = promisify(execFile);

async function hasTool(name: string): Promise<boolean> {
  return execFileAsync('which', [name], { timeout: 2000 }).then(
    () => true,
    () => false,
  );
}

function makeBinaryAudit(partial: Partial<BinaryInspectionSummary> = {}): AuditRunResult {
  return {
    id: `audit-${crypto.randomUUID().slice(0, 8)}`,
    projectName: 'pwn-worker-test',
    createdAt: new Date().toISOString(),
    language: 'binary',
    profile: 'targeted',
    providerId: 'google',
    modelId: 'gemini-2.5-flash',
    targetFunction: 'handle_request',
    suspicionNotes: '',
    sourceCode: '',
    architectureRaw: '',
    parsedArchitecture: { rawInput: '', nodes: [], edges: [] },
    sandboxToolsInstalled: [],
    provisionSteps: [],
    generatedTestCode: '',
    scenarios: [],
    testResults: [],
    bugReports: [],
    executiveSummary: '',
    rawRunnerOutput: '',
    exitCode: 0,
    totalDurationMs: 1,
    binaryInspection: {
      fileName: 'router.bin',
      fileSizeBytes: 2048,
      sha256: 'cafe'.repeat(16),
      format: 'ELF',
      arch: 'mips',
      elfType: 'ET_EXEC',
      sections: [],
      definedSymbols: [],
      importedSymbols: [],
      rodataStrings: [],
      targetedSliceAsm: '',
      targetedSliceSymbols: [],
      hiddenDependencies: [],
      jsonMatchedDependencies: [],
      ...partial,
    },
  };
}

test('recommandations Système 2 : QEMU multi-arch, pwn, heap et noyau', () => {
  const mips = recommendWorkerJobsForAudit(makeBinaryAudit({ arch: 'mips', fileName: 'router.bin' }));
  assert.ok(mips.some((r) => r.kind === 'qemu_exec' && r.requiredCapabilities.includes('qemu_mips')));
  assert.ok(mips.some((r) => r.kind === 'pwn_analysis' && r.requiredCapabilities.includes('pwn_tools')));

  const ppc = recommendWorkerJobsForAudit(makeBinaryAudit({ arch: 'powerpc', fileName: 'switch.bin' }));
  assert.ok(ppc.some((r) => r.kind === 'qemu_exec' && r.requiredCapabilities.includes('qemu_ppc')));

  const native = recommendWorkerJobsForAudit(
    makeBinaryAudit({ arch: 'x86-64', fileName: 'heap_challenge', elfType: 'ET_DYN' }),
  );
  assert.ok(!native.some((r) => r.kind === 'qemu_exec'), 'ELF x86-64 natif ne doit pas recommander QEMU-user');
  assert.ok(native.some((r) => r.kind === 'pwn_analysis'));
  assert.ok(native.some((r) => r.kind === 'heap_analysis' && r.requiredCapabilities.includes('pwn_tools')));

  const heapFnAudit = makeBinaryAudit({ arch: 'x86-64', fileName: 'service' });
  heapFnAudit.targetFunction = 'malloc_chunk_edit';
  const exemptHeap = recommendWorkerJobsForAudit(heapFnAudit);
  assert.ok(exemptHeap.some((r) => r.kind === 'heap_analysis'));

  const ko = recommendWorkerJobsForAudit(
    makeBinaryAudit({ arch: 'x86-64', fileName: 'rootkit.ko', elfType: 'ET_REL' }),
  );
  assert.ok(ko.some((r) => r.kind === 'kernel_analysis' && r.requiredCapabilities.includes('qemu_system')));
  assert.ok(!ko.some((r) => r.kind === 'qemu_exec' || r.kind === 'pwn_analysis'));

  const bz = recommendWorkerJobsForAudit(
    makeBinaryAudit({ arch: 'x86-64', fileName: 'bzImage', elfType: 'RAW_BIN' }),
  );
  assert.ok(bz.some((r) => r.kind === 'kernel_analysis'));

  const pe = recommendWorkerJobsForAudit(
    makeBinaryAudit({ arch: 'x86', fileName: 'app.exe', elfType: 'PE_EXE' }),
  );
  assert.ok(pe.some((r) => r.kind === 'wine_pe'));
  assert.ok(!pe.some((r) => r.kind === 'pwn_analysis' || r.kind === 'qemu_exec'));
});

test('dispatch/claim/merge des tâches pwn_analysis, heap_analysis, kernel_analysis et qemu_exec', async () => {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'jedi-pwn-worker-jobs-'));
  const store = new JediStore(tmpDir);
  try {
    const audit = store.saveAuditRun(
      makeBinaryAudit({ arch: 'mips', fileName: 'router.bin', artifactId: 'artifact-router' }),
    );
    const worker = store.upsertWorkerNode({
      id: 'worker-pwn-01',
      name: 'Pwn Worker',
      hostname: 'pwn-container',
      platform: 'linux-x64',
      capabilities: ['qemu_mips', 'pwn_tools', 'qemu_system'],
      versions: { pwn_tools: 'pwntools; ROPgadget; z3; gdb' },
    });

    const { createdJobs } = dispatchWorkerJobsForAudit({
      store,
      audit,
      kinds: ['qemu_exec', 'pwn_analysis', 'heap_analysis', 'kernel_analysis'],
      libcArtifactId: 'libc-artifact-77',
    });
    assert.equal(createdJobs.length, 4);
    assert.equal(createdJobs.find((j) => j.kind === 'qemu_exec')?.requiredCapabilities[0], 'qemu_mips');
    assert.equal(createdJobs.find((j) => j.kind === 'pwn_analysis')?.requiredCapabilities[0], 'pwn_tools');
    assert.equal(createdJobs.find((j) => j.kind === 'kernel_analysis')?.requiredCapabilities[0], 'qemu_system');

    const claimed = new Map<string, { job: (typeof createdJobs)[number]; payload: Record<string, unknown> }>();
    for (let i = 0; i < 4; i++) {
      const claim = store.claimNextWorkerJob(worker.id, worker.name, worker.capabilities);
      assert.ok(claim, `claim ${i + 1} attendu`);
      claimed.set(claim.job.kind, { job: claim.job, payload: claim.executionPayload });
    }
    assert.deepEqual([...claimed.keys()].sort(), ['heap_analysis', 'kernel_analysis', 'pwn_analysis', 'qemu_exec']);
    assert.equal(claimed.get('heap_analysis')?.payload.libcArtifactId, 'libc-artifact-77');
    assert.equal(claimed.get('kernel_analysis')?.payload.artifactId, 'artifact-router');

    const completed: Record<string, ReturnType<JediStore['completeWorkerJob']>> = {};
    for (const kind of claimed.keys()) {
      const claim = claimed.get(kind)!;
      completed[kind] = store.completeWorkerJob({
        jobId: claim.job.id,
        workerId: worker.id,
        status: 'completed',
        result:
          kind === 'pwn_analysis'
            ? {
                summary: 'Crash SIGSEGV sous gdb — offset RIP cyclique = 88.',
                exitCode: 0,
                durationMs: 1200,
                executedTools: ['checksec', 'ROPgadget', 'gdb', 'strings'],
                testResults: [
                  {
                    id: 'S2-PWN-01',
                    title: 'Triage pwn & crash cyclique (router.bin)',
                    category: 'security',
                    status: 'failed',
                    durationMs: 1200,
                    stdout: '{"ripOffset":88}',
                    stderr: '',
                    errorMessage: 'Crash SIGSEGV avec contrôle RIP à l’offset 88 (registres: rip=0x616161...).',
                  },
                ],
                stdout: '{"ripOffset":88}',
                stderr: '',
              }
            : kind === 'qemu_exec'
              ? {
                  summary: 'Émulation qemu-mips terminée (code 0).',
                  exitCode: 0,
                  durationMs: 500,
                  executedTools: ['qemu-mips', 'file'],
                  testResults: [
                    {
                      id: 'S2-QEMU-01',
                      title: 'Émulation dynamique qemu-mips (router.bin)',
                      category: 'nominal',
                      status: 'passed',
                      durationMs: 500,
                      stdout: 'ok',
                      stderr: '',
                    },
                  ],
                  stdout: 'ok',
                  stderr: '',
                }
              : kind === 'heap_analysis'
                ? {
                    summary: 'Heap/glibc 2.35 : tcache=true, safe-linking=true, hooks=false.',
                    exitCode: 0,
                    durationMs: 300,
                    executedTools: ['file', 'strings'],
                    testResults: [
                      {
                        id: 'S2-HEAP-01',
                        title: 'Analyse heap/allocateur (router.bin)',
                        category: 'security',
                        status: 'passed',
                        durationMs: 300,
                        stdout: '{}',
                        stderr: '',
                      },
                    ],
                    stdout: '{}',
                    stderr: '',
                  }
                : {
                    summary: 'Analyse noyau rootkit.ko : modinfo ok.',
                    exitCode: 0,
                    durationMs: 400,
                    executedTools: ['file', 'modinfo', 'strings'],
                    testResults: [
                      {
                        id: 'S2-KERNEL-01',
                        title: 'Analyse artefact noyau (rootkit.ko)',
                        category: 'security',
                        status: 'passed',
                        durationMs: 400,
                        stdout: '{}',
                        stderr: '',
                      },
                    ],
                    stdout: '{}',
                    stderr: '',
                  },
      });
      assert.ok(completed[kind]);
      const merged = mergeWorkerJobIntoAudit(store, completed[kind]!);
      assert.ok(merged);
    }

    const finalAudit = store.getAuditRun(audit.id);
    assert.ok(finalAudit);
    const ids = finalAudit.testResults.map((t) => t.id);
    for (const id of ['S2-QEMU-01', 'S2-PWN-01', 'S2-HEAP-01', 'S2-KERNEL-01']) {
      assert.ok(ids.includes(id), `résultat ${id} fusionné`);
    }
    assert.ok(finalAudit.bugReports.some((b) => b.id === 'BUG-S2-PWN-01' && b.category.includes('pwn_analysis')));
    assert.equal(finalAudit.consolidatedVerdict?.system2Status, 'completed');
    assert.equal(finalAudit.consolidatedVerdict?.combinedFailed, 1);
    assert.ok(finalAudit.consolidatedVerdict?.resolvedLimitationIds.includes('LIM-BIN-FOREIGN-ELF'));

    // Un worker sans la capacité requise ne peut pas réclamer une tâche noyau.
    const second = dispatchWorkerJobsForAudit({ store, audit: finalAudit, kinds: ['kernel_analysis'] });
    const restricted = store.upsertWorkerNode({
      id: 'worker-pwn-only',
      name: 'Pwn only',
      hostname: 'pwn-only',
      platform: 'linux-x64',
      capabilities: ['pwn_tools'],
    });
    assert.equal(store.claimNextWorkerJob(restricted.id, restricted.name, restricted.capabilities), null);
    assert.equal(second.createdJobs[0]?.requiredCapabilities[0], 'qemu_system');
  } finally {
    store.close();
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
});

test('Worker qemu_exec natif : stdin/argv/env et workspace de session persistant', async (t) => {
  if (!(await hasTool('gcc'))) {
    t.skip('gcc absent');
    return;
  }
  const work = await fs.mkdtemp(path.join(os.tmpdir(), 'jedi-worker-native-'));
  const sessionId = `pwn-test-${crypto.randomBytes(4).toString('hex')}`;
  const sessionDir = path.join(os.tmpdir(), 'jedi-worker-sessions', sessionId);
  try {
    const src = path.join(work, 'native.c');
    const bin = path.join(work, 'native.bin');
    await fs.writeFile(
      src,
      `#include <stdio.h>
#include <stdlib.h>
#include <string.h>
int main(int argc, char **argv) {
  char buf[64] = {0};
  if (fgets(buf, sizeof(buf), stdin)) buf[strcspn(buf, "\\n")] = 0;
  printf("stdin=%s|arg=%s|env=%s\\n", buf, argc > 1 ? argv[1] : "", getenv("JEDI_TEST_ENV") ? getenv("JEDI_TEST_ENV") : "none");
  return 0;
}
`,
      'utf8',
    );
    await execFileAsync('gcc', ['-O0', '-o', bin, src], { timeout: 30_000 });
    await fs.mkdir(sessionDir, { recursive: true });
    await fs.copyFile(bin, path.join(sessionDir, 'native.bin'));

    const workerMod = await import('../worker/jedi-worker.mjs');
    const payload = {
      fileName: 'native.bin',
      stdin: 'stdin-ok\n',
      argv: ['arg1'],
      env: { JEDI_TEST_ENV: 'env-ok' },
      sessionId,
      timeoutMs: 4000,
    };
    const job = { id: 'WJOB-TEST', kind: 'qemu_exec', targetFunction: 'main', language: 'binary' };

    const first = (await workerMod.executeWorkerJob(job, payload, {
      controlUrl: 'http://127.0.0.1:9',
      token: 'test',
    })) as { exitCode: number | null; stdout: string; stderr: string; sessionId?: string; durationMs: number };
    assert.equal(first.exitCode, 0, first.stderr);
    assert.match(first.stdout, /stdin=stdin-ok\|arg=arg1\|env=env-ok/);
    assert.equal(first.sessionId, sessionId);
    assert.ok(first.durationMs >= 0);

    // Deuxième exécution : le binaire reste présent dans la session persistante (aucun artifactId).
    await fs.access(path.join(sessionDir, 'native.bin'));
    const second = (await workerMod.executeWorkerJob(job, { ...payload, argv: ['arg2'] }, {
      controlUrl: 'http://127.0.0.1:9',
      token: 'test',
    })) as { exitCode: number | null; stdout: string; stderr: string };
    assert.equal(second.exitCode, 0, second.stderr);
    assert.match(second.stdout, /stdin=stdin-ok\|arg=arg2\|env=env-ok/);
  } finally {
    await fs.rm(work, { recursive: true, force: true });
    await fs.rm(sessionDir, { recursive: true, force: true });
  }
});

test('runGhidraAnalysis échoue honnêtement quand analyzeHeadless est absent', async (t) => {
  if (await hasTool('analyzeHeadless')) {
    t.skip('Ghidra installé sur cet hôte');
    return;
  }
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'jedi-ghidra-test-'));
  const prevHome = process.env.GHIDRA_HOME;
  const prevBin = process.env.GHIDRA_HEADLESS_BIN;
  try {
    const fake = path.join(dir, 'target.bin');
    await fs.writeFile(fake, Buffer.alloc(128, 0x7f));
    process.env.GHIDRA_HOME = path.join(dir, 'no-ghidra');
    process.env.GHIDRA_HEADLESS_BIN = path.join(dir, 'no-analyzeHeadless');
    const res = await runGhidraAnalysis({ binaryPath: fake, targetFunction: 'main' });
    assert.equal(res.available, false);
    assert.equal(res.cacheHit, false);
    assert.match(res.note || '', /Ghidra Headless/);
    assert.deepEqual(res.functions, []);
    assert.deepEqual(res.renamesApplied, []);
  } finally {
    if (prevHome === undefined) delete process.env.GHIDRA_HOME;
    else process.env.GHIDRA_HOME = prevHome;
    if (prevBin === undefined) delete process.env.GHIDRA_HEADLESS_BIN;
    else process.env.GHIDRA_HEADLESS_BIN = prevBin;
    await fs.rm(dir, { recursive: true, force: true });
  }
});

test('sondes Web avancées : SSTI évaluée, réflexion d’en-tête et CORS permissif', async () => {
  const webSource = `import express from 'express';

export const app = express();
app.get('/api/echo', (req, res) => {
  const raw = String(req.query.name || '');
  if (raw.startsWith('{{') && raw.endsWith('}}')) {
    try {
      const expr = raw.slice(2, -2);
      return res.send('result=' + String(Function('return (' + expr + ')')()));
    } catch {
      return res.send('result=error');
    }
  }
  res.set('Access-Control-Allow-Origin', String(req.headers.origin || ''));
  res.set('Access-Control-Allow-Credentials', 'true');
  return res.send('hdr=' + String(req.headers['x-jedi-probe'] || 'none'));
});
`;
  const report = await probeWebRoutesInSandbox({
    language: 'typescript',
    sourceCode: webSource,
    fileName: 'server.ts',
    timeoutMs: 9000,
  });
  assert.ok(report, 'rapport WebProbeReport attendu');
  assert.equal(report.booted, true, report.honestNote);
  const vulnerableKinds = new Set(report.findings.filter((f) => f.vulnerable).map((f) => f.probeKind));
  assert.ok(vulnerableKinds.has('ssti_eval'), `SSTI non détectée: ${JSON.stringify(report.findings)}`);
  assert.ok(vulnerableKinds.has('header_reflection'), `header_reflection non détectée: ${JSON.stringify(report.findings)}`);
  assert.ok(vulnerableKinds.has('cors_misconfig'), `cors_misconfig non détectée: ${JSON.stringify(report.findings)}`);
});

test('Worker Système 2 : pwn_analysis (gdb/cyclic), heap_analysis et kernel_analysis via artefacts HTTP', async (t) => {
  if (!(await hasTool('gcc'))) {
    t.skip('gcc absent');
    return;
  }
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'jedi-worker-jobs-'));
  let server: http.Server | undefined;
  try {
    const vulnC = path.join(dir, 'vuln.c');
    const vulnBin = path.join(dir, 'vuln.bin');
    await fs.writeFile(
      vulnC,
      `#include <unistd.h>
int main(void) {
  char buf[64];
  ssize_t n = read(0, buf, 256);
  if (n > 0) write(1, buf, (size_t)n);
  return 0;
}
`,
      'utf8',
    );
    await execFileAsync('gcc', ['-O0', '-fno-stack-protector', '-no-pie', '-o', vulnBin, vulnC], { timeout: 30_000 });

    const koC = path.join(dir, 'fake.c');
    const koBin = path.join(dir, 'fake.ko');
    await fs.writeFile(
      koC,
      `__attribute__((section(".modinfo"), used))
static const char modinfo[] =
  "license=GPL\\0"
  "author=Jedi\\0"
  "vermagic=6.8.0 SMP preempt mod_unload\\0";
int init_module(void) { return 0; }
void cleanup_module(void) {}
`,
      'utf8',
    );
    await execFileAsync('gcc', ['-c', '-O2', '-o', koBin, koC], { timeout: 30_000 });

    const artifacts = new Map<string, Buffer>([
      ['vuln-art', await fs.readFile(vulnBin)],
      ['ko-art', await fs.readFile(koBin)],
    ]);
    server = http.createServer((req, res) => {
      const m = (req.url || '').match(/^\/api\/workers\/artifacts\/([^/?]+)/);
      const data = m ? artifacts.get(decodeURIComponent(m[1])) : undefined;
      if (!data) {
        res.statusCode = 404;
        res.end('not found');
        return;
      }
      res.setHeader('content-type', 'application/octet-stream');
      res.end(data);
    });
    await new Promise<void>((resolve) => server!.listen(0, '127.0.0.1', resolve));
    const addr = server.address();
    assert.ok(addr && typeof addr === 'object');
    const controlUrl = `http://127.0.0.1:${addr.port}`;
    const workerMod = await import('../worker/jedi-worker.mjs');

    type WorkerResult = {
      summary: string;
      exitCode: number | null;
      executedTools: string[];
      testResults: Array<{ id: string; status: string; errorMessage?: string; stdout: string }>;
      stdout: string;
      stderr: string;
    };

    const pwn = (await workerMod.executeWorkerJob(
      { id: 'JOB-PWN', kind: 'pwn_analysis', targetFunction: 'main', language: 'binary' },
      { artifactId: 'vuln-art', fileName: 'vuln.bin', crashMode: 'stdin' },
      { controlUrl, token: 'test' },
    )) as unknown as WorkerResult;
    const pwnTest = pwn.testResults[0];
    assert.equal(pwnTest.id, 'S2-PWN-01');
    assert.ok(pwn.executedTools.includes('gdb'), `gdb non exécuté: ${JSON.stringify(pwn)}`);
    if (await hasTool('gdb')) {
      const parsed = JSON.parse(pwnTest.stdout) as { signal: string | null; ripOffset: number | null; registers: Record<string, string> };
      assert.equal(parsed.signal, 'SIGSEGV');
      assert.ok(typeof parsed.ripOffset === 'number' && parsed.ripOffset > 0, `offset RIP cyclique attendu: ${pwnTest.stdout}`);
      assert.equal(pwnTest.status, 'failed');
      assert.match(pwn.summary, /Crash SIGSEGV.*offset RIP cyclique/);
      const parsedFull = JSON.parse(pwnTest.stdout) as {
        registerCyclicOffsets?: Record<string, number>;
        ripOffsetSource?: string | null;
      };
      assert.ok(Object.values(parsedFull.registerCyclicOffsets || {}).some((off) => off >= 64));
    }

    const heap = (await workerMod.executeWorkerJob(
      { id: 'JOB-HEAP', kind: 'heap_analysis', targetFunction: 'main', language: 'binary' },
      { artifactId: 'vuln-art', fileName: 'vuln.bin' },
      { controlUrl, token: 'test' },
    )) as unknown as WorkerResult;
    assert.equal(heap.testResults[0].id, 'S2-HEAP-01');
    assert.equal(heap.testResults[0].status, 'passed');
    assert.ok(heap.executedTools.includes('strings'));

    const kernel = (await workerMod.executeWorkerJob(
      { id: 'JOB-KERNEL', kind: 'kernel_analysis', targetFunction: 'init_module', language: 'binary' },
      { artifactId: 'ko-art', fileName: 'fake.ko' },
      { controlUrl, token: 'test' },
    )) as unknown as WorkerResult;
    assert.equal(kernel.testResults[0].id, 'S2-KERNEL-01');
    assert.equal(kernel.testResults[0].status, 'passed', kernel.testResults[0].errorMessage);
    assert.ok(kernel.executedTools.includes('file'));
    assert.ok(kernel.executedTools.includes('strings'));
  } finally {
    if (server) await new Promise<void>((resolve) => server!.close(() => resolve()));
    await fs.rm(dir, { recursive: true, force: true });
  }
});
