import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { Readable } from 'node:stream';
import test from 'node:test';
import { getOrCompileBuiltinElf, inspectAndSliceElfBinary } from './binaryAnalyzer';
import { runFullAuditPipeline } from './orchestrator';
import { executeInSandbox, supportsLinuxUnshare } from './sandboxRunner';
import { runConfinedSandboxCommands } from './sandboxToolchain';
import { JediStore } from './storage';

test('Streaming binary artifact store & disk-backed inspection work without loading full file into RAM', async () => {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'jedi-v13-store-'));
  const store = new JediStore(tmpDir);
  try {
    const builtin = await getOrCompileBuiltinElf('firmware-packet-parser');
    // Stream the real compiled ELF in small chunks directly to disk
    const chunks: Buffer[] = [];
    for (let i = 0; i < builtin.buffer.length; i += 1024) {
      chunks.push(builtin.buffer.subarray(i, i + 1024));
    }
    const artifact = await store.saveBinaryArtifactFromStream(
      Readable.from(chunks),
      builtin.fileName,
    );

    assert.equal(artifact.sizeBytes, builtin.buffer.length);
    assert.equal(artifact.sha256.length, 64);

    const stat = await fs.stat(artifact.diskPath);
    assert.equal(stat.mode & 0o777, 0o444, 'Stored binary artifact must be read-only (0444)');

    const fetched = store.getBinaryArtifact(artifact.id);
    assert.ok(fetched);
    assert.equal(fetched.diskPath, artifact.diskPath);

    // Inspect strictly from disk path (no binaryBuffer passed)
    const inspection = await inspectAndSliceElfBinary({
      binaryPath: artifact.diskPath,
      artifactId: artifact.id,
      fileName: artifact.fileName,
      targetSymbols: ['parse_packet_header'],
    });

    assert.ok(inspection.format.startsWith('ELF'), `Expected ELF format, got: ${inspection.format}`);
    assert.equal(inspection.streamedFromDisk, true);
    assert.equal(inspection.artifactId, artifact.id);
    assert.equal(inspection.fileSizeBytes, builtin.buffer.length);
    assert.ok(inspection.targetedSliceAsm.includes('parse_packet_header'));
  } finally {
    store.close();
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
});

test('CLONE_NEWNET loopback harness serves real HTTP & TCP mocks on 127.0.0.1 while blocking Internet egress', async (t) => {
  const unshareOk = await supportsLinuxUnshare();
  if (!unshareOk) {
    t.skip('Linux unshare CLONE_NEWNET unavailable in this environment');
    return;
  }

  const sourceCode = `
import net from 'node:net';

export async function callServiceEndpoints() {
  const httpUrl = process.env.JEDI_MOCK_HTTP_URL;
  const tcpPort = Number(process.env.JEDI_MOCK_TCP_PORT || '0');
  if (!httpUrl || !tcpPort) {
    throw new Error('Loopback mock env vars missing');
  }

  // 1. Real HTTP call inside CLONE_NEWNET to private loopback mock
  const resp = await fetch(httpUrl + '/v1/orders', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ orderId: 'ORD-42' }),
  });
  const httpData = await resp.json();

  // 2. Real raw TCP socket call to private loopback mock
  const tcpReply = await new Promise<string>((resolve, reject) => {
    const sock = net.createConnection({ host: '127.0.0.1', port: tcpPort }, () => {
      sock.write('PING_JEDI\\n');
    });
    let data = '';
    sock.setTimeout(1500);
    sock.on('data', (chunk) => {
      data += chunk.toString('utf8');
      sock.end();
    });
    sock.on('end', () => resolve(data));
    sock.on('error', reject);
  });

  // 3. Prove outbound Internet egress is genuinely blocked by kernel CLONE_NEWNET
  let egressBlocked = false;
  try {
    await new Promise<void>((resolve, reject) => {
      const ext = net.createConnection({ host: '1.1.1.1', port: 80 });
      ext.setTimeout(1200);
      ext.on('connect', () => {
        ext.destroy();
        resolve();
      });
      ext.on('error', (err) => reject(err));
      ext.on('timeout', () => {
        ext.destroy();
        reject(new Error('TIMEOUT'));
      });
    });
  } catch {
    egressBlocked = true;
  }

  return { httpStatus: resp.status, httpOk: httpData.ok, tcpReply, egressBlocked };
}
`;

  const testCode = `
import test from 'node:test';
import assert from 'node:assert/strict';
import { callServiceEndpoints } from './target.ts';

test('[T1] Loopback HTTP + TCP work while Internet egress is blocked', async () => {
  const res = await callServiceEndpoints();
  assert.strictEqual(res.httpStatus, 200);
  assert.strictEqual(res.httpOk, true);
  assert.ok(res.tcpReply.includes('JEDI_TCP_MOCK_OK'), 'Expected TCP mock reply, got: ' + res.tcpReply);
  assert.strictEqual(res.egressBlocked, true, 'External Internet egress MUST be blocked in CLONE_NEWNET');
});
`;

  const res = await executeInSandbox({
    language: 'typescript',
    sourceCode,
    testCode,
    scenarios: [
      {
        id: 'T1',
        title: 'Loopback HTTP + TCP work while Internet egress is blocked',
        category: 'dependency_fault',
        rationale: 'Verify private lo inside CLONE_NEWNET',
        inputSummary: 'HTTP POST /v1/orders + TCP PING + external 1.1.1.1 check',
      },
    ],
    options: {
      blockNetwork: true,
      enableLoopbackMock: true,
      faultInjectionMode: 'none',
    },
  });

  assert.equal(res.results.length, 1);
  assert.equal(res.results[0].status, 'passed', res.results[0].errorMessage || res.rawOutput);
  assert.equal(res.isolation.networkIsolated, true);
  assert.equal(res.isolation.loopbackEnabled, true);
  assert.ok(res.isolation.mockHttpUrl?.startsWith('http://127.0.0.1:'));
  assert.ok((res.isolation.mockTcpPort ?? 0) > 0);

  const hits = res.isolation.networkMockHits ?? [];
  assert.ok(hits.some((h) => h.protocol === 'http' && h.path === '/v1/orders'), 'Expected recorded HTTP mock hit');
  assert.ok(hits.some((h) => h.protocol === 'tcp'), 'Expected recorded TCP mock hit');
});

test('Confined sandbox commands run arbitrary tools under CLONE_NEWNET without static allowlist and block path traversal', async () => {
  const builtin = await getOrCompileBuiltinElf('firmware-packet-parser');

  const traces = await runConfinedSandboxCommands({
    language: 'binary',
    binaryBuffer: builtin.buffer,
    binaryFileName: builtin.fileName,
    triggeredBy: 'subagent',
    commands: [
      { cmd: 'file', args: ['{target}'] },
      { cmd: 'readelf', args: ['-h', '{target}'] },
      { cmd: 'uname', args: ['-s'] },
      { cmd: 'file', args: ['../../../etc/passwd'] },
    ],
  });

  assert.equal(traces.length, 4);
  assert.equal(traces[0].exitCode, 0);
  assert.ok(traces[0].stdout.includes('ELF'), `Expected ELF from file, got: ${traces[0].stdout}`);
  assert.equal(traces[1].exitCode, 0);
  assert.ok(traces[1].stdout.includes('ELF Header'), `Expected ELF Header from readelf, got: ${traces[1].stdout}`);

  // Arbitrary binary outside former allowlist (uname) succeeds inside sealed CLONE_NEWNET sandbox
  assert.equal(traces[2].exitCode, 0);
  assert.ok(traces[2].stdout.includes('Linux'), `Expected Linux from uname, got: ${traces[2].stdout}`);

  // Path traversal outside sandbox dir remains strictly blocked
  assert.equal(traces[3].exitCode, 126);
  assert.ok(traces[3].stderr.includes('refusé'));
});

test('Full audit pipeline dispatches subagents with distinct model and strictly slices LLM context', async () => {
  const multiFunctionSource = `
export function unrelatedHelperA(x: number): number {
  const table = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10];
  return table.reduce((acc, v) => acc + v * x, 0);
}

export function unrelatedHelperB(label: string): string {
  const padded = label.trim().toUpperCase().repeat(4);
  return '[' + padded + '::AUDIT_CONTEXT_NOISE]';
}

export function unrelatedHelperC(items: number[]): number {
  let total = 0;
  for (const n of items) {
    total += n * n - 3;
  }
  return total;
}

export function computeRatio(numerator: number, denominator: number): number {
  return numerator / denominator;
}
`;

  const result = await runFullAuditPipeline({
    projectName: 'v13-subagent-test',
    language: 'typescript',
    profile: 'targeted',
    providerId: 'google',
    modelId: 'gemini-4-hydrogen',
    subagentProviderId: 'anthropic',
    subagentModelId: 'claude-sonnet-4-5',
    sourceCode: multiFunctionSource,
    architectureRaw: 'apiGateway -> computeRatio : calcule ratio\ncomputeRatio -> metricsSink : envoie métrique (critique)',
    targetFunction: 'computeRatio',
    suspicionNotes: 'division par zéro ou NaN',
    offlineOnly: true,
    store: null,
    sandboxOptions: {
      blockNetwork: true,
      enableLoopbackMock: true,
    },
  });

  assert.equal(result.providerId, 'local-engine');
  assert.equal(result.subagentProviderId, 'local-engine');

  assert.ok(result.llmContextStats, 'Expected llmContextStats');
  assert.ok(
    result.llmContextStats.sliceSentBytes < result.llmContextStats.fullArtifactBytes,
    `Expected LLM slice (${result.llmContextStats.sliceSentBytes} B) to be smaller than full file (${result.llmContextStats.fullArtifactBytes} B)`,
  );
  assert.ok(result.llmContextStats.reductionPct > 20);

  assert.ok(result.subagentTasks && result.subagentTasks.length >= 3);
  const researcherTask = result.subagentTasks.find((t) => t.role === 'tool-researcher');
  assert.ok(researcherTask);
  assert.equal(researcherTask.providerId, 'local-engine');

  assert.ok(result.toolResearch && result.toolResearch.recommendedTools.length > 0);
  assert.ok(result.sandboxCommands && result.sandboxCommands.length > 0);
  assert.equal(result.isolation?.networkIsolated, true);
  assert.equal(result.isolation?.loopbackEnabled, true);
});
