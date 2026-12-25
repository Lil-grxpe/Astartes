import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import readline from 'node:readline';
import test from 'node:test';
import { McpJobManager } from './jobs.ts';
import { PLAYBOOKS_VERSION, RE_PLAYBOOKS } from '../server/rePlaybooks.ts';
import { ReKnowledgeBase } from '../server/reKnowledgeBase.ts';
import { runIndependentSastScan } from '../server/sastScanner.ts';
import { validateToolInstallRequest } from '../server/toolInstall.ts';
import { validateToolInstallRequest as validateWorkerToolInstallRequest } from '../worker/jedi-worker.mjs';
import {
  EvidenceLedger,
  McpInputError,
  McpSecurityError,
  assertNoUnknownKeys,
  assertRemoteEndpointAllowed,
  assertSafeInputPath,
  formatBoundedJsonOutput,
  getAllowedRootsInfo,
} from './security.ts';

interface JsonRpcResponse {
  jsonrpc: string;
  id: number | string | null;
  result?: unknown;
  error?: { code: number; message: string };
}

class StdioMcpTestClient {
  private readonly child;
  private readonly rl;
  private nextId = 1;
  private readonly pending = new Map<number, (msg: JsonRpcResponse) => void>();
  public readonly stderrChunks: string[] = [];

  constructor(env: NodeJS.ProcessEnv) {
    this.child = spawn(process.execPath, ['--import', 'tsx', 'mcp/jedi-mcp-server.ts'], {
      cwd: process.cwd(),
      env: { ...process.env, ...env },
      stdio: ['pipe', 'pipe', 'pipe'],
    });
    this.rl = readline.createInterface({ input: this.child.stdout, crlfDelay: Infinity });
    this.rl.on('line', (line) => {
      const parsed = JSON.parse(line) as JsonRpcResponse;
      if (typeof parsed.id === 'number') {
        const resolver = this.pending.get(parsed.id);
        if (resolver) {
          this.pending.delete(parsed.id);
          resolver(parsed);
        }
      }
    });
    this.child.stderr.on('data', (chunk: Buffer) => {
      this.stderrChunks.push(chunk.toString('utf8'));
    });
  }

  sendRaw(line: string): void {
    this.child.stdin.write(`${line}\n`);
  }

  async waitRawResponse(): Promise<JsonRpcResponse> {
    return new Promise((resolve) => {
      const onLine = (line: string) => {
        this.rl.off('line', onLine);
        resolve(JSON.parse(line) as JsonRpcResponse);
      };
      this.rl.on('line', onLine);
    });
  }

  request(method: string, params?: Record<string, unknown>): Promise<JsonRpcResponse> {
    const id = this.nextId++;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error(`Timeout MCP pour ${method} (id=${id})`));
      }, 20_000);
      this.pending.set(id, (msg) => {
        clearTimeout(timer);
        resolve(msg);
      });
      this.child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', id, method, params })}\n`);
    });
  }

  notify(method: string, params?: Record<string, unknown>): void {
    this.child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', method, params })}\n`);
  }

  async close(): Promise<void> {
    this.rl.close();
    this.child.stdin.end();
    await new Promise<void>((resolve) => {
      const timer = setTimeout(() => {
        this.child.kill('SIGTERM');
        resolve();
      }, 3000);
      this.child.once('close', () => {
        clearTimeout(timer);
        resolve();
      });
    });
  }
}

test('security: path confinement blocks sensitive files, symlinks, and escapes outside allowed roots', async () => {
  const tmpRoot = await fs.mkdtemp(path.join(os.tmpdir(), 'jedi-mcp-sec-'));
  const outsideDir = await fs.mkdtemp(path.join(os.tmpdir(), 'jedi-mcp-out-'));
  try {
    const insideFile = path.join(tmpRoot, 'target.ts');
    const outsideFile = path.join(outsideDir, 'secret.txt');
    const symlinkEscape = path.join(tmpRoot, 'escape.txt');
    await fs.writeFile(insideFile, 'export function ok() { return 1; }\n', 'utf8');
    await fs.writeFile(outsideFile, 'nope\n', 'utf8');
    await fs.symlink(outsideFile, symlinkEscape);

    const env = { JEDI_MCP_ALLOWED_ROOTS: tmpRoot };
    assert.equal(assertSafeInputPath(insideFile, { mustExist: true, mustBeFile: true, env }), await fs.realpath(insideFile));
    assert.throws(() => assertSafeInputPath('/etc/shadow', { env }), McpSecurityError);
    assert.throws(() => assertSafeInputPath('/home/user/.ssh/id_rsa', { env }), McpSecurityError);
    assert.throws(() => assertSafeInputPath('/app/.env', { env }), McpSecurityError);
    assert.throws(() => assertSafeInputPath(outsideFile, { mustExist: true, env }), McpSecurityError);
    assert.throws(() => assertSafeInputPath(symlinkEscape, { mustExist: true, env }), McpSecurityError);
    assert.throws(() => assertSafeInputPath('bad\0path', { env }), McpInputError);
    assert.throws(() => assertSafeInputPath('bad\npath', { env }), McpInputError);
    assert.throws(() => assertNoUnknownKeys({ foo: 1 }, new Set(['bar']), 'demo'), McpInputError);

    // Default confinement (when JEDI_MCP_ALLOWED_ROOTS is unset) locks to process.cwd()
    const defaultInfo = getAllowedRootsInfo({});
    assert.equal(defaultInfo.source, 'default_cwd');
    assert.equal(defaultInfo.roots.length, 1);
    assert.throws(() => assertSafeInputPath(outsideFile, { mustExist: true, env: {} }), McpSecurityError);
  } finally {
    await fs.rm(tmpRoot, { recursive: true, force: true });
    await fs.rm(outsideDir, { recursive: true, force: true });
  }
});

test('playbooks: every RE_PLAYBOOKS entry has a matching detailed skill file', async () => {
  const skillIndex = await fs.readFile(path.resolve('.opencode/skills/jedi-re/SKILL.md'), 'utf8');
  for (const pb of RE_PLAYBOOKS) {
    const filePath = path.resolve('.opencode/skills/jedi-re/playbooks', `${pb.id}.md`);
    const content = await fs.readFile(filePath, 'utf8');
    assert.ok(content.includes(pb.id), `Playbook ${pb.id}.md must reference its id`);
    assert.ok(content.includes(`v${PLAYBOOKS_VERSION}`), `Playbook ${pb.id}.md must carry version v${PLAYBOOKS_VERSION}`);
    assert.ok(skillIndex.includes(`playbooks/${pb.id}.md`), `SKILL.md must link playbooks/${pb.id}.md`);
  }
  const methodology = await fs.readFile(path.resolve('.opencode/skills/jedi-re/METHODOLOGY.md'), 'utf8');
  assert.ok(methodology.includes(PLAYBOOKS_VERSION));
});

test('sast: independent pattern scanner detects risky constructs and ignores comments/node_modules', async () => {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'jedi-sast-'));
  try {
    await fs.writeFile(
      path.join(dir, 'app.ts'),
      `// eval("ignored comment")\nexport function run(x: string) { return eval(x); }\n`,
      'utf8',
    );
    await fs.writeFile(
      path.join(dir, 'loader.py'),
      `import pickle\ndef load(b):\n    return pickle.loads(b)\n`,
      'utf8',
    );
    await fs.writeFile(
      path.join(dir, 'copy.c'),
      `void f(char *dst, char *src) { strcpy(dst, src); }\n`,
      'utf8',
    );
    const nm = path.join(dir, 'node_modules');
    await fs.mkdir(nm);
    await fs.writeFile(path.join(nm, 'ignored.js'), 'eval("should not appear");\n', 'utf8');

    const report = await runIndependentSastScan({ targetPath: dir });
    assert.equal(report.filesScanned, 3);
    const ids = new Set(report.findings.map((f) => f.ruleId));
    assert.ok(ids.has('js-eval'));
    assert.ok(ids.has('py-unsafe-deser'));
    assert.ok(ids.has('c-unsafe-buffer'));
    assert.ok(report.findings.every((f) => !f.file.includes('node_modules')));
    assert.equal(report.findings.filter((f) => f.ruleId === 'js-eval').length, 1);
  } finally {
    await fs.rm(dir, { recursive: true, force: true });
  }
});

test('opencode: commands frontmatter is valid and points to agent jedi', async () => {
  const cmdDir = path.resolve('.opencode/commands');
  const entries = (await fs.readdir(cmdDir)).filter((f) => f.endsWith('.md'));
  assert.ok(entries.length >= 6);
  for (const name of entries) {
    const raw = await fs.readFile(path.join(cmdDir, name), 'utf8');
    assert.match(raw, /^---\n[\s\S]*?description:\s*.+\n[\s\S]*?agent:\s*jedi\n[\s\S]*?---/, `${name} frontmatter invalide`);
  }
});

test('opencode: agent frontmatter is valid and delegated skill agents stay read-only', async () => {
  const agentDir = path.resolve('.opencode/agents');
  const entries = (await fs.readdir(agentDir)).filter((f) => f.endsWith('.md'));
  assert.ok(entries.length >= 3);
  for (const name of entries) {
    const raw = await fs.readFile(path.join(agentDir, name), 'utf8');
    assert.match(raw, /^---\n[\s\S]*?description:\s*.+\n[\s\S]*?mode:\s*(primary|subagent)\n[\s\S]*?---/, `${name} frontmatter invalide`);
  }
  for (const name of ['jedi-skill-scout.md', 'jedi-skill-scout-deep.md', 'jedi-skill-confirmer.md']) {
    const raw = await fs.readFile(path.join(agentDir, name), 'utf8');
    assert.match(raw, /mode:\s*subagent/, `${name} doit être un sous-agent`);
    assert.match(raw, /action:\s*shell\n\s*resource:\s*"\*"\n\s*effect:\s*deny/, `${name} ne doit pas avoir accès au shell`);
    assert.match(raw, /action:\s*jedi_knowledge\n\s*resource:\s*"\*"\n\s*effect:\s*allow/, `${name} doit pouvoir interroger la KB`);
    assert.match(raw, /action:\s*jedi_run_binary\n\s*resource:\s*"\*"\n\s*effect:\s*deny/, `${name} ne doit pas exécuter de binaire`);
    assert.doesNotMatch(raw, /action:\s*shell\n\s*resource:\s*"\*"\n\s*effect:\s*allow/, `${name} ne doit jamais autoriser le shell`);
  }
});

test('security: remote endpoint guard allows loopback and blocks external/metadata targets by default', async () => {
  await assertRemoteEndpointAllowed('127.0.0.1:9000', {});
  await assertRemoteEndpointAllowed('tcp://127.0.0.1:9000', {});
  await assert.rejects(() => assertRemoteEndpointAllowed('169.254.169.254:80', {}));
  await assert.rejects(() => assertRemoteEndpointAllowed('93.184.216.34:443', {}));
  await assert.rejects(() => assertRemoteEndpointAllowed('93.184.216.34:443', { JEDI_ALLOWED_REMOTE_HOSTS: 'lab.internal' }));
});

test('security: formatBoundedJsonOutput keeps valid JSON and caps size', () => {
  const big = { items: Array.from({ length: 500 }, (_, i) => `ligne-${i}-${'x'.repeat(40)}`) };
  const out = formatBoundedJsonOutput(big, 4096);
  assert.ok(Buffer.byteLength(out, 'utf8') <= 4096);
  const parsed = JSON.parse(out) as { truncated: boolean; originalBytes: number; preview: string };
  assert.equal(parsed.truncated, true);
  assert.ok(parsed.originalBytes > 4096);
  assert.ok(parsed.preview.length > 100);
});

test('security: EvidenceLedger verifies verbatim output excerpts and rejects fabrication', () => {
  const ledger = new EvidenceLedger();
  const rec = ledger.record({
    tool: 'jedi_run_binary',
    command: 'target.bin',
    stdout: 'Segmentation fault at 0x41414141\n',
    exitCode: 139,
    signal: 'SIGSEGV',
    networkIsolated: true,
  });

  assert.equal(ledger.verifyExcerpt('ev-inexistant', 'Segmentation fault').verified, false);
  assert.equal(ledger.verifyExcerpt(rec.id, 'short').verified, false);
  assert.equal(ledger.verifyExcerpt(rec.id, 'Totally fabricated crash output').verified, false);
  const ok = ledger.verifyExcerpt(rec.id, 'segmentation fault at 0x41414141');
  assert.equal(ok.verified, true);
  assert.equal(ok.record?.outputSha256, rec.outputSha256);
});

test('jobs: McpJobManager handles lifecycle, cancellation, and concurrency bounds', async () => {
  const manager = new McpJobManager({ maxConcurrent: 1, maxHistory: 10 });
  const job1 = manager.start({
    tool: 'demo',
    label: 'first',
    runner: async () => {
      await new Promise((r) => setTimeout(r, 40));
      return { done: true };
    },
  });
  const job2 = manager.start({
    tool: 'demo',
    label: 'second',
    runner: async () => ({ second: true }),
  });

  const cancelRes = manager.cancel(job2.id);
  assert.equal(cancelRes.cancelled, true);
  assert.equal(cancelRes.job?.status, 'cancelled');

  await new Promise((r) => setTimeout(r, 120));
  const finished = manager.get(job1.id);
  assert.equal(finished?.status, 'completed');
  assert.deepEqual(finished?.result, { done: true });
  assert.equal(manager.list(10).length, 2);
});

test('e2e stdio MCP server: handshake, validation, confinement, fuzz evidence, and verified report', async () => {
  const workDir = await fs.mkdtemp(path.join(os.tmpdir(), 'jedi-mcp-e2e-'));
  const storeDir = path.join(workDir, 'store');
  const exportDir = path.join(workDir, 'exports');
  const targetFile = path.join(workDir, 'vuln.ts');

  await fs.writeFile(
    targetFile,
    `export function parseAmount(raw: string): number {
  if (raw === 'BOOM') {
    throw new Error('CRASH_TRIGGERED_BOOM');
  }
  const n = Number(raw);
  if (!Number.isFinite(n)) return 0;
  return n;
}
`,
    'utf8',
  );

  // Fixture de compétence cybersécurité pour tester catalog/search avant la Passe A.
  const fixtureSkillsDir = path.join(workDir, 'skills-fixture');
  const fixtureSkillDir = path.join(fixtureSkillsDir, 'skills', 'testing-mcp-fixture-skill');
  await fs.mkdir(fixtureSkillDir, { recursive: true });
  await fs.writeFile(
    path.join(fixtureSkillDir, 'SKILL.md'),
    [
      '---',
      'name: testing-mcp-fixture-skill',
      'description: Procedural fixture skill about MCP and Ghidra.',
      'domain: cybersecurity',
      'subdomain: malware-analysis',
      'tags:',
      '- ghidra',
      '- fixture',
      'mitre_attack:',
      '- T1106',
      'license: Apache-2.0',
      '---',
      '# Testing MCP Fixture Skill',
      '',
      '## Overview',
      '',
      'This fixture body mentions CreateNamedPipeW and is long enough to be indexed in the knowledge base.',
      '',
    ].join('\n'),
    'utf8',
  );
  await fs.mkdir(storeDir, { recursive: true });
  const fixtureKb = new ReKnowledgeBase(path.join(storeDir, 'jedi.sqlite'));
  const fixtureImport = fixtureKb.importCyberSkills(fixtureSkillsDir, { sourcePrefix: 'fixture@test' });
  fixtureKb.close();
  assert.equal(fixtureImport.selected, 1);
  assert.ok(fixtureImport.entries >= 1);

  const client = new StdioMcpTestClient({
    JEDI_STORE_DIR: storeDir,
    JEDI_MCP_ALLOWED_ROOTS: workDir,
    // Le test « fail-closed pwn » ne doit pas dépendre du .env local.
    JEDI_PWN_NATIVE_EXEC: '',
    JEDI_WINE_PE_EXEC: '',
  });

  try {
    // 1. Malformed JSON & invalid batch
    client.sendRaw('{not json');
    assert.equal((await client.waitRawResponse()).error?.code, -32700);
    client.sendRaw('[]');
    assert.equal((await client.waitRawResponse()).error?.code, -32600);

    // 2. Initialize + initialized notification + ping
    const initRes = await client.request('initialize', {
      protocolVersion: '2025-06-18',
      capabilities: {},
      clientInfo: { name: 'opencode-test', version: '1.0.0' },
    });
    const initResult = initRes.result as {
      protocolVersion: string;
      serverInfo: { name: string };
      capabilities: { tools: unknown };
    };
    assert.equal(initResult.protocolVersion, '2025-06-18');
    assert.equal(initResult.serverInfo.name, 'jedi-mcp');
    assert.ok(initResult.capabilities.tools);
    client.notify('notifications/initialized');

    const pingRes = await client.request('ping');
    assert.deepEqual(pingRes.result, {});

    // 3. Unknown method & unknown tool & unknown parameter
    assert.equal((await client.request('does/not/exist')).error?.code, -32601);
    assert.equal((await client.request('tools/call', { name: 'unknown_tool', arguments: {} })).error?.code, -32602);
    assert.equal(
      (await client.request('tools/call', { name: 'jedi_health', arguments: { unexpected: true } })).error?.code,
      -32602,
    );

    // 4. tools/list schema rigor
    const listRes = await client.request('tools/list');
    const tools = (listRes.result as { tools: Array<{ name: string; inputSchema: { additionalProperties?: boolean } }> }).tools;
    assert.equal(tools.length, 19);
    assert.equal(new Set(tools.map((t) => t.name)).size, 19);
    for (const tool of tools) {
      assert.equal(tool.inputSchema.additionalProperties, false, `${tool.name} must forbid unknown keys`);
    }

    // Verify every tool has an explicit rule in opencode.json
    const opencodeCfg = JSON.parse(await fs.readFile(path.resolve('opencode.json'), 'utf8')) as {
      permissions: Array<{ action: string }>;
    };
    const configuredActions = new Set(opencodeCfg.permissions.map((p) => p.action));
    for (const tool of tools) {
      assert.ok(configuredActions.has(tool.name), `opencode.json must declare permission for ${tool.name}`);
    }

    // 5. jedi_health readiness checklist
    const healthRes = await client.request('tools/call', { name: 'jedi_health', arguments: {} });
    const healthPayload = JSON.parse((healthRes.result as { content: Array<{ text: string }> }).content[0].text) as {
      ok: boolean;
      desktopExcluded: boolean;
      readiness: {
        filesystemLocked: boolean;
        allowedRootsSource: string;
        playbooksCount: number;
        recommendations: string[];
      };
      isolation: { failClosedEnabled: boolean; allowedRootsConfigured: number };
    };
    assert.equal(healthPayload.ok, true);
    assert.equal(healthPayload.desktopExcluded, true);
    assert.equal(healthPayload.isolation.failClosedEnabled, true);
    assert.equal(healthPayload.isolation.allowedRootsConfigured, 1);
    assert.equal(healthPayload.readiness.filesystemLocked, true);
    assert.equal(healthPayload.readiness.allowedRootsSource, 'env');
    assert.equal(healthPayload.readiness.playbooksCount, RE_PLAYBOOKS.length);
    assert.equal((healthPayload.readiness as { playbooksVersion?: string }).playbooksVersion, PLAYBOOKS_VERSION);
    assert.ok(Array.isArray(healthPayload.readiness.recommendations));

    // 6. Path confinement blocks reading /etc/passwd outside allowed root
    const deniedRes = await client.request('tools/call', {
      name: 'jedi_inspect_source',
      arguments: { filePath: '/etc/passwd', targetFunction: 'main' },
    });
    assert.equal((deniedRes.result as { isError: boolean }).isError, true);
    const deniedPayload = JSON.parse((deniedRes.result as { content: Array<{ text: string }> }).content[0].text) as {
      kind: string;
    };
    assert.equal(deniedPayload.kind, 'security_denied');

    // 7. Remote replay blocks external IP by default
    const remoteDenied = await client.request('tools/call', {
      name: 'jedi_symbolic_and_pwn',
      arguments: { action: 'remote_replay', remote: '93.184.216.34:80', payload: 'GET /' },
    });
    assert.equal((remoteDenied.result as { isError: boolean }).isError, true);

    // 8. AST slice on real target file
    const sliceRes = await client.request('tools/call', {
      name: 'jedi_inspect_source',
      arguments: { filePath: targetFile, targetFunction: 'parseAmount' },
    });
    assert.equal((sliceRes.result as { isError: boolean }).isError, false);
    const slicePayload = JSON.parse((sliceRes.result as { content: Array<{ text: string }> }).content[0].text) as {
      ok: boolean;
      slice: { signature: string };
    };
    assert.equal(slicePayload.ok, true);
    assert.ok(slicePayload.slice.signature.includes('parseAmount'));

    // 9. Fuzz harness + real source greybox execution producing an evidenceId
    const harnessRes = await client.request('tools/call', {
      name: 'jedi_fuzz',
      arguments: { action: 'harness', targetFunction: 'parse_packet', harnessMode: 'libfuzzer' },
    });
    assert.equal((harnessRes.result as { isError: boolean }).isError, false);

    const fuzzRes = await client.request('tools/call', {
      name: 'jedi_fuzz',
      arguments: {
        action: 'source_greybox',
        filePath: targetFile,
        targetFunction: 'parseAmount',
        budgetMs: 1500,
        maxExecutions: 100,
      },
    });
    assert.equal((fuzzRes.result as { isError: boolean }).isError, false);
    const fuzzPayload = JSON.parse((fuzzRes.result as { content: Array<{ text: string }> }).content[0].text) as {
      ok: boolean;
      evidenceId: string;
      report: { totalExecutions: number };
    };
    assert.equal(fuzzPayload.ok, true);
    assert.ok(fuzzPayload.evidenceId.startsWith('ev-'));
    assert.ok(fuzzPayload.report.totalExecutions > 0);

    // 10. jedi_save_report rejects fabricated excerpt
    const badReport = await client.request('tools/call', {
      name: 'jedi_save_report',
      arguments: {
        projectName: 'demo',
        targetFunction: 'parseAmount',
        language: 'typescript',
        executiveSummary: 'Test anti-hallucination',
        bugs: [
          {
            title: 'Fake bug',
            severity: 'critique',
            rootCause: 'None',
            failingInput: 'fake',
            observedBehavior: 'fake',
            expectedBehavior: 'safe',
            evidenceId: fuzzPayload.evidenceId,
            pocExcerpt: 'COMPLETELY_FAKE_OUTPUT_999',
          },
        ],
      },
    });
    const badPayload = JSON.parse((badReport.result as { content: Array<{ text: string }> }).content[0].text) as {
      saved: boolean;
      rejected: Array<{ reason: string }>;
    };
    assert.equal(badPayload.saved, false);
    assert.equal(badPayload.rejected.length, 1);

    // 11. jedi_save_report accepts verified evidence excerpt and exports MD/SARIF/JUnit
    const excerpt = `"totalExecutions":${fuzzPayload.report.totalExecutions}`;
    const goodReport = await client.request('tools/call', {
      name: 'jedi_save_report',
      arguments: {
        projectName: 'demo-verified',
        targetFunction: 'parseAmount',
        language: 'typescript',
        executiveSummary: 'Rapport vérifié par test MCP e2e.',
        exportDir,
        bugs: [
          {
            title: 'Crash sur entrée BOOM',
            severity: 'elevee',
            rootCause: 'Exception non gérée sur sentinelle BOOM.',
            failingInput: 'BOOM',
            observedBehavior: 'Campagne greybox exécutée avec preuve enregistrée.',
            expectedBehavior: 'Validation sûre de la chaîne.',
            evidenceId: fuzzPayload.evidenceId,
            pocExcerpt: excerpt,
          },
        ],
      },
    });
    assert.equal((goodReport.result as { isError: boolean }).isError, false);
    const goodPayload = JSON.parse((goodReport.result as { content: Array<{ text: string }> }).content[0].text) as {
      saved: boolean;
      verifiedBugCount: number;
      writtenFiles: string[];
    };
    assert.equal(goodPayload.saved, true);
    assert.equal(goodPayload.verifiedBugCount, 1);
    assert.equal(goodPayload.writtenFiles.length, 3);
    for (const f of goodPayload.writtenFiles) {
      const stat = await fs.stat(f);
      assert.ok(stat.size > 0);
    }

    // 12. jedi_job list
    const jobRes = await client.request('tools/call', { name: 'jedi_job', arguments: { action: 'list' } });
    assert.equal((jobRes.result as { isError: boolean }).isError, false);

    // 13. jedi_knowledge playbooks lookup
    const pbRes = await client.request('tools/call', {
      name: 'jedi_knowledge',
      arguments: { action: 'playbooks', query: 'fuzz crash' },
    });
    assert.equal((pbRes.result as { isError: boolean }).isError, false);
    const pbPayload = JSON.parse((pbRes.result as { content: Array<{ text: string }> }).content[0].text) as {
      totalPlaybooks: number;
      playbooks: Array<{ id: string }>;
    };
    assert.equal(pbPayload.totalPlaybooks, RE_PLAYBOOKS.length);
    assert.ok(pbPayload.playbooks.length > 0);

    // 14. jedi_worker list & fail-closed pwn native execution check
    const workerListRes = await client.request('tools/call', { name: 'jedi_worker', arguments: { action: 'list' } });
    assert.equal((workerListRes.result as { isError: boolean }).isError, false);
    const workerPwnDenied = await client.request('tools/call', {
      name: 'jedi_worker',
      arguments: { action: 'dispatch', kind: 'pwn_analysis', binaryPath: targetFile },
    });
    assert.equal((workerPwnDenied.result as { isError: boolean }).isError, true);

    const workerQueueRes = await client.request('tools/call', {
      name: 'jedi_worker',
      arguments: { action: 'dispatch', kind: 'ghidra_decompile', binaryPath: targetFile, targetFunction: 'parseAmount' },
    });
    assert.equal((workerQueueRes.result as { isError: boolean }).isError, false);
    const workerQueuePayload = JSON.parse((workerQueueRes.result as { content: Array<{ text: string }> }).content[0].text) as {
      ok: boolean;
      job: { id: string; status: string; kind: string };
    };
    assert.equal(workerQueuePayload.ok, true);
    assert.equal(workerQueuePayload.job.kind, 'ghidra_decompile');
    assert.equal(workerQueuePayload.job.status, 'queued');

    const workerStatusRes = await client.request('tools/call', {
      name: 'jedi_worker',
      arguments: { action: 'status', jobId: workerQueuePayload.job.id },
    });
    assert.equal((workerStatusRes.result as { isError: boolean }).isError, false);

    // 15. jedi_worker cancel
    const workerCancelRes = await client.request('tools/call', {
      name: 'jedi_worker',
      arguments: { action: 'cancel', jobId: workerQueuePayload.job.id },
    });
    assert.equal((workerCancelRes.result as { isError: boolean }).isError, false);
    const workerCancelPayload = JSON.parse((workerCancelRes.result as { content: Array<{ text: string }> }).content[0].text) as {
      job: { status: string };
    };
    assert.equal(workerCancelPayload.job.status, 'cancelled');

    // 15b. A/B/C triage methodology: RAG sequential block, batch<=5, FP/FN, sast_scan, clean closure, pivot
    const sastTarget = path.join(workDir, 'sast_sample.ts');
    await fs.writeFile(sastTarget, 'export function bad(s: string) { return eval(s); }\n', 'utf8');

    const startRes = await client.request('tools/call', {
      name: 'jedi_triage_session',
      arguments: {
        action: 'start',
        targetName: 'sample-api',
        targetPath: sastTarget,
        method: 'A',
        budgetMinutes: 10,
      },
    });
    assert.equal((startRes.result as { isError: boolean }).isError, false);
    const startPayload = JSON.parse((startRes.result as { content: Array<{ text: string }> }).content[0].text) as {
      session: { id: string; phase: string };
      ragLocked: boolean;
    };
    assert.equal(startPayload.ragLocked, true);
    assert.equal(startPayload.session.phase, 'trust_mapping');

    // During Pass A step 1, both jedi_knowledge(search) and list_fp_fn MUST be blocked
    const blockedRag = await client.request('tools/call', {
      name: 'jedi_knowledge',
      arguments: { action: 'search', query: 'eval' },
    });
    assert.equal((blockedRag.result as { isError: boolean }).isError, true);
    const blockedRagPayload = JSON.parse((blockedRag.result as { content: Array<{ text: string }> }).content[0].text) as {
      kind: string;
    };
    assert.equal(blockedRagPayload.kind, 'security_denied');

    const blockedFpFn = await client.request('tools/call', {
      name: 'jedi_triage_session',
      arguments: { action: 'list_fp_fn' },
    });
    assert.equal((blockedFpFn.result as { isError: boolean }).isError, true);

    // close_clean MUST be refused while still in Pass A step 1 (trust_mapping)
    const closeDuringTrustMapping = await client.request('tools/call', {
      name: 'jedi_triage_session',
      arguments: {
        action: 'close_clean',
        coveredZones: ['api-auth'],
        humanReviewPoints: ['vérifier validation du jeton'],
      },
    });
    assert.equal(closeDuringTrustMapping.error?.code, -32602);
    assert.match(closeDuringTrustMapping.error?.message ?? '', /trust_mapping|Passe A étape 1/);

    // Le catalogue des compétences reste accessible pendant la Passe A (index, sans corps)
    const catalogRes = await client.request('tools/call', {
      name: 'jedi_knowledge',
      arguments: { action: 'catalog' },
    });
    assert.equal((catalogRes.result as { isError: boolean }).isError, false);
    const catalogPayload = JSON.parse((catalogRes.result as { content: Array<{ text: string }> }).content[0].text) as {
      totalSkills: number;
      subdomains: Array<{ subdomain: string; count: number }>;
      skills: Array<{ name: string; subdomain: string; description: string }>;
    };
    assert.equal(catalogPayload.totalSkills, 1);
    assert.equal(catalogPayload.skills[0].name, 'testing-mcp-fixture-skill');
    assert.equal(catalogPayload.skills[0].subdomain, 'malware-analysis');
    assert.equal(catalogPayload.subdomains[0].subdomain, 'malware-analysis');

    // La recherche restreinte à category: "cyber-skill" (avec filtre subdomain/tags) est autorisée
    const skillSearchRes = await client.request('tools/call', {
      name: 'jedi_knowledge',
      arguments: {
        action: 'search',
        category: 'cyber-skill',
        subdomain: 'malware-analysis',
        query: 'CreateNamedPipeW',
      },
    });
    assert.equal((skillSearchRes.result as { isError: boolean }).isError, false);
    const skillSearchPayload = JSON.parse(
      (skillSearchRes.result as { content: Array<{ text: string }> }).content[0].text,
    ) as { hits: Array<{ id: string; tags: string[] }>; ragLocked: boolean };
    assert.equal(skillSearchPayload.ragLocked, true);
    assert.ok(skillSearchPayload.hits.length >= 1);
    assert.ok(skillSearchPayload.hits[0].id.startsWith('skill-testing-mcp-fixture-skill'));
    assert.ok(skillSearchPayload.hits[0].tags.includes('malware-analysis'));
    assert.ok(skillSearchPayload.hits[0].tags.includes('T1106'));

    // Un tag absent renvoie bien 0 hit (vrai filtre, pas un ajout OR à la requête FTS)
    const skillWrongTagRes = await client.request('tools/call', {
      name: 'jedi_knowledge',
      arguments: {
        action: 'search',
        category: 'cyber-skill',
        tags: ['cloud-security'],
        query: 'CreateNamedPipeW',
      },
    });
    assert.equal((skillWrongTagRes.result as { isError: boolean }).isError, false);
    const skillWrongTagPayload = JSON.parse(
      (skillWrongTagRes.result as { content: Array<{ text: string }> }).content[0].text,
    ) as { hits: unknown[] };
    assert.equal(skillWrongTagPayload.hits.length, 0);

    // Reject >5 entry points in a single batch
    const tooManyEntries = await client.request('tools/call', {
      name: 'jedi_triage_session',
      arguments: {
        action: 'advance',
        entryPoints: Array.from({ length: 6 }, (_, i) => ({ name: `ep${i}`, trustSignal: 'header' })),
      },
    });
    assert.equal(tooManyEntries.error?.code, -32602);

    // Reject advance with 0 entry points
    const zeroEntries = await client.request('tools/call', {
      name: 'jedi_triage_session',
      arguments: { action: 'advance' },
    });
    assert.equal(zeroEntries.error?.code, -32602);

    // Valid Pass A exit batch unlocks RAG and FP/FN registry
    const advanceRes = await client.request('tools/call', {
      name: 'jedi_triage_session',
      arguments: {
        action: 'advance',
        entryPoints: [
          { name: 'POST /api/eval', trustSignal: 'Bearer token requis', batch: 1 },
        ],
      },
    });
    assert.equal((advanceRes.result as { isError: boolean }).isError, false);
    const advancePayload = JSON.parse((advanceRes.result as { content: Array<{ text: string }> }).content[0].text) as {
      ragLocked: boolean;
    };
    assert.equal(advancePayload.ragLocked, false);

    // close_clean MUST be refused with zero structured log (declarative args are not enough)
    const closeWithoutLog = await client.request('tools/call', {
      name: 'jedi_triage_session',
      arguments: {
        action: 'close_clean',
        coveredZones: ['api-auth'],
        humanReviewPoints: ['vérifier validation du jeton'],
      },
    });
    assert.equal(closeWithoutLog.error?.code, -32602);
    assert.match(closeWithoutLog.error?.message ?? '', /journalisez/i);

    // Record an FP/FN entry and confirm it surfaces post-Pass A
    const recFpFn = await client.request('tools/call', {
      name: 'jedi_triage_session',
      arguments: {
        action: 'record_fp_fn',
        fpFnKind: 'fp',
        pattern: 'eval_demo',
        reason: 'Exemple statique hors prod',
        playbookId: 'xrefs',
      },
    });
    assert.equal((recFpFn.result as { isError: boolean }).isError, false);

    const unlockedRag = await client.request('tools/call', {
      name: 'jedi_knowledge',
      arguments: { action: 'search', query: 'eval_demo' },
    });
    assert.equal((unlockedRag.result as { isError: boolean }).isError, false);
    const unlockedRagPayload = JSON.parse((unlockedRag.result as { content: Array<{ text: string }> }).content[0].text) as {
      postPassAReadOnly: boolean;
      fpFnHints: Array<{ pattern: string }>;
    };
    assert.equal(unlockedRagPayload.postPassAReadOnly, true);
    assert.ok(unlockedRagPayload.fpFnHints.some((h) => h.pattern === 'eval_demo'));

    // Log structured zone + pre/post RAG delta
    const logRes = await client.request('tools/call', {
      name: 'jedi_triage_session',
      arguments: {
        action: 'log',
        zone: 'api-auth',
        inputSummary: 'Header sans jeton',
        rawOutcome: '401 attendu',
        preRagNote: 'Contrôle présent',
        postRagDelta: 'inchangé',
      },
    });
    assert.equal((logRes.result as { isError: boolean }).isError, false);

    // close_clean MUST be refused before independent sast_scan
    const closeNoSast = await client.request('tools/call', {
      name: 'jedi_triage_session',
      arguments: {
        action: 'close_clean',
        coveredZones: ['api-auth', 'api-eval'],
        humanReviewPoints: ['vérifier validation du jeton', 'vérifier parsing JSON'],
      },
    });
    assert.equal(closeNoSast.error?.code, -32602);

    // Run independent sast_scan
    const sastRes = await client.request('tools/call', {
      name: 'jedi_triage_session',
      arguments: { action: 'sast_scan' },
    });
    assert.equal((sastRes.result as { isError: boolean }).isError, false);
    const sastPayload = JSON.parse((sastRes.result as { content: Array<{ text: string }> }).content[0].text) as {
      evidenceId: string;
      report: { totalFindings: number };
    };
    assert.ok(sastPayload.evidenceId.startsWith('ev-'));
    assert.ok(sastPayload.report.totalFindings >= 1);

    // close_clean MUST be refused if sast findings exist without explicit disposition
    const closeUnreviewed = await client.request('tools/call', {
      name: 'jedi_triage_session',
      arguments: {
        action: 'close_clean',
        coveredZones: ['api-auth', 'api-eval'],
        humanReviewPoints: ['vérifier validation du jeton'],
      },
    });
    assert.equal(closeUnreviewed.error?.code, -32602);

    // close_clean succeeds with disposition + humanReviewPoints + export
    const closeOk = await client.request('tools/call', {
      name: 'jedi_triage_session',
      arguments: {
        action: 'close_clean',
        coveredZones: ['api-auth', 'api-eval'],
        sastDisposition: 'false_positives_reviewed',
        humanReviewPoints: ['vérifier validation du jeton', 'vérifier gestion d’erreur eval'],
        exportDir,
      },
    });
    assert.equal((closeOk.result as { isError: boolean }).isError, false);
    const closeOkPayload = JSON.parse((closeOk.result as { content: Array<{ text: string }> }).content[0].text) as {
      closed: boolean;
      closure: { id: string; exportPath: string };
    };
    assert.equal(closeOkPayload.closed, true);
    assert.ok((await fs.stat(closeOkPayload.closure.exportPath)).size > 0);

    const closuresRes = await client.request('tools/call', {
      name: 'jedi_triage_session',
      arguments: { action: 'list_closures', targetName: 'sample-api' },
    });
    assert.equal((closuresRes.result as { isError: boolean }).isError, false);
    const closuresPayload = JSON.parse((closuresRes.result as { content: Array<{ text: string }> }).content[0].text) as {
      closures: Array<{ id: string }>;
    };
    assert.ok(closuresPayload.closures.some((c) => c.id === closeOkPayload.closure.id));

    // Pivot A -> B test
    const pivotStart = await client.request('tools/call', {
      name: 'jedi_triage_session',
      arguments: { action: 'start', targetName: 'opaque-bin', method: 'A' },
    });
    const pivotStartPayload = JSON.parse((pivotStart.result as { content: Array<{ text: string }> }).content[0].text) as {
      session: { id: string };
    };
    const pivotRes = await client.request('tools/call', {
      name: 'jedi_triage_session',
      arguments: {
        action: 'advance',
        sessionId: pivotStartPayload.session.id,
        pivotTo: 'B',
        reason: 'Binaire obfusqué, frontière invisible',
      },
    });
    assert.equal((pivotRes.result as { isError: boolean }).isError, false);
    const pivotPayload = JSON.parse((pivotRes.result as { content: Array<{ text: string }> }).content[0].text) as {
      pivoted: boolean;
      ragLocked: boolean;
      session: { method: string; pivotHistory: Array<{ from: string; to: string }> };
    };
    assert.equal(pivotPayload.pivoted, true);
    assert.equal(pivotPayload.ragLocked, false);
    assert.equal(pivotPayload.session.method, 'B');
    assert.equal(pivotPayload.session.pivotHistory.length, 1);

    // 15b. tool_install dispatch (validates manager/packages strictly, requires tool_install capability, cancels cleanly)
    const installBadMgr = await client.request('tools/call', {
      name: 'jedi_worker',
      arguments: {
        action: 'dispatch',
        kind: 'tool_install',
        manager: 'apt',
        packages: ['nmap'],
      },
    });
    assert.equal(installBadMgr.error?.code, -32602);

    const installBadFlag = await client.request('tools/call', {
      name: 'jedi_worker',
      arguments: {
        action: 'dispatch',
        kind: 'tool_install',
        manager: 'pip',
        packages: ['--index-url'],
      },
    });
    assert.equal(installBadFlag.error?.code, -32602);

    const installOk = await client.request('tools/call', {
      name: 'jedi_worker',
      arguments: {
        action: 'dispatch',
        kind: 'tool_install',
        manager: 'pip',
        packages: ['pwntools==4.12.0', 'capstone'],
      },
    });
    assert.equal((installOk.result as { isError: boolean }).isError, false);
    const installPayload = JSON.parse((installOk.result as { content: Array<{ text: string }> }).content[0].text) as {
      job: { id: string; kind: string; requiredCapabilities: string[] };
    };
    assert.equal(installPayload.job.kind, 'tool_install');
    assert.deepEqual(installPayload.job.requiredCapabilities, ['tool_install']);

    const cancelInstall = await client.request('tools/call', {
      name: 'jedi_worker',
      arguments: { action: 'cancel', jobId: installPayload.job.id },
    });
    assert.equal((cancelInstall.result as { isError: boolean }).isError, false);

    // 16. Restart MCP server against same JEDI_STORE_DIR and verify SQLite evidence persists!
    await client.close();
    const client2 = new StdioMcpTestClient({
      JEDI_STORE_DIR: storeDir,
      JEDI_MCP_ALLOWED_ROOTS: workDir,
      JEDI_PWN_NATIVE_EXEC: '',
      JEDI_WINE_PE_EXEC: '',
    });
    try {
      await client2.request('initialize', {
        protocolVersion: '2025-06-18',
        capabilities: {},
        clientInfo: { name: 'opencode-restart-test', version: '1.0.0' },
      });
      client2.notify('notifications/initialized');
      const persistRes = await client2.request('tools/call', {
        name: 'jedi_knowledge',
        arguments: { action: 'list_evidence', limit: 10 },
      });
      assert.equal((persistRes.result as { isError: boolean }).isError, false);
      const persistPayload = JSON.parse((persistRes.result as { content: Array<{ text: string }> }).content[0].text) as {
        evidence: Array<{ id: string }>;
      };
      assert.ok(
        persistPayload.evidence.some((e) => e.id === fuzzPayload.evidenceId),
        'Evidence must persist in SQLite across MCP server restarts',
      );
    } finally {
      await client2.close();
    }
  } finally {
    await client.close();
    await fs.rm(workDir, { recursive: true, force: true });
  }
});

test('validateToolInstallRequest stays aligned between server and worker daemon', () => {
  const validCases: Array<{ manager: string; packages: string[] }> = [
    { manager: 'pip', packages: ['capstone', 'pwntools==4.12.0', 'requests[socks]>=2.31,<3.0'] },
    { manager: 'npm', packages: ['tree-sitter-cli', '@scope/pkg@1.2.3'] },
    { manager: 'cargo', packages: ['ripgrep', 'hexyl@0.14.0'] },
    { manager: 'go', packages: ['github.com/ffuf/ffuf/v2@latest'] },
  ];
  for (const c of validCases) {
    assert.deepEqual(validateToolInstallRequest(c.manager, c.packages), c);
    assert.deepEqual(validateWorkerToolInstallRequest(c), c);
  }

  const invalidCases: Array<{ manager: string; packages: string[] }> = [
    { manager: 'apt', packages: ['curl'] },
    { manager: 'pip', packages: ['--extra-index-url'] },
    { manager: 'pip', packages: ['pkg;id'] },
    { manager: 'pip', packages: ['https://evil.example/a.whl'] },
    { manager: 'npm', packages: ['git+https://evil.example/repo.git'] },
    { manager: 'npm', packages: ['../local-pkg'] },
    { manager: 'cargo', packages: ['$(whoami)'] },
    { manager: 'go', packages: ['github.com/a/../b'] },
    { manager: 'pip', packages: [] },
    { manager: 'pip', packages: Array.from({ length: 16 }, (_, i) => `pkg${i}`) },
  ];
  for (const c of invalidCases) {
    assert.throws(() => validateToolInstallRequest(c.manager, c.packages));
    assert.throws(() => validateWorkerToolInstallRequest(c));
  }
});
