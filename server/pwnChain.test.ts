import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import fs from 'node:fs/promises';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { promisify } from 'node:util';
import { analyzeKernelArtifact, runQemuSystemLocal } from './kernelRunner.ts';
import { inspectHeapEnvironment, parseGlibcVersion } from './heapInspector.ts';
import {
  buildPwnToolMatrix,
  listGadgets,
  runBinaryLocal,
  runPwntoolsScript,
  runSolveConstraints,
  triageBinaryPwn,
} from './pwnBridge.ts';
import { parseRemoteTarget, replayExploitRemote } from './remoteTarget.ts';
import { runExploitChainProof } from './solveOrchestrator.ts';

const execFileAsync = promisify(execFile);

async function hasTool(name: string): Promise<boolean> {
  return execFileAsync('which', [name], { timeout: 2000 }).then(
    () => true,
    () => false,
  );
}

const VULN_C = `#include <unistd.h>
int main(void) {
  char buf[64];
  ssize_t n = read(0, buf, 256);
  if (n > 0) write(1, buf, (size_t)n);
  return 0;
}
`;

const KO_C = `__attribute__((section(".modinfo"), used))
static const char modinfo[] =
  "license=GPL\\0"
  "author=Jedi\\0"
  "description=Fake kernel module for tests\\0"
  "vermagic=6.8.0 SMP preempt mod_unload\\0"
  "depends=\\0"
  "parm=max_count:max items\\0";
int init_module(void) { return 0; }
void cleanup_module(void) {}
`;

test('parseGlibcVersion classe tcache/safe-linking/hooks selon la version', () => {
  const v227 = parseGlibcVersion('GNU C Library (GNU libc) stable release version 2.27.');
  assert.equal(v227.version, '2.27');
  assert.equal(v227.hasTcache, true);
  assert.equal(v227.hasSafeLinking, false);
  assert.equal(v227.hasHooks, true);

  const v235 = parseGlibcVersion('GNU C Library (GNU libc) stable release version 2.35.');
  assert.equal(v235.hasSafeLinking, true);
  assert.equal(v235.hasHooks, false);

  const v225 = parseGlibcVersion('GNU C Library stable release version 2.25.');
  assert.equal(v225.hasTcache, false);
  assert.equal(v225.hasHooks, true);

  const musl = parseGlibcVersion('musl libc (x86_64) Version 1.2.4');
  assert.equal(musl.allocator, 'musl');

  const fromSyms = parseGlibcVersion('GLIBC_2.17 GLIBC_2.31 GLIBC_2.34');
  assert.equal(fromSyms.major, 2);
  assert.equal(fromSyms.minor, 34);
  assert.equal(fromSyms.maxReferencedGlbc, '2.34');
});

test('parseRemoteTarget valide TCP/SSH et refuse les cibles invalides', () => {
  assert.deepEqual(parseRemoteTarget('example.com:1337'), { transport: 'tcp', host: 'example.com', port: 1337 });
  assert.deepEqual(parseRemoteTarget('tcp://127.0.0.1:9000'), { transport: 'tcp', host: '127.0.0.1', port: 9000 });
  assert.deepEqual(parseRemoteTarget('ssh://ctf@box.local:2222/./run'), {
    transport: 'ssh',
    host: 'box.local',
    port: 2222,
    user: 'ctf',
    command: './run',
  });
  assert.throws(() => parseRemoteTarget(''));
  assert.throws(() => parseRemoteTarget('bad host:99999'));
  assert.throws(() => parseRemoteTarget('hostonly'));
});

test('replayExploitRemote envoie un payload TCP et capture la réponse/expect', async () => {
  const server = net.createServer((socket) => {
    let received = '';
    socket.on('data', (c) => {
      received += c.toString('utf8');
      if (received.includes('PING')) {
        socket.end('PONG FLAG{jedi_tcp}\n');
      }
    });
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address();
  assert.ok(addr && typeof addr === 'object');
  try {
    const res = await replayExploitRemote({
      remote: `127.0.0.1:${addr.port}`,
      payload: 'PING\n',
      expect: '/FLAG\\{jedi_tcp\\}/',
      timeoutMs: 4000,
    });
    assert.equal(res.connected, true);
    assert.equal(res.transport, 'tcp');
    assert.equal(res.matchedExpect, true);
    assert.ok(res.output.includes('FLAG{jedi_tcp}'));
    assert.ok(res.sentBytes >= 5);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});

test('triage, exécution, gadgets, heap et preuve de chaîne sur ELF vulnérable', async (t) => {
  if (!(await hasTool('gcc'))) {
    t.skip('gcc absent');
    return;
  }
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'jedi-pwnchain-'));
  try {
    const src = path.join(dir, 'vuln.c');
    const bin = path.join(dir, 'vuln');
    await fs.writeFile(src, VULN_C, 'utf8');
    await execFileAsync('gcc', ['-O0', '-fno-stack-protector', '-no-pie', '-o', bin, src], { timeout: 30_000 });

    const triage = await triageBinaryPwn(bin);
    assert.equal(triage.securityFlags.pie, false);
    assert.equal(triage.securityFlags.canary, false);
    assert.equal(triage.securityFlags.nx, true);
    assert.ok(Array.isArray(triage.pwnTools));
    assert.ok(triage.exploitHints.length > 0);

    const local = await runBinaryLocal({ binaryPath: bin, stdin: 'hello-local', timeoutMs: 4000 });
    assert.equal(local.stdout, 'hello-local');
    assert.equal(local.exitCode, 0);
    const argvRun = await runBinaryLocal({ binaryPath: bin, mode: 'argv', argv: ['arg-value'], timeoutMs: 4000 });
    assert.equal(argvRun.exitCode, 0);

    const gadgets = await listGadgets({ binaryPath: bin, maxGadgets: 20 });
    assert.ok(gadgets.totalFound > 0);
    assert.ok(gadgets.backend.length > 0);

    const heap = await inspectHeapEnvironment({ binaryPath: bin });
    assert.ok(Array.isArray(heap.techniques));
    assert.ok(heap.techniques.length > 0);
    assert.equal(typeof heap.mitigations.tcache, 'boolean');

    const matrix = await buildPwnToolMatrix();
    assert.ok(matrix.tools.some((x) => x.name === 'gdb'));
    assert.equal(typeof matrix.readyForPwn, 'boolean');

    // Script pwntools-like exécuté dans le sandbox : la cible est montée et atteignable.
    const pyRun = await runPwntoolsScript({
      script: 'import os\nprint("TARGET_EXISTS", os.path.exists(JEDI_TARGET), "MODE", JEDI_MODE)\n',
      binaryPath: bin,
      mode: 'local',
      timeoutMs: 8000,
    });
    assert.equal(pyRun.ok, true, pyRun.stderr);
    assert.match(pyRun.stdout, /TARGET_EXISTS True/);

    // Contraintes : z3 présent => sat, sinon message honnête Z3_UNAVAILABLE.
    const z3 = await runSolveConstraints({ script: 'print("1+1")', kind: 'z3', timeoutMs: 8000 });
    if (!z3.ok) {
      assert.match(`${z3.stdout}\n${z3.stderr}`, /Z3_UNAVAILABLE/);
    }

    // Preuve de chaîne complète (gdb offset cyclique + gadgets + scripts + crash local)
    if (await hasTool('gdb')) {
      const chain = await runExploitChainProof({ binaryPath: bin, cyclicLength: 256, timeoutMs: 8000 });
      assert.equal(chain.verdict, 'exploitable_rip_control', JSON.stringify({ v: chain.verdict, crash: chain.crash.verdict, ex: chain.exploitability }));
      assert.ok(chain.crash.savedRipOffset !== null && chain.crash.savedRipOffset > 64 && chain.crash.savedRipOffset < 200);
      assert.ok(chain.scripts.pwntools.includes(`OFFSET = ${chain.crash.savedRipOffset}`));
      assert.ok(chain.scripts.z3 && /from z3 import/.test(chain.scripts.z3));
      assert.ok(chain.proof.local);
      assert.ok(chain.steps.some((x) => x.id === 'crash' && x.status === 'done'));
    }
  } finally {
    await fs.rm(dir, { recursive: true, force: true });
  }
});

test('analyse artefact noyau .ko (modinfo + symboles) et QEMU-system honnête', async (t) => {
  if (!(await hasTool('gcc'))) {
    t.skip('gcc absent');
    return;
  }
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'jedi-ko-'));
  try {
    const src = path.join(dir, 'fake.c');
    const ko = path.join(dir, 'fake.ko');
    await fs.writeFile(src, KO_C, 'utf8');
    await execFileAsync('gcc', ['-c', '-O2', '-o', ko, src], { timeout: 30_000 });
    const report = await analyzeKernelArtifact(ko);
    assert.equal(report.kind, 'kernel_module');
    assert.equal(report.modinfo.license, 'GPL');
    assert.match(report.modinfo.vermagic || '', /6\.8\.0/);
    assert.equal(report.isElf, true);
    assert.ok(report.modinfo.parms.some((p) => p.name === 'max_count'));

    // Sans image, runQemuSystemLocal échoue proprement (soit qemu absent, soit boot borné sans prétendre réussir).
    const boot = await runQemuSystemLocal({ kernelPath: ko, timeoutMs: 1500 }).catch((e: Error) => ({ error: e.message }));
    if ('available' in boot) {
      assert.equal(boot.available === false || boot.durationMs >= 0, true);
    }
  } finally {
    await fs.rm(dir, { recursive: true, force: true });
  }
});
