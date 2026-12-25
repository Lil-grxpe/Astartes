import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import path from 'node:path';
import {
  buildSanitizedEnv,
  executeInSandbox,
  parseNodeCoverageTable,
  parseTapOutput,
  resolveSafePath,
  supportsLinuxUnshare,
  verifyPatchInSandbox,
} from './sandboxRunner';

test('resolveSafePath blocks directory traversal outside sandbox root', () => {
  const base = '/tmp/sondelab-sandboxes/run-123';
  assert.equal(resolveSafePath(base, 'target.ts'), path.resolve(base, 'target.ts'));
  assert.throws(() => resolveSafePath(base, '../../etc/passwd'), /interdit/);
});

test('buildSanitizedEnv strips GEMINI_API_KEY and host secrets', () => {
  process.env.GEMINI_API_KEY = 'secret-test-key';
  const env = buildSanitizedEnv('/tmp/sandbox-1');
  assert.equal(env.GEMINI_API_KEY, undefined);
  assert.equal(env.NODE_ENV, 'test');
  assert.equal(env.HOME, '/tmp/sandbox-1');
});

test('parseTapOutput extracts passed and failed tests with durations and fuzz iterations', () => {
  const tap = `TAP version 13
ok 1 - [SC-01] Cas nominal valide
  ---
  duration_ms: 1.42
  ...
not ok 2 - [FUZZ-01] Propriété total >= 0 (150 itérations)
  ---
  duration_ms: 8.85
  error: 'Contre-exemple minimal trouvé: discount=200'
  stack: |-
    at TestContext.<anonymous> (target.test.ts:18:10)
  ...
1..2
`;
  const parsed = parseTapOutput(tap, [
    {
      id: 'SC-01',
      title: 'Cas nominal valide',
      category: 'nominal',
      rationale: 'Vérifie calcul standard',
      inputSummary: 'amount=100, discount=10',
    },
    {
      id: 'FUZZ-01',
      title: 'Propriété total >= 0',
      category: 'fuzz_pbt',
      rationale: 'Fuzzing bornes',
      inputSummary: '150 tirages',
    },
  ]);
  assert.equal(parsed.length, 2);
  assert.equal(parsed[0].status, 'passed');
  assert.equal(parsed[1].id, 'FUZZ-01');
  assert.equal(parsed[1].iterations, 150);
  assert.equal(parsed[1].category, 'fuzz_pbt');
});

test('parseNodeCoverageTable parses uncovered line ranges', () => {
  const sampleOut = `# start of coverage report
# -----------------------------------------------------------------
# file         | line % | branch % | funcs % | uncovered lines
# -----------------------------------------------------------------
# target.ts    |  75.00 |    50.00 |  100.00 | 3-4 8
# -----------------------------------------------------------------
# end of coverage report`;
  const cov = parseNodeCoverageTable(sampleOut, 'target.ts', '1\n2\n3\n4\n5\n6\n7\n8\n');
  assert.ok(cov);
  assert.equal(cov.linePct, 75);
  assert.equal(cov.branchPct, 50);
  assert.deepEqual(cov.uncoveredLines, [3, 4, 8]);
});

test('executeInSandbox runs TypeScript tests with real V8 coverage and read-only isolation', async () => {
  const res = await executeInSandbox({
    language: 'typescript',
    sourceCode: `export function divide(a: number, b: number): number {\n  if (b === 0) {\n    return Infinity;\n  }\n  return a / b;\n}`,
    testCode: `
import test from 'node:test';
import assert from 'node:assert/strict';
import { divide } from './target.ts';

test('[SC-01] division normale', () => {
  assert.equal(divide(10, 2), 5);
});

test('[SC-02] division par zero doit lever une erreur', () => {
  assert.throws(() => divide(10, 0), /zero/i);
});
`,
    scenarios: [
      { id: 'SC-01', title: 'division normale', category: 'nominal', rationale: 'nominal', inputSummary: '10 / 2' },
      { id: 'SC-02', title: 'division par zero', category: 'boundary', rationale: 'zero check', inputSummary: '10 / 0' },
    ],
  });

  assert.equal(res.results.length, 2);
  assert.equal(res.results[0].status, 'passed');
  assert.equal(res.results[1].status, 'failed');
  assert.equal(res.isolation.readOnlySource, true);
  assert.ok(res.coverage && res.coverage.linePct > 0);
});

test('executeInSandbox runs Python tests with real AST/settrace line coverage', async () => {
  const res = await executeInSandbox({
    language: 'python',
    sourceCode: `def add_positive(a, b):\n    if a < 0:\n        return -1\n    return a + b\n`,
    testCode: `
import unittest
from target_module import add_positive

class TestTarget(unittest.TestCase):
    def test_SC_01_nominal(self):
        self.assertEqual(add_positive(2, 3), 5)

    def test_SC_02_negative_rejected(self):
        with self.assertRaises(ValueError):
            add_positive(-1, 5)
`,
    scenarios: [
      { id: 'SC-01', title: 'nominal', category: 'nominal', rationale: 'ok', inputSummary: '2, 3' },
      { id: 'SC-02', title: 'negative rejected', category: 'boundary', rationale: 'negative check', inputSummary: '-1, 5' },
    ],
  });

  assert.equal(res.results.length, 2);
  assert.equal(res.results[0].status, 'passed');
  assert.equal(res.results[1].status, 'failed');
  assert.ok(res.coverage && res.coverage.linePct > 50);
});

test('verifyPatchInSandbox proves differential fix passes failing test without regressions', async () => {
  const original = `export function safeSub(a: number, b: number): number {\n  return a - b;\n}`;
  const patched = `export function safeSub(a: number, b: number): number {\n  return Math.max(0, a - b);\n}`;
  const testCode = `import test from 'node:test';\nimport assert from 'node:assert/strict';\nimport { safeSub } from './target.ts';\ntest('[SC-01] nominal', () => { assert.equal(safeSub(10, 3), 7); });\ntest('[SC-02] jamais négatif', () => { assert.ok(safeSub(3, 10) >= 0); });`;

  const verification = await verifyPatchInSandbox({
    bugId: 'BUG-01',
    language: 'typescript',
    originalSourceCode: original,
    patchedSourceCode: patched,
    testCode,
    scenarios: [],
  });

  assert.equal(verification.beforePassed, 1);
  assert.equal(verification.beforeFailed, 1);
  assert.equal(verification.afterPassed, 2);
  assert.equal(verification.afterFailed, 0);
  assert.equal(verification.verified, true);
});

test('executeInSandbox enforces CLONE_NEWNET Linux network isolation blocking outbound sockets', async () => {
  const res = await executeInSandbox({
    language: 'python',
    options: { blockNetwork: true },
    sourceCode: `import socket\ndef try_outbound():\n    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n    s.settimeout(1.0)\n    s.connect(("1.1.1.1", 80))\n    return True\n`,
    testCode: `import unittest
from target_module import try_outbound

class TestNet(unittest.TestCase):
    def test_SC_01_network_must_be_blocked(self):
        with self.assertRaises(OSError):
            try_outbound()
`,
    scenarios: [{ id: 'SC-01', title: 'Blocage réseau CLONE_NEWNET', category: 'security', rationale: 'ISO réseau', inputSummary: '1.1.1.1:80' }],
  });

  assert.equal(res.isolation.networkIsolated, true);
  assert.ok(res.isolation.namespaces.includes('CLONE_NEWNET'));
  assert.equal(res.results[0].status, 'passed');
});

test('executeInSandbox blocks loopback TCP to a live host listener when network isolation is enabled', async (t) => {
  if (!(await supportsLinuxUnshare())) {
    t.skip('Linux unshare unavailable: loopback isolation test skipped');
    return;
  }

  const server = http.createServer((_req, res) => {
    res.writeHead(200, { 'Content-Type': 'text/plain' });
    res.end('host-listener-reachable');
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const address = server.address();
  assert.ok(address && typeof address === 'object');
  const port = address.port;

  try {
    const res = await executeInSandbox({
      language: 'python',
      // Pas de mock loopback : on vérifie le réseau réellement coupé par défaut.
      options: { blockNetwork: true, enableLoopbackMock: false },
      sourceCode: `import socket\ndef probe(port):\n    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n    s.settimeout(1.0)\n    try:\n        s.connect(("127.0.0.1", port))\n        return "connected"\n    except OSError as exc:\n        return "blocked:" + type(exc).__name__\n    finally:\n        s.close()\n`,
      testCode: `import unittest
from target_module import probe

class TestNet(unittest.TestCase):
    def test_SC_01_loopback_must_be_blocked(self):
        result = probe(${port})
        self.assertTrue(result.startswith("blocked:"), result)
`,
      scenarios: [
        {
          id: 'SC-01',
          title: 'Blocage TCP loopback en mode isolé',
          category: 'security',
          rationale: 'ISO réseau par défaut même vers 127.0.0.1',
          inputSummary: `127.0.0.1:${port}`,
        },
      ],
    });

    assert.equal(res.isolation.networkIsolated, true);
    assert.ok(res.isolation.namespaces.includes('CLONE_NEWNET'));
    assert.equal(res.results[0].status, 'passed', res.rawOutput);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});

test('executeInSandbox mounts full ELF binary read-only and executes dlopen harness with Sanitizers', async () => {
  const { getOrCompileBuiltinElf } = await import('./binaryAnalyzer.ts');
  const { buffer, fileName } = await getOrCompileBuiltinElf('firmware-packet-parser');

  const harnessC = `#include <stdio.h>
#include <stdint.h>
#include <dlfcn.h>
#include <string.h>

typedef struct { uint16_t magic; uint8_t flags; uint16_t payload_len; uint32_t checksum; } PacketHeader;
typedef int (*parse_fn)(const uint8_t*, size_t, uint8_t*, size_t, PacketHeader*);

int main(void) {
    void *h = dlopen("./target_binary.so", RTLD_NOW);
    if (!h) {
        printf("[JEDI_TEST] SC-01|FAIL|0.1|%s\\n", dlerror());
        return 1;
    }
    parse_fn fn = (parse_fn)dlsym(h, "parse_packet_header");
    uint8_t frame[12] = {0xCA, 0xFE, 0x00, 0x00, 0x03, 0,0,0,0, 'A','B','C'};
    uint8_t dma[16] = {0};
    PacketHeader hdr;
    int rc = fn(frame, sizeof(frame), dma, sizeof(dma), &hdr);
    printf("[JEDI_TEST] SC-01|%s|0.5|rc=%d\\n", rc == 3 ? "PASS" : "FAIL", rc);
    dlclose(h);
    return rc == 3 ? 0 : 1;
}`;

  const res = await executeInSandbox({
    language: 'binary',
    sourceCode: '// ELF binaire monté en lecture seule',
    testCode: harnessC,
    binaryBuffer: buffer,
    binaryFileName: fileName,
    scenarios: [{ id: 'SC-01', title: 'Appel nominal parse_packet_header', category: 'nominal', rationale: 'ELF dlopen', inputSummary: 'trame 12B valide' }],
  });

  assert.equal(res.isolation.readOnlySource, true);
  assert.equal(res.isolation.networkIsolated, true);
  assert.equal(res.results.length, 1);
  assert.equal(res.results[0].status, 'passed');
});

