import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { promisify } from 'node:util';
import { detectCoverageFuzzers, generateFuzzHarness, runAflFuzzCampaign } from './aflFuzzRunner.ts';
import { diffBinaries, diffFunctionSets } from './binaryDiffer.ts';
import { runDifferentialTest } from './differentialTester.ts';
import { RE_METHODOLOGY_CAPABILITIES } from './limitations.ts';
import { inspectProtectionSurface } from './protectionInspector.ts';
import { runLightweightSymbolicSeedHelper } from './symbolicSeedHelper.ts';
import { analyzeXrefAttackSurface } from './xrefSurfaceAnalyzer.ts';

const execFileAsync = promisify(execFile);

test('Méthode 1 : génération de harness AFL++/libFuzzer et détection honnête des outils', async () => {
  const lf = generateFuzzHarness({ targetFunction: 'parse_pdf', mode: 'libfuzzer', includeHeader: 'pdf.h' });
  assert.ok(lf.code.includes('LLVMFuzzerTestOneInput'));
  assert.ok(lf.code.includes('parse_pdf'));
  assert.ok(lf.compileCommand.includes('-fsanitize=fuzzer'));

  const afl = generateFuzzHarness({ targetFunction: 'decode_msg', mode: 'afl_persistent' });
  assert.ok(afl.code.includes('__AFL_LOOP(10000)'));
  assert.ok(afl.code.includes('decode_msg'));

  const avail = await detectCoverageFuzzers();
  assert.equal(typeof avail.aflFuzz, 'boolean');
  assert.equal(typeof avail.libFuzzer, 'boolean');

  if (!avail.aflFuzz) {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'jedi-afl-miss-'));
    try {
      const dummy = path.join(tmpDir, 'dummy.bin');
      await fs.writeFile(dummy, Buffer.from([0x7f, 0x45, 0x4c, 0x46]));
      const rep = await runAflFuzzCampaign({ binaryPath: dummy, durationSec: 2 });
      assert.equal(rep.available, false);
      assert.ok(rep.limitations.length > 0);
    } finally {
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  }
});

test('Méthode 2 : atteignabilité xrefs source→sink (Ghidra mock + fallback objdump réel)', async () => {
  const ghidraMock = await analyzeXrefAttackSurface({
    binaryPath: '/tmp/fake.elf',
    ghidraFunctionsOverride: [
      {
        name: 'handle_packet',
        address: '0x401100',
        signature: 'int handle_packet(int fd)',
        size: 120,
        pseudoC: 'void handle_packet(int fd) { read(fd, buf, 256); copy_payload(buf); }',
        stackFrame: [{ name: 'buf', dataType: 'char[256]', stackOffset: -264, size: 256, isParameter: false }],
        calledFunctions: ['read@0x400900', 'copy_payload@0x401200'],
        callers: ['main@0x401000'],
        referencedStrings: ['MAGIC_HDR'],
      },
      {
        name: 'copy_payload',
        address: '0x401200',
        signature: 'void copy_payload(char *s)',
        size: 64,
        pseudoC: 'void copy_payload(char *s) { strcpy(dst, s); }',
        stackFrame: [{ name: 'dst', dataType: 'char[64]', stackOffset: -72, size: 64, isParameter: false }],
        calledFunctions: ['strcpy@0x400910'],
        callers: ['handle_packet@0x401100'],
        referencedStrings: [],
      },
    ],
  });
  assert.equal(ghidraMock.backend, 'ghidra');
  assert.ok(ghidraMock.inputSourcesFound.includes('read'));
  assert.ok(ghidraMock.dangerousSinksFound.includes('strcpy'));
  assert.ok(ghidraMock.reachablePaths.some((p) => p.sourceFunction === 'handle_packet' && p.sinkSymbol === 'strcpy' && p.distance === 2));
  assert.ok(ghidraMock.topFuzzTargets[0]?.name === 'handle_packet');

  // Test explicit intra-procedural taint flow + indirect function pointer call
  const taintMock = await analyzeXrefAttackSurface({
    binaryPath: '/tmp/fake2.elf',
    ghidraFunctionsOverride: [
      {
        name: 'handle_req',
        address: '0x401300',
        signature: 'void handle_req(int fd)',
        size: 96,
        pseudoC: 'void handle_req(int fd) {\n  read(fd, buf, 128);\n  char *p = buf;\n  memcpy(dst, p, 128);\n  (*callback)(dst);\n}',
        stackFrame: [],
        calledFunctions: ['read@0x400900', 'memcpy@0x400920'],
        callers: ['main@0x401000'],
        referencedStrings: [],
      },
    ],
  });
  assert.ok(taintMock.taintFlows.some((f) => f.taintedVar === 'p' && f.sinkCall === 'memcpy'));
  assert.ok(taintMock.indirectCalls.some((c) => c.expr.includes('callback')));

  // Test 2-pass inter-procedural taint propagation (caller -> callee)
  const interMock = await analyzeXrefAttackSurface({
    binaryPath: '/tmp/fake3.elf',
    ghidraFunctionsOverride: [
      {
        name: 'recv_frame',
        address: '0x402000',
        signature: 'void recv_frame(int fd)',
        size: 64,
        pseudoC: 'void recv_frame(int fd) {\n  recv(fd, raw_in, 256, 0);\n  store_it(raw_in);\n}',
        stackFrame: [],
        calledFunctions: ['recv@0x400900', 'store_it@0x402100'],
        callers: ['main@0x401000'],
        referencedStrings: [],
      },
      {
        name: 'store_it',
        address: '0x402100',
        signature: 'void store_it(char *x)',
        size: 48,
        pseudoC: 'void store_it(char *x) {\n  strcpy(g_buf, x);\n}',
        stackFrame: [],
        calledFunctions: ['strcpy@0x400910'],
        callers: ['recv_frame@0x402000'],
        referencedStrings: [],
      },
    ],
  });
  assert.ok(
    interMock.taintFlows.some((f) => f.functionName === 'store_it' && f.sinkCall === 'strcpy' && f.sourceExpr.includes('recv_frame')),
    'Le taint doit se propager en 2 passes de recv_frame -> store_it',
  );

  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'jedi-xrefs-'));
  try {
    const src = path.join(tmpDir, 'srv.c');
    const bin = path.join(tmpDir, 'srv.elf');
    await fs.writeFile(
      src,
      '#include <stdio.h>\n#include <string.h>\nvoid copy_it(const char *s){ char d[16]; strcpy(d, s); }\nint main(void){ char b[32]; fgets(b, 32, stdin); copy_it(b); return 0; }\n',
    );
    await execFileAsync('gcc', [src, '-O0', '-o', bin]);
    const objRep = await analyzeXrefAttackSurface({ binaryPath: bin, useGhidra: false });
    assert.equal(objRep.backend, 'objdump-fallback');
    assert.ok(objRep.functionsAnalyzed >= 2);
    assert.ok(objRep.dangerousSinksFound.includes('strcpy'));
    assert.ok(objRep.reachablePaths.some((p) => p.sourceFunction === 'main' && p.sinkSymbol === 'strcpy'));
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
});

test('Méthode 3 : diff de fonctions et binary diffing v1/v2 réel (fallback objdump)', async () => {
  const unit = diffFunctionSets(
    [
      { name: 'same_fn', size: 10, bodyText: 'mov eax, 1\nret', callees: [], strings: [], riskyCalls: [] },
      { name: 'parse_hdr', size: 20, bodyText: 'mov eax, edi\nret', callees: [], strings: [], riskyCalls: [] },
    ],
    [
      { name: 'same_fn', size: 10, bodyText: 'mov eax, 1\nret', callees: [], strings: [], riskyCalls: [] },
      { name: 'parse_hdr', size: 48, bodyText: 'mov eax, edi\ncall strcpy\nret', callees: ['strcpy'], strings: ['ERR'], riskyCalls: ['strcpy'] },
      { name: 'decode_new_ext', size: 80, bodyText: 'call memcpy\nret', callees: ['memcpy'], strings: [], riskyCalls: ['memcpy'] },
    ],
  );
  assert.equal(unit.stats.unchanged, 1);
  assert.equal(unit.stats.modified, 1);
  assert.equal(unit.stats.added, 1);
  assert.ok(unit.modifiedFunctions[0].newRiskyCalls.includes('strcpy'));
  assert.ok(unit.topAuditTargets[0].priorityScore >= 50);

  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'jedi-diff-bin-'));
  try {
    const v1c = path.join(tmpDir, 'v1.c');
    const v2c = path.join(tmpDir, 'v2.c');
    const v1b = path.join(tmpDir, 'v1.elf');
    const v2b = path.join(tmpDir, 'v2.elf');
    await fs.writeFile(v1c, '#include <stdio.h>\nint helper(int x){ return x+1; }\nint main(void){ return helper(1); }\n');
    await fs.writeFile(
      v2c,
      '#include <stdio.h>\n#include <string.h>\nint helper(int x){ return x+1; }\nint parse_new(const char *s){ char b[16]; strcpy(b, s); return b[0]; }\nint main(int c, char **v){ return helper(1) + (c>1?parse_new(v[1]):0); }\n',
    );
    await execFileAsync('gcc', [v1c, '-O0', '-o', v1b]);
    await execFileAsync('gcc', [v2c, '-O0', '-o', v2b]);
    const rep = await diffBinaries({ binaryPathA: v1b, binaryPathB: v2b, useGhidra: false });
    assert.equal(rep.backend, 'objdump-fallback');
    assert.ok(rep.addedFunctions.some((f) => f.name === 'parse_new'), 'parse_new doit être détectée comme ajoutée');
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
});

test('Méthode 4 : test différentiel détecte un crash asymétrique et une divergence de code sortie', async () => {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'jedi-difftest-'));
  try {
    const aC = path.join(tmpDir, 'a.c');
    const bC = path.join(tmpDir, 'b.c');
    const aB = path.join(tmpDir, 'a.elf');
    const bB = path.join(tmpDir, 'b.elf');
    await fs.writeFile(
      aC,
      '#include <stdio.h>\nint main(void){ char buf[64]; size_t n=fread(buf,1,63,stdin); buf[n]=0; if(n>0 && buf[0]==\'X\') return 1; puts("ok"); return 0; }\n',
    );
    await fs.writeFile(
      bC,
      '#include <stdio.h>\n#include <stdlib.h>\nint main(void){ char buf[64]; size_t n=fread(buf,1,63,stdin); buf[n]=0; if(n>0 && buf[0]==\'X\') abort(); puts("ok"); return 0; }\n',
    );
    await execFileAsync('gcc', [aC, '-O0', '-o', aB]);
    await execFileAsync('gcc', [bC, '-O0', '-o', bB]);
    const rep = await runDifferentialTest({
      binaryPathA: aB,
      binaryPathB: bB,
      mode: 'stdin',
      seeds: ['hello\n', 'Xboom\n'],
      maxExecutions: 10,
    });
    assert.ok(rep.divergencesFound >= 1);
    assert.ok(
      rep.uniqueFindings.some((f) => f.kind === 'crash_asymmetry' && f.severity === 'critique'),
      'Doit détecter le crash asymétrique sur B',
    );
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
});

test('Méthodes 5 & 6 (LÉGÈRES) + métadonnées LLM honnêtes', async () => {
  const sym = await runLightweightSymbolicSeedHelper({
    template: 'magic_bytes',
    magicHex: 'CAFE',
    byteLength: 8,
    execute: false,
  });
  assert.equal(sym.mode, 'lightweight_targeted');
  assert.equal(sym.engine, 'z3');
  assert.ok(sym.script.includes('SEED_HEX='));
  assert.ok(sym.limitations[0].includes('LÉGÈRE'));

  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'jedi-prot-'));
  try {
    const src = path.join(tmpDir, 'lic.c');
    const bin = path.join(tmpDir, 'lic.elf');
    await fs.writeFile(
      src,
      '#include <stdio.h>\n#include <string.h>\nint check_license(const char *s){ return strcmp(s, "TRIAL-EXPIRED")==0; }\nint main(void){ return check_license("abc"); }\n',
    );
    await execFileAsync('gcc', [src, '-O0', '-o', bin]);
    const prot = await inspectProtectionSurface(bin);
    assert.equal(prot.mode, 'lightweight_readonly_detection');
    assert.equal(prot.auditFeasibility, 'direct');
    assert.ok(prot.licenseLogicIndicators.includes('license') || prot.licenseLogicIndicators.includes('check_license'));
    assert.ok(prot.limitations.some((l) => l.includes('Aucun bypass DRM')));
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true });
  }

  // Vérifier que les 6 méthodes sont exposées et que 5 & 6 sont marquées lightweight
  assert.equal(RE_METHODOLOGY_CAPABILITIES.length, 6);
  assert.equal(RE_METHODOLOGY_CAPABILITIES.filter((c) => c.tier === 'complete').length, 4);
  assert.equal(RE_METHODOLOGY_CAPABILITIES.filter((c) => c.tier === 'lightweight').length, 2);
  assert.deepEqual(
    RE_METHODOLOGY_CAPABILITIES.filter((c) => c.tier === 'lightweight').map((c) => c.id),
    [5, 6],
  );
});
