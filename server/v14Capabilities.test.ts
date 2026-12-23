import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { promisify } from 'node:util';
import { sliceProgramAst } from './astSlicer.ts';
import { runCoverageGuidedFuzzing } from './fuzzEngine.ts';
import { collectAuditLimitations } from './limitations.ts';
import { runFullAuditPipeline } from './orchestrator.ts';
import {
  buildSanitizedEnv,
  ensureDeterministicShim,
  executeInSandbox,
} from './sandboxRunner.ts';
import { probeWebRoutesInSandbox } from './webApiSandbox.ts';
import { detectNonNativeSourceLanguage, isCppSourceCode } from '../src/utils/auditLogic.ts';
import { liftAsmListingToPseudoC } from '../src/utils/cfgDeobfuscator.ts';
import {
  formatMarkdownReport,
  formatReproducerScript,
  formatSarifReport,
} from '../src/utils/exportFormats.ts';

const execFileAsync = promisify(execFile);

function buildMinimalStoreZip(entries: Array<{ name: string; content: Buffer }>): Buffer {
  const localParts: Buffer[] = [];
  const cdParts: Buffer[] = [];
  let offset = 0;

  for (const entry of entries) {
    const nameBuf = Buffer.from(entry.name, 'utf8');
    const data = entry.content;

    const lfh = Buffer.alloc(30);
    lfh.writeUInt32LE(0x04034b50, 0);
    lfh.writeUInt16LE(20, 4);
    lfh.writeUInt16LE(0, 6); // flags
    lfh.writeUInt16LE(0, 8); // store (method 0)
    lfh.writeUInt16LE(0, 10);
    lfh.writeUInt16LE(0, 12);
    lfh.writeUInt32LE(0, 14); // crc dummy
    lfh.writeUInt32LE(data.length, 18);
    lfh.writeUInt32LE(data.length, 22);
    lfh.writeUInt16LE(nameBuf.length, 26);
    lfh.writeUInt16LE(0, 28);
    localParts.push(lfh, nameBuf, data);

    const cdh = Buffer.alloc(46);
    cdh.writeUInt32LE(0x02014b50, 0);
    cdh.writeUInt16LE(20, 4);
    cdh.writeUInt16LE(20, 6);
    cdh.writeUInt16LE(0, 8);
    cdh.writeUInt16LE(0, 10);
    cdh.writeUInt16LE(0, 12);
    cdh.writeUInt16LE(0, 14);
    cdh.writeUInt32LE(0, 16);
    cdh.writeUInt32LE(data.length, 20);
    cdh.writeUInt32LE(data.length, 24);
    cdh.writeUInt16LE(nameBuf.length, 28);
    cdh.writeUInt16LE(0, 30);
    cdh.writeUInt16LE(0, 32);
    cdh.writeUInt16LE(0, 34);
    cdh.writeUInt16LE(0, 36);
    cdh.writeUInt32LE(0, 38);
    cdh.writeUInt32LE(offset, 42);
    cdParts.push(cdh, nameBuf);

    offset += lfh.length + nameBuf.length + data.length;
  }

  const cdBuf = Buffer.concat(cdParts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(cdBuf.length, 12);
  eocd.writeUInt32LE(offset, 16);
  eocd.writeUInt16LE(0, 20);

  return Buffer.concat([...localParts, cdBuf, eocd]);
}

function buildMinimalMachO64Arm64(dylibPath = '/usr/lib/libSystem.B.dylib'): Buffer {
  const dylibBytes = Buffer.from(`${dylibPath}\0`, 'utf8');
  const cmdSize = Math.ceil((24 + dylibBytes.length) / 8) * 8;
  const totalSize = 32 + cmdSize;
  const buf = Buffer.alloc(totalSize);

  // mach_header_64 little-endian: MH_MAGIC_64 (0xfeedfacf), CPU_TYPE_ARM64 (0x0100000c), MH_EXECUTE (2)
  buf.writeUInt32LE(0xfeedfacf, 0);
  buf.writeUInt32LE(0x0100000c, 4);
  buf.writeUInt32LE(0, 8);
  buf.writeUInt32LE(2, 12);
  buf.writeUInt32LE(1, 16); // ncmds
  buf.writeUInt32LE(cmdSize, 20); // sizeofcmds
  buf.writeUInt32LE(0, 24);
  buf.writeUInt32LE(0, 28);

  // LC_LOAD_DYLIB (0xc)
  buf.writeUInt32LE(0x0000000c, 32);
  buf.writeUInt32LE(cmdSize, 36);
  buf.writeUInt32LE(24, 40); // name offset
  buf.writeUInt32LE(0, 44);
  buf.writeUInt32LE(0x00010000, 48);
  buf.writeUInt32LE(0x00010000, 52);
  dylibBytes.copy(buf, 56);

  return buf;
}

function buildMinimalPeX86(): Buffer {
  // Valid minimal PE32 x86 with 1 executable .text section containing:
  // mov eax, 42; ret  -> b8 2a 00 00 00 c3
  const buf = Buffer.alloc(0x400);
  buf.write('MZ', 0, 'ascii');
  buf.writeUInt32LE(0x80, 0x3c); // e_lfanew

  const pe = 0x80;
  buf.write('PE\0\0', pe, 'ascii');
  buf.writeUInt16LE(0x014c, pe + 4); // x86
  buf.writeUInt16LE(1, pe + 6); // NumberOfSections
  buf.writeUInt16LE(0xe0, pe + 20); // SizeOfOptionalHeader
  buf.writeUInt16LE(0x0102, pe + 22); // Executable image

  const opt = pe + 24;
  buf.writeUInt16LE(0x010b, opt); // PE32 magic
  buf.writeUInt32LE(0x1000, opt + 16); // AddressOfEntryPoint
  buf.writeUInt32LE(0x00400000, opt + 28); // ImageBase
  buf.writeUInt32LE(0x1000, opt + 32); // SectionAlignment
  buf.writeUInt32LE(0x0200, opt + 36); // FileAlignment
  buf.writeUInt32LE(0x2000, opt + 56); // SizeOfImage
  buf.writeUInt32LE(0x0200, opt + 60); // SizeOfHeaders

  const sec = opt + 0xe0;
  buf.write('.text\0\0\0', sec, 'ascii');
  buf.writeUInt32LE(0x20, sec + 8); // VirtualSize
  buf.writeUInt32LE(0x1000, sec + 12); // VirtualAddress
  buf.writeUInt32LE(0x200, sec + 16); // SizeOfRawData
  buf.writeUInt32LE(0x200, sec + 20); // PointerToRawData
  buf.writeUInt32LE(0x60000020, sec + 36); // CODE | EXECUTE | READ

  // Code at file offset 0x200
  Buffer.from([0xb8, 0x2a, 0x00, 0x00, 0x00, 0xc3]).copy(buf, 0x200);
  return buf;
}

test('Detects C++17 source vs non-native languages accurately', () => {
  const cppCode = `#include <vector>\n#include <string>\nint sum_Positive(const std::vector<int>& nums) {\n  int acc = 0;\n  for (int x : nums) { if (x > 0) acc += x; }\n  return acc;\n}\n`;
  assert.equal(isCppSourceCode(cppCode), true);
  assert.equal(detectNonNativeSourceLanguage(cppCode), null);

  const rustCode = `pub fn compute(x: i32) -> Result<i32, String> {\n  println!("{}", x);\n  Ok(x + 1)\n}\n`;
  const detectedRust = detectNonNativeSourceLanguage(rustCode);
  assert.ok(detectedRust);
  assert.equal(detectedRust.language, 'rust');

  const goCode = `package main\nimport "fmt"\nfunc handler(n int) int {\n  fmt.Println(n)\n  return n * 2\n}\n`;
  const detectedGo = detectNonNativeSourceLanguage(goCode);
  assert.ok(detectedGo);
  assert.equal(detectedGo.language, 'go');
});

test('C++17 AST slice, g++ sandbox execution with gcov, and C++ fuzzing work end-to-end', async (t) => {
  const { execFile } = await import('node:child_process');
  const { promisify } = await import('node:util');
  const hasGpp = await promisify(execFile)('which', ['g++'], { timeout: 2000 }).then(() => true, () => false);
  if (!hasGpp) {
    t.skip('g++ non installé sur cet hôte (disponible via Système 2 / ./install.sh --install-sys-deps)');
    return;
  }
  const cppSource = `#include <string>
#include <stdexcept>

int compute_token_score(const std::string& token, int weight) {
  if (weight == 0) {
    return 100 / weight;
  }
  if (token == "ADMIN") {
    return weight * 10;
  }
  return static_cast<int>(token.size()) + weight;
}
`;

  const slice = await sliceProgramAst({
    language: 'c',
    sourceCode: cppSource,
    targetFunction: 'compute_token_score',
  });
  assert.equal(slice.found, true);
  assert.ok(slice.engine.includes('C++') && slice.engine.includes('g++'), slice.engine);
  assert.equal(slice.syntaxValid, true, slice.syntaxErrors.join('\n'));
  assert.ok(slice.parameters.length === 2);

  const testCode = `#include <cassert>
#include <iostream>
#include "target.cpp"

int main() {
  assert(compute_token_score("user", 2) == 6);
  std::cout << "[JEDI_TEST] T1 | PASS | 1 | Nominal C++17 execution\\n";
  return 0;
}
`;

  const sandboxRes = await executeInSandbox({
    language: 'c',
    sourceCode: cppSource,
    testCode,
    scenarios: [
      {
        id: 'T1',
        title: 'Nominal C++17 execution',
        category: 'nominal',
        rationale: 'Verify g++ -std=c++17 compilation and gcov coverage',
        inputSummary: 'token="user", weight=2',
      },
    ],
    options: {
      blockNetwork: true,
      enableSanitizers: true,
    },
  });

  assert.equal(sandboxRes.results.length, 1);
  assert.equal(sandboxRes.results[0].status, 'passed', sandboxRes.rawOutput);
  assert.ok(sandboxRes.isolation.runnerBinary.includes('g++'));
  assert.ok(sandboxRes.coverage && sandboxRes.coverage.linePct > 0);

  const fuzzReport = await runCoverageGuidedFuzzing({
    projectName: 'cpp17-fuzz-test',
    language: 'c',
    sourceCode: cppSource,
    targetFunction: 'compute_token_score',
    budgetMs: 1200,
    maxExecutions: 120,
    store: null,
  });

  assert.ok(fuzzReport.totalExecutions > 0);
  assert.ok(
    fuzzReport.counterExamples.length > 0,
    'Expected C++ fuzzer to catch weight==0 division/UBSan trap',
  );
});

test('LD_PRELOAD shim libjedi_det_v2.so blocks external IP connect() with EACCES when JEDI_BLOCK_EXTERNAL_NET=1', async () => {
  const shimPath = await ensureDeterministicShim();
  assert.ok(shimPath, 'Expected gcc to compile libjedi_det_v2.so');

  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'jedi-ldpreload-net-'));
  try {
    const probeScript = path.join(tmpDir, 'probe_net.mjs');
    await fs.writeFile(
      probeScript,
      `import net from 'node:net';
const s = net.createConnection({ host: '1.1.1.1', port: 80 });
s.setTimeout(1500);
s.on('connect', () => { console.log('CONNECTED'); s.destroy(); process.exit(2); });
s.on('error', (err) => { console.log('ERR:' + (err.code || err.message)); process.exit(0); });
s.on('timeout', () => { console.log('TIMEOUT'); s.destroy(); process.exit(3); });
`,
      'utf8',
    );

    const env = buildSanitizedEnv(tmpDir, undefined, { blockNetwork: true }, shimPath);
    env.JEDI_BLOCK_EXTERNAL_NET = '1';

    const { stdout } = await execFileAsync(process.execPath, [probeScript], {
      cwd: tmpDir,
      env,
      timeout: 4000,
    });

    assert.ok(stdout.includes('ERR:EACCES'), `Expected EACCES from LD_PRELOAD connect filter, got: ${stdout}`);
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
});

test('Non-Linux PE (bounded CPU emulator), APK/ZIP Central Directory, and Mach-O headers are deeply inspected', async () => {
  const peBuf = buildMinimalPeX86();
  const peRes = await executeInSandbox({
    language: 'binary',
    binaryBuffer: peBuf,
    binaryFileName: 'sample.exe',
    sourceCode: '',
    testCode: '',
    scenarios: [],
  });
  const peItem = peRes.results.find((r) => r.id === 'SC-PE-EMU');
  assert.ok(peItem, `Expected SC-PE-EMU result, got: ${peRes.results.map((r) => r.id).join(',')}`);
  assert.ok(peItem.stdout.includes('instruction(s) exécutée(s)'), peItem.stdout);

  const zipBuf = buildMinimalStoreZip([
    { name: 'AndroidManifest.xml', content: Buffer.from('<manifest package="com.jedi.demo"/>', 'utf8') },
    { name: 'classes.dex', content: Buffer.from('dex\n035\0', 'utf8') },
    { name: 'lib/arm64-v8a/libnative.so', content: Buffer.from('\x7fELF', 'binary') },
    { name: 'META-INF/MANIFEST.MF', content: Buffer.from('Manifest-Version: 1.0\nCreated-By: Jedi\n', 'utf8') },
  ]);
  const apkRes = await executeInSandbox({
    language: 'binary',
    binaryBuffer: zipBuf,
    binaryFileName: 'app-debug.apk',
    sourceCode: '',
    testCode: '',
    scenarios: [],
  });
  const apkItem = apkRes.results.find((r) => r.id === 'SC-ARCHIVE-INSPECT');
  assert.ok(apkItem, 'Expected SC-ARCHIVE-INSPECT result');
  assert.ok(apkItem.stdout.includes('AndroidManifest=oui'), apkItem.stdout);
  assert.ok(apkItem.stdout.includes('arm64-v8a'), apkItem.stdout);

  const machBuf = buildMinimalMachO64Arm64('/usr/lib/libSystem.B.dylib');
  const machRes = await executeInSandbox({
    language: 'binary',
    binaryBuffer: machBuf,
    binaryFileName: 'tool_darwin',
    sourceCode: '',
    testCode: '',
    scenarios: [],
  });
  const machItem = machRes.results.find((r) => r.id === 'SC-MACHO-INSPECT');
  assert.ok(machItem, 'Expected SC-MACHO-INSPECT result');
  assert.ok(machItem.stdout.includes('ARM64'));
  assert.ok(machItem.stdout.includes('libSystem.B.dylib'));
});

test('Heuristic pseudo-C lifter converts x86 disassembly into readable structured pseudo-C', () => {
  const asm = `00001040 <verify_pin>:
  1040: push rbp
  1041: mov rbp, rsp
  1044: cmp rdi, 0x539
  104b: je 1058
  104d: xor eax, eax
  104f: ret
  1058: mov eax, 1
  105d: ret
`;
  const pseudo = liftAsmListingToPseudoC('verify_pin', asm);
  assert.ok(pseudo.includes('Pseudo-C heuristique Jedi'));
  assert.ok(pseudo.includes('int64_t verify_pin'));
  assert.ok(pseudo.includes('if (rdi - 0x539 == 0) goto loc_1058;'));
  assert.ok(pseudo.includes('eax = 0;'));
  assert.ok(pseudo.includes('return rax;'));
});

test('Web loopback probes detect Express route anomalies and full pipeline emits honest AuditLimitation[]', async () => {
  const webSource = `import express from 'express';

export const app = express();
app.use(express.json());

app.get('/api/crash', (req, res) => {
  const q = String(req.query.q || '');
  if (q.includes('<script>')) {
    return res.status(200).send('<html>echo:' + q + '</html>');
  }
  throw new Error('Unhandled database error in /api/crash');
});

export function sanitizeQuery(input: string): string {
  return input.trim();
}
`;

  const probeReport = await probeWebRoutesInSandbox({
    language: 'typescript',
    sourceCode: webSource,
    fileName: 'server.ts',
  });
  assert.ok(probeReport, 'Expected WebProbeReport for Express routes');
  assert.equal(probeReport.booted, true, probeReport.honestNote);
  assert.ok(probeReport.probesExecuted > 0);
  assert.ok(probeReport.findings.some((f) => f.vulnerable), 'Expected probe to detect XSS reflection or HTTP 500');

  const auditResult = await runFullAuditPipeline({
    projectName: 'v14-honest-web-audit',
    language: 'typescript',
    profile: 'targeted',
    providerId: 'google',
    modelId: 'gemini-2.5-flash',
    sourceCode: webSource,
    architectureRaw: 'webClient -> sanitizeQuery : entrée utilisateur\nsanitizeQuery -> postgresDb : requête',
    targetFunction: 'sanitizeQuery',
    suspicionNotes: 'XSS et erreur HTTP 500 non gérée',
    offlineOnly: true,
    store: null,
  });

  assert.ok(auditResult.webProbeReport?.booted, 'Expected orchestrator to boot & probe Express routes');
  assert.ok(
    auditResult.bugReports.some((b) => b.id.startsWith('BUG-WEB-')),
    'Expected vulnerable web probe finding to surface as BUG-WEB-*',
  );
  assert.ok(Array.isArray(auditResult.limitations) && auditResult.limitations.length >= 2);
  assert.ok(auditResult.limitations.some((l) => l.id === 'LIM-LLM-OFFLINE'));
  assert.ok(auditResult.limitations.some((l) => l.id === 'LIM-WEB-PROBE'));

  const directLimitations = collectAuditLimitations({
    language: 'c',
    sourceCode: 'pub fn foo() { println!("hi"); }',
    useLlm: false,
    offlineOnly: true,
    sandboxOptions: { blockNetwork: true },
    sandboxToolsInstalled: [],
    parsedArchitecture: { rawInput: '', nodes: [], edges: [] },
    testResults: [],
  });
  assert.ok(directLimitations.some((l) => l.id === 'LIM-LANG-RUNTIME'));

  const sarif = JSON.parse(formatSarifReport(auditResult)) as { version: string };
  assert.equal(sarif.version, '2.1.0');
  const md = formatMarkdownReport(auditResult);
  assert.ok(md.includes('Périmètre réel & Limites techniques honnêtes'));
  assert.ok(md.includes('Sondes HTTP Loopback'));

  const sampleBug = auditResult.bugReports[0];
  assert.ok(sampleBug, 'Expected at least one bugReport for reproducer test');
  const repro = formatReproducerScript(
    {
      ...auditResult,
      language: 'c',
      sourceCode: '#include <vector>\nint f(std::vector<int> v){return (int)v.size();}',
    },
    sampleBug,
  );
  assert.ok(repro.includes('g++ -std=c++17'));
});
