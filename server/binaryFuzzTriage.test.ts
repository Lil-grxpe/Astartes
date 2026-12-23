import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { promisify } from 'node:util';
import { fuzzElfBinary, triageBinaryFile } from './binaryFuzzTriage.ts';
import { cleanupSandboxSession, runConfinedSandboxCommands } from './sandboxToolchain.ts';
import { analyzeElfBinaryComplete } from '../src/utils/elfAnalyzer.ts';

const execFileAsync = promisify(execFile);

function buildMinimalAarch64Elf64(): Uint8Array {
  const buf = Buffer.alloc(256, 0);
  // ELF magic + ELFCLASS64 + ELFDATA2LSB + EV_CURRENT
  buf[0] = 0x7f; buf[1] = 0x45; buf[2] = 0x4c; buf[3] = 0x46;
  buf[4] = 2; buf[5] = 1; buf[6] = 1;
  buf.writeUInt16LE(2, 16); // ET_EXEC
  buf.writeUInt16LE(183, 18); // EM_AARCH64
  buf.writeUInt32LE(1, 20); // EV_CURRENT
  buf.writeBigUInt64LE(0x400080n, 24); // e_entry
  buf.writeBigUInt64LE(64n, 32); // e_phoff
  buf.writeUInt16LE(64, 52); // e_ehsize
  buf.writeUInt16LE(56, 54); // e_phentsize
  buf.writeUInt16LE(2, 56); // e_phnum (PT_GNU_STACK + PT_GNU_RELRO)

  // PH0: PT_GNU_STACK with PF_RWX (NX disabled)
  buf.writeUInt32LE(0x6474e551, 64);
  buf.writeUInt32LE(7, 68);

  // PH1: PT_GNU_RELRO
  buf.writeUInt32LE(0x6474e552, 64 + 56);
  buf.writeUInt32LE(4, 68 + 56);

  return new Uint8Array(buf);
}

test('analyzeElfBinaryComplete parses non-x86 AArch64 ELF64 statically without throwing', () => {
  const elf = buildMinimalAarch64Elf64();
  const out = analyzeElfBinaryComplete(elf, 'firmware_arm64.elf');
  const details = out.project.carteMeta?.elfDetails;
  assert.ok(details);
  assert.equal(details.machine, 'AArch64');
  assert.equal(details.endianness, 'little');
  assert.equal(details.isElf64, true);
  assert.equal(details.elfType, 'ET_EXEC');
  assert.equal(details.hasNxStack, false);
  assert.equal(details.relro, 'partial');
  assert.equal(details.entryPointVa, '0x400080');
  assert.ok(out.project.language?.includes('AArch64'));
});

test('triageBinaryFile and fuzzElfBinary detect, deduplicate, and shrink crashes on local ELF', async () => {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'jedi-bin-triage-'));
  const srcPath = path.join(tmpDir, 'sample.c');
  const binPath = path.join(tmpDir, 'sample.elf');
  try {
    await fs.writeFile(
      srcPath,
      `#include <stdio.h>
#include <stdlib.h>
#include <string.h>
int main(void) {
  char buf[256];
  size_t n = fread(buf, 1, sizeof(buf) - 1, stdin);
  buf[n] = '\\0';
  if (n >= 24 && buf[0] == 'A' && buf[1] == 'A') {
    abort();
  }
  puts("ok");
  return 0;
}
`,
      'utf8',
    );
    await execFileAsync('gcc', [srcPath, '-O0', '-o', binPath], { timeout: 10_000 });

    const triage = await triageBinaryFile(binPath);
    assert.equal(triage.fileName, 'sample.elf');
    assert.ok(triage.elfDetails);
    assert.equal(triage.elfDetails.isElf64, true);
    assert.equal(triage.sha256.length, 64);

    const fuzz = await fuzzElfBinary({
      binaryPath: binPath,
      mode: 'stdin',
      budgetMs: 3000,
      maxExecutions: 40,
      seed: 42,
      captureBacktrace: false,
    });
    assert.ok(fuzz.totalExecutions > 0);
    assert.ok(fuzz.uniqueCrashes.length >= 1, 'Expected at least 1 unique crash');
    // Under `unshare` (PID/user namespace) abort() may surface as SIGSEGV from the
    // namespace supervisor instead of SIGABRT; both are valid crash classifications.
    assert.ok(['SIGABRT', 'SIGSEGV'].includes(fuzz.uniqueCrashes[0].signal ?? ''), fuzz.uniqueCrashes[0].signal ?? 'none');
    assert.ok(fuzz.uniqueCrashes[0].minimizedLength <= fuzz.uniqueCrashes[0].inputLength);
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
});

test('runConfinedSandboxCommands supports stdin and persistent sessionId workspace', async () => {
  const sessionId = `test-session-${Date.now()}`;
  try {
    const t1 = await runConfinedSandboxCommands({
      language: 'python',
      commands: [
        {
          cmd: 'python3',
          args: ['-c', 'import sys; data=sys.stdin.read(); open("note.txt","w").write(data); print("wrote:"+str(len(data)))'],
          stdin: 'hello-jedi',
        },
      ],
      triggeredBy: 'user',
      sessionId,
    });
    assert.equal(t1[0].exitCode, 0, t1[0].stderr);
    assert.ok(t1[0].stdout.includes('wrote:10'));

    const t2 = await runConfinedSandboxCommands({
      language: 'python',
      commands: [
        {
          cmd: 'python3',
          args: ['-c', 'print(open("note.txt").read())'],
        },
      ],
      triggeredBy: 'user',
      sessionId,
    });
    assert.equal(t2[0].exitCode, 0, t2[0].stderr);
    assert.equal(t2[0].stdout.trim(), 'hello-jedi');
  } finally {
    await cleanupSandboxSession(sessionId);
  }
});
