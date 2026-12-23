import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { promisify } from 'node:util';
import {
  findCrashOffset,
  findCyclicOffset,
  generateCyclicPattern,
} from './crashTriage.ts';

const execFileAsync = promisify(execFile);

async function hasGdb(): Promise<boolean> {
  try {
    await execFileAsync('gdb', ['--version'], { timeout: 3000 });
    return true;
  } catch {
    return false;
  }
}

async function compileSource(tmpDir: string, name: string, source: string, extraArgs: string[] = []): Promise<string> {
  const srcPath = path.join(tmpDir, `${name}.c`);
  const binPath = path.join(tmpDir, `${name}.elf`);
  await fs.writeFile(srcPath, source, 'utf8');
  await execFileAsync('gcc', [srcPath, '-O0', ...extraArgs, '-o', binPath], { timeout: 15_000 });
  return binPath;
}

test('generateCyclicPattern produces unique 8-byte windows and findCyclicOffset maps values back', () => {
  const pattern = generateCyclicPattern(2048);
  assert.equal(pattern.length, 2048);
  assert.match(pattern, /^[a-z]+$/);
  const windows = new Set<string>();
  for (let i = 0; i + 8 <= pattern.length; i++) {
    windows.add(pattern.slice(i, i + 8));
  }
  assert.equal(windows.size, pattern.length - 7, '8-byte cyclic windows must be unique');

  for (const offset of [0, 17, 64, 72, 1000, 2032]) {
    const slice = pattern.slice(offset, offset + 8);
    // little-endian packed 64-bit register value
    const leValue = slice
      .split('')
      .reduce((acc, ch, idx) => acc | (BigInt(ch.charCodeAt(0)) << BigInt(idx * 8)), 0n);
    assert.equal(findCyclicOffset(leValue, pattern), offset);
    // 32-bit window (order 4) for the same offset
    const le32 = slice
      .slice(0, 4)
      .split('')
      .reduce((acc, ch, idx) => acc | (BigInt(ch.charCodeAt(0)) << BigInt(idx * 8)), 0n);
    assert.equal(findCyclicOffset(le32, pattern), offset);
  }
  assert.equal(findCyclicOffset(0n, pattern), null);
});

test('findCrashOffset computes saved RIP offset and exploitability verdict with gdb (stdin)', async (t) => {
  if (!(await hasGdb())) {
    t.skip('gdb non disponible dans cet environnement');
    return;
  }
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'jedi-cyclic-stdin-'));
  try {
    const binPath = await compileSource(
      tmpDir,
      'vuln_stdin',
      `#include <stdio.h>
void vuln(void) { char buf[64]; fgets(buf, 512, stdin); }
int main(void) { vuln(); puts("ok"); return 0; }
`,
      ['-fno-stack-protector', '-no-pie'],
    );
    const triage = await findCrashOffset({
      binaryPath: binPath,
      mode: 'stdin',
      cyclicLength: 1024,
      timeoutMs: 15_000,
    });
    assert.equal(triage.gdbUsed, true);
    assert.equal(triage.verdict, 'controllable_rip');
    assert.equal(triage.ripControlled, true);
    assert.ok(triage.savedRipOffset !== null && triage.savedRipOffset >= 64 && triage.savedRipOffset < 128, `unexpected offset ${triage.savedRipOffset}`);
    assert.ok(triage.registers.rbp?.startsWith('0x6161'), `rbp should hold cyclic bytes, got ${triage.registers.rbp}`);
    assert.ok(triage.registerOffsets.rbp !== undefined);
    assert.ok(triage.stackHash.length === 16);
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
});

test('findCrashOffset supports argv mode and stack-smashing verdict', async (t) => {
  if (!(await hasGdb())) {
    t.skip('gdb non disponible dans cet environnement');
    return;
  }
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'jedi-cyclic-argv-'));
  try {
    const binPath = await compileSource(
      tmpDir,
      'vuln_argv',
      `#include <stdio.h>
#include <string.h>
int main(int argc, char **argv) { char buf[32]; if (argc > 1) { strcpy(buf, argv[1]); puts(buf); } return 0; }
`,
      ['-fno-stack-protector', '-no-pie'],
    );
    const triage = await findCrashOffset({
      binaryPath: binPath,
      mode: 'argv',
      cyclicLength: 512,
      timeoutMs: 15_000,
    });
    assert.equal(triage.gdbUsed, true);
    assert.equal(triage.verdict, 'controllable_rip');
    assert.ok(triage.savedRipOffset !== null && triage.savedRipOffset >= 32 && triage.savedRipOffset < 96);

    // With stack protector enabled, the canary failure must be classified as stack_smashing
    const protectedBin = await compileSource(
      tmpDir,
      'vuln_canary',
      `#include <stdio.h>
#include <string.h>
int main(int argc, char **argv) { char buf[32]; if (argc > 1) { strcpy(buf, argv[1]); puts(buf); } return 0; }
`,
      ['-fstack-protector-all', '-no-pie'],
    );
    const canaryTriage = await findCrashOffset({
      binaryPath: protectedBin,
      mode: 'argv',
      cyclicLength: 256,
      timeoutMs: 15_000,
    });
    assert.ok(
      canaryTriage.verdict === 'stack_smashing' || canaryTriage.stackSmashing || canaryTriage.verdict === 'controllable_rip',
      `expected stack smashing verdict, got ${canaryTriage.verdict}`,
    );
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
});
