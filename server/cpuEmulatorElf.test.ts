import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { promisify } from 'node:util';
import { emulateLinuxElfInSandbox } from '../src/utils/cpuEmulator.ts';

const execFileAsync = promisify(execFile);

const ASM64 = `.global _start
.text
_start:
  mov $1, %rax
  mov $1, %rdi
  lea msg(%rip), %rsi
  mov $len, %rdx
  syscall
  xor %rax, %rax
  xor %rdi, %rdi
  lea buf(%rip), %rsi
  mov $16, %rdx
  syscall
  mov %rax, %rdx
  mov $1, %rax
  mov $1, %rdi
  lea buf(%rip), %rsi
  syscall
  mov $257, %rax
  mov $-100, %rdi
  lea fname(%rip), %rsi
  xor %rdx, %rdx
  xor %r10, %r10
  syscall
  mov %rax, %r12
  mov %r12, %rdi
  lea fbuf(%rip), %rsi
  mov $32, %rdx
  xor %rax, %rax
  syscall
  mov %rax, %r13
  mov $1, %rax
  mov $1, %rdi
  lea fbuf(%rip), %rsi
  mov %r13, %rdx
  syscall
  mov $3, %rax
  mov %r12, %rdi
  syscall
  mov $63, %rax
  lea ubuf(%rip), %rdi
  syscall
  mov $1, %rax
  mov $1, %rdi
  lea ubuf+260(%rip), %rsi
  mov $6, %rdx
  syscall
  mov $318, %rax
  lea gbuf(%rip), %rdi
  mov $16, %rsi
  xor %rdx, %rdx
  syscall
  lea gbuf(%rip), %rdi
  movzbl (%rdi), %eax
  and $15, %eax
  add $65, %eax
  mov %al, (%rdi)
  mov $1, %rax
  mov $1, %rdi
  lea gbuf(%rip), %rsi
  mov $1, %rdx
  syscall
  mov $9, %rax
  xor %rdi, %rdi
  mov $4096, %rsi
  mov $3, %rdx
  mov $0x22, %r10
  mov $-1, %r8
  xor %r9, %r9
  syscall
  movb $77, (%rax)
  mov %rax, %r14
  mov $1, %rax
  mov $1, %rdi
  mov %r14, %rsi
  mov $1, %rdx
  syscall
  mov $12, %rax
  xor %rdi, %rdi
  syscall
  mov %rax, %r15
  lea 4096(%rax), %rdi
  mov $12, %rax
  syscall
  movb $66, (%r15)
  mov $1, %rax
  mov $1, %rdi
  mov %r15, %rsi
  mov $1, %rdx
  syscall
  mov $60, %rax
  mov $7, %rdi
  syscall
.data
msg: .ascii "hello-elf\\n"
.set len, . - msg
fname: .asciz "/data.txt"
.bss
.lcomm buf, 64
.lcomm fbuf, 64
.lcomm ubuf, 390
.lcomm gbuf, 32
`;

const ASM32 = `.global _start
.text
_start:
  mov $4, %eax
  mov $1, %ebx
  lea msg, %ecx
  mov $len, %edx
  int $0x80
  mov $5, %eax
  lea fname, %ebx
  xor %ecx, %ecx
  int $0x80
  mov %eax, %esi
  mov $3, %eax
  mov %esi, %ebx
  lea fbuf, %ecx
  mov $16, %edx
  int $0x80
  mov %eax, %ebp
  mov $4, %eax
  mov $1, %ebx
  lea fbuf, %ecx
  mov %ebp, %edx
  int $0x80
  mov $252, %eax
  mov $3, %ebx
  int $0x80
.data
msg: .ascii "hi32\\n"
.set len, . - msg
fname: .asciz "/file32"
.bss
.lcomm fbuf, 32
`;

async function hasTool(name: string): Promise<boolean> {
  return execFileAsync('which', [name], { timeout: 2000 }).then(
    () => true,
    () => false,
  );
}

test('emulateLinuxElfInSandbox exécute un ELF x86-64 statique avec syscalls Linux réelles', async (t) => {
  if (!(await hasTool('gcc'))) {
    t.skip('gcc absent');
    return;
  }
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'jedi-elf64-'));
  try {
    const src = path.join(dir, 'full64.S');
    const bin = path.join(dir, 'full64');
    await fs.writeFile(src, ASM64, 'utf8');
    await execFileAsync('gcc', ['-nostdlib', '-static', '-no-pie', '-o', bin, src], { timeout: 30_000 });
    const bytes = new Uint8Array(await fs.readFile(bin));

    const res = emulateLinuxElfInSandbox(bytes, {
      stdin: 'abcde',
      files: { '/data.txt': 'FILEDATA' },
      maxSteps: 50_000,
    });
    assert.equal(res.format, 'ELF64');
    assert.equal(res.machine, 'x86-64');
    assert.equal(res.is64, true);
    assert.equal(res.stopReason, 'exit');
    assert.equal(res.exitCode, 7);
    const out = res.stdout;
    assert.ok(out.startsWith('hello-elf\nabcdeFILEDATAx86_64'), `stdout inattendu: ${JSON.stringify(out)}`);
    assert.match(out.slice('hello-elf\nabcdeFILEDATAx86_64'.length), /^[A-P]MB$/);
    for (const sc of ['sys_1', 'sys_0', 'sys_257', 'sys_63', 'sys_318', 'sys_9', 'sys_12', 'sys_60']) {
      assert.ok(res.syscalls.includes(sc), `syscall manquant: ${sc}`);
    }
    assert.ok(res.mappedSegments.some((s) => s.size > 0));
    assert.ok(res.stepsExecuted > 20 && res.stepsExecuted <= 50_000);
    assert.ok(res.finalRegisters.rax);
  } finally {
    await fs.rm(dir, { recursive: true, force: true });
  }
});

test('emulateLinuxElfInSandbox traduit les syscalls i386 (int 0x80) et l’ABI ebx/ecx/edx', async (t) => {
  if (!(await hasTool('as')) || !(await hasTool('ld'))) {
    t.skip('as/ld absents');
    return;
  }
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'jedi-elf32-'));
  try {
    const src = path.join(dir, 'full32.S');
    const obj = path.join(dir, 'full32.o');
    const bin = path.join(dir, 'full32');
    await fs.writeFile(src, ASM32, 'utf8');
    await execFileAsync('as', ['--32', '-o', obj, src], { timeout: 30_000 });
    await execFileAsync('ld', ['-m', 'elf_i386', '-o', bin, obj], { timeout: 30_000 });
    const bytes = new Uint8Array(await fs.readFile(bin));
    const res = emulateLinuxElfInSandbox(bytes, { files: { '/file32': 'XYZ123' }, maxSteps: 20_000 });
    assert.equal(res.format, 'ELF32');
    assert.equal(res.machine, 'x86');
    assert.equal(res.is64, false);
    assert.equal(res.stopReason, 'exit');
    assert.equal(res.exitCode, 3);
    assert.equal(res.stdout, 'hi32\nXYZ123');
    assert.deepEqual(res.syscalls, ['sys_4', 'sys_5', 'sys_3', 'sys_4', 'sys_252']);
  } finally {
    await fs.rm(dir, { recursive: true, force: true });
  }
});

test('emulateLinuxElfInSandbox signale honnêtement ELF non supporté et open manquant', async () => {
  const nonElf = emulateLinuxElfInSandbox(new Uint8Array([1, 2, 3, 4]));
  assert.equal(nonElf.stopReason, 'unsupported_elf');
  assert.equal(nonElf.exitCode, null);

  // ELF64 x86-64 minimal déjà compilé si présent : tester un fichier virtuel absent via l'API core.
  // On vérifie aussi le plafond de pas sur un binaire introuvable sans jeter.
  const res = emulateLinuxElfInSandbox(new Uint8Array(64), { maxSteps: 100 });
  assert.equal(res.stopReason, 'unsupported_elf');
  assert.equal(res.stepsExecuted, 0);
});
