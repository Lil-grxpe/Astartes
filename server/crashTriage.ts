import crypto from 'node:crypto';
import { execFile, spawn } from 'node:child_process';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);

const CYCLIC_8_ALPHABET = 'abcdefghijklmnopqrstuvwxyz';
const DEFAULT_CYCLIC_LENGTH = 4096;

/**
 * Lazily emits a prefix of a De Bruijn sequence of order 8 over lowercase ASCII
 * (equivalent to pwntools `cyclic()`). Every 8-byte window inside the emitted
 * prefix is unique, so any 4-byte or 8-byte register value can be mapped back
 * to its exact byte offset in the pattern.
 */
export function generateCyclicPattern(length = DEFAULT_CYCLIC_LENGTH, alphabet = CYCLIC_8_ALPHABET): string {
  const needed = Math.max(1, Math.min(Math.floor(length), 1_000_000));
  if (alphabet.length < 2) {
    throw new Error('Alphabet cyclique trop court (minimum 2 caractères).');
  }
  // Order 4 over 26 letters already guarantees 456,976 unique 4-grams (and
  // therefore unique 8-byte windows too), covering both 32-bit and 64-bit maps.
  // Switch to order 5 only for requests beyond that capacity.
  const capacity4 = Math.pow(alphabet.length, 4);
  const order = needed + 8 <= capacity4 ? 4 : 5;
  const a = new Array<number>(order * alphabet.length + order + 1).fill(0);
  const out: string[] = [];

  const db = (t: number, p: number): void => {
    if (out.length >= needed) return;
    if (t > order) {
      if (order % p === 0) {
        for (let j = 1; j <= p && out.length < needed; j++) {
          out.push(alphabet[a[j]]);
        }
      }
      return;
    }
    a[t] = a[t - p];
    db(t + 1, p);
    if (out.length >= needed) return;
    for (let j = a[t - p] + 1; j < alphabet.length; j++) {
      a[t] = j;
      db(t + 1, t);
      if (out.length >= needed) return;
    }
  };

  db(1, 1);
  return out.join('');
}

function unsignedBytesFromValue(value: bigint, width: 4 | 8): Buffer {
  const masked = BigInt.asUintN(width * 8, value);
  const buf = Buffer.alloc(width);
  for (let i = 0; i < width; i++) {
    buf[i] = Number((masked >> BigInt(i * 8)) & 0xffn);
  }
  return buf;
}

/**
 * Finds the byte offset of a register value inside a cyclic pattern.
 * Tries little-endian packed width first (4 then 8 bytes), then big-endian,
 * then an ASCII representation of the value if it looks printable.
 */
export function findCyclicOffset(value: bigint | string, pattern: string): number | null {
  if (typeof value === 'string') {
    const trimmed = value.trim();
    if (!trimmed) return null;
    if (/^0x[0-9a-f]+$/i.test(trimmed)) return findCyclicOffset(BigInt(trimmed), pattern);
    if (/^[0-9]+$/.test(trimmed)) return findCyclicOffset(BigInt(trimmed), pattern);
    const idx = pattern.indexOf(trimmed);
    return idx >= 0 ? idx : null;
  }

  if (value <= 0n) return null;
  const full64 = BigInt.asUintN(64, value);
  const fits32 = full64 <= 0xffffffffn;
  const widths: Array<4 | 8> = fits32 ? [4] : [8, 4];

  for (const width of widths) {
    const le = unsignedBytesFromValue(full64, width);
    // Cyclic pattern uses lowercase [a-z] only; require exact alphabet match to avoid
    // accidental false positives on unrelated printable ASCII values.
    if (le.every((b) => b >= 0x61 && b <= 0x7a)) {
      const idx = pattern.indexOf(le.toString('latin1'));
      if (idx >= 0) return idx;
    }
    const be = Buffer.from(le).reverse();
    if (be.every((b) => b >= 0x61 && b <= 0x7a)) {
      const idx = pattern.indexOf(be.toString('latin1'));
      if (idx >= 0) return idx;
    }
  }
  return null;
}

export type CrashVerdictKind =
  | 'controllable_rip'
  | 'controlled_register'
  | 'stack_smashing'
  | 'write_fault'
  | 'exec_fault'
  | 'read_fault'
  | 'crash_only'
  | 'no_crash'
  | 'timeout'
  | 'gdb_unavailable';

export interface CrashTriageResult {
  binaryPath: string;
  mode: 'stdin' | 'argv';
  inputLength: number;
  signal: string | null;
  exitCode: number | null;
  timedOut: boolean;
  registers: Record<string, string>;
  registerOffsets: Record<string, number>;
  controlledRegisters: string[];
  maxCyclicOffset: number | null;
  savedRipOffset: number | null;
  faultAddress?: string;
  faultType: 'read' | 'write' | 'execute' | 'unknown';
  siCode?: number;
  instruction?: string;
  stackFrames: string[];
  stackHash: string;
  stackSmashing: boolean;
  ripControlled: boolean;
  verdict: CrashVerdictKind;
  exploitability: string;
  gdbUsed: boolean;
  rawGdbOutput?: string;
}

export interface GdbRunOptions {
  binaryPath: string;
  mode?: 'stdin' | 'argv';
  input?: Buffer | string;
  cyclicLength?: number;
  argvPrefix?: string[];
  env?: Record<string, string>;
  timeoutMs?: number;
}

const REGISTER_LINE_RE = /^([a-z][a-z0-9]{1,4})\s+(0x[0-9a-f]+)/i;

function parseGdbRegisters(output: string): Record<string, string> {
  const regs: Record<string, string> = {};
  const wanted = new Set([
    'rax', 'rbx', 'rcx', 'rdx', 'rsi', 'rdi', 'rbp', 'rsp', 'r8', 'r9', 'r10', 'r11', 'r12', 'r13', 'r14', 'r15', 'rip', 'eflags',
  ]);
  for (const rawLine of output.split(/\r?\n/)) {
    const m = rawLine.trim().match(REGISTER_LINE_RE);
    if (!m) continue;
    const name = m[1].toLowerCase();
    if (!wanted.has(name)) continue;
    // Normalize to lowercase hex without leading zeros but keep bigint-safe parse
    try {
      const val = BigInt(m[2]);
      regs[name] = `0x${val.toString(16)}`;
    } catch {
      // skip malformed register value
    }
  }
  return regs;
}

function extractBetweenMarkers(output: string, startMarker: string, endMarker: string): string {
  const start = output.indexOf(startMarker);
  if (start === -1) return '';
  const startBody = start + startMarker.length;
  const end = output.indexOf(endMarker, startBody);
  return (end === -1 ? output.slice(startBody) : output.slice(startBody, end)).trim();
}

function classifyInstructionFault(instruction: string): 'read' | 'write' | 'execute' | 'unknown' {
  const insn = instruction.trim().toLowerCase();
  if (!insn) return 'unknown';
  // GDB `x/i` emits lines like "=> 0x401122 <vuln+12>:\tmov    QWORD PTR [rax],rdx"
  const afterColon = insn.includes(':') ? insn.slice(insn.indexOf(':') + 1).trim() : insn.replace(/^=>\s*/, '');
  const [opsPart] = afterColon.split('#');
  const trimmedBody = opsPart.trim();
  const mnemonic = trimmedBody.split(/\s+/)[0] || '';
  if (/^(call|callq|ret|retq|jmp|jmpq|j[a-z]+|iret|iretq|sysret|sysretq)$/.test(mnemonic)) return 'execute';
  const operandsText = trimmedBody.slice(mnemonic.length).trim();
  const ops = splitOperands(operandsText);
  if (ops.length >= 2) {
    const dest = ops[0];
    const destHasMem = /\[/.test(dest) || /\(%?[a-z0-9]+\)/.test(dest);
    const srcHasMem = /\[/.test(ops[1]) || /\(%?[a-z0-9]+\)/.test(ops[1]);
    if (destHasMem && !srcHasMem) return 'write';
    if (srcHasMem && !destHasMem) return 'read';
  }
  if (/^(push|pop|add|sub|xor|inc|dec|or|and|mov|stos|movs)/.test(mnemonic) && /\[/.test(operandsText)) {
    return /^(push|add|sub|xor|inc|dec|or|and|mov|stos)/.test(mnemonic) ? 'write' : 'read';
  }
  return 'unknown';
}

function splitOperands(text: string): string[] {
  const parts: string[] = [];
  let depth = 0;
  let current = '';
  for (const ch of text) {
    if (ch === '[' || ch === '(') depth++;
    if (ch === ']' || ch === ')') depth = Math.max(0, depth - 1);
    if (ch === ',' && depth === 0) {
      parts.push(current.trim());
      current = '';
    } else {
      current += ch;
    }
  }
  if (current.trim()) parts.push(current.trim());
  return parts;
}

function buildStackHash(frames: string[], signal: string | null, faultAddr: string | undefined): string {
  const normalizedFrames = frames
    .slice(0, 6)
    .map((f) => f.replace(/0x[0-9a-f]+/gi, '0xADDR').trim())
    .join('|');
  const basis = `${signal ?? 'NOSIGNAL'}|${faultAddr ? 'FAULT' : 'NOFAULT'}|${normalizedFrames}`;
  return crypto.createHash('sha256').update(basis).digest('hex').slice(0, 16);
}

function quoteGdbArg(arg: string): string {
  // GDB `run` passes arguments through the shell; escape metacharacters inside double quotes.
  return `"${arg
    .replace(/\\/g, '\\\\')
    .replace(/"/g, '\\"')
    .replace(/\$/g, '\\$')
    .replace(/`/g, '\\`')
    .replace(/[\r\n\0]/g, ' ')}"`;
}

async function runProgramNatively(params: {
  binPath: string;
  runDir: string;
  mode: 'stdin' | 'argv';
  input: Buffer;
  argvPrefix: string[];
  timeoutMs: number;
  usePrlimit: boolean;
}): Promise<{ signal: string | null; exitCode: number | null; timedOut: boolean; stderr: string; stdout: string }> {
  const childArgs = params.mode === 'argv'
    ? [...params.argvPrefix, params.input.toString('utf8').replace(/\0/g, '').slice(0, 8192)]
    : [...params.argvPrefix];
  const baseCmd = params.binPath;
  const cmd = params.usePrlimit ? 'prlimit' : baseCmd;
  const args = params.usePrlimit ? ['--core=0', '--', baseCmd, ...childArgs] : childArgs;

  return new Promise((resolve) => {
    const child = spawn(cmd, args, {
      cwd: params.runDir,
      env: {
        PATH: process.env.PATH || '/usr/bin:/bin',
        HOME: params.runDir,
        TMPDIR: params.runDir,
        LANG: 'C.UTF-8',
      },
      detached: true,
      stdio: ['pipe', 'pipe', 'pipe'],
    });
    let stdout = '';
    let stderr = '';
    let timedOut = false;
    let settled = false;
    let killTimer: NodeJS.Timeout | undefined;
    const finish = (sig: string | null, code: number | null) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (killTimer) clearTimeout(killTimer);
      resolve({ signal: sig, exitCode: code, timedOut, stderr, stdout });
    };
    const timer = setTimeout(() => {
      timedOut = true;
      try {
        if (child.pid) process.kill(-child.pid, 'SIGTERM');
      } catch {
        child.kill('SIGTERM');
      }
      killTimer = setTimeout(() => {
        try {
          if (child.pid) process.kill(-child.pid, 'SIGKILL');
        } catch {
          child.kill('SIGKILL');
        }
      }, 200);
      killTimer.unref();
    }, params.timeoutMs);
    child.stdout.on('data', (c: Buffer) => {
      if (stdout.length < 16_384) stdout += c.toString('utf8');
    });
    child.stderr.on('data', (c: Buffer) => {
      if (stderr.length < 16_384) stderr += c.toString('utf8');
    });
    child.on('error', (err) => {
      stderr = stderr || err.message;
      finish(null, 127);
    });
    child.on('close', (code, signal) => finish(signal, code));
    child.stdin.on('error', () => undefined);
    if (params.mode === 'stdin' && params.input.length > 0) child.stdin.write(params.input);
    child.stdin.end();
  });
}

async function gdbAvailable(): Promise<boolean> {
  try {
    await execFileAsync('which', ['gdb'], { timeout: 2000 });
    return true;
  } catch {
    return false;
  }
}

let cachedPrlimit: boolean | null = null;
async function prlimitAvailable(): Promise<boolean> {
  if (cachedPrlimit !== null) return cachedPrlimit;
  try {
    await execFileAsync('which', ['prlimit'], { timeout: 2000 });
    cachedPrlimit = true;
  } catch {
    cachedPrlimit = false;
  }
  return cachedPrlimit;
}

/**
 * Executes the target under gdb in batch mode (with a fresh temp copy), extracts
 * exact registers, fault address/type, instruction, backtrace, stack words and
 * maps every cyclic-looking register value back to its pattern offset.
 */
export async function triageCrashWithGdb(options: GdbRunOptions): Promise<CrashTriageResult> {
  const mode = options.mode ?? 'stdin';
  const pattern = generateCyclicPattern(options.cyclicLength ?? DEFAULT_CYCLIC_LENGTH);
  const input =
    options.input === undefined
      ? Buffer.from(pattern, 'latin1')
      : typeof options.input === 'string'
        ? Buffer.from(options.input, 'utf8')
        : Buffer.from(options.input);
  const argvPrefix = (options.argvPrefix ?? []).map(String);
  const timeoutMs = Math.max(1000, Math.min(options.timeoutMs ?? 12_000, 30_000));
  const srcBinary = path.resolve(options.binaryPath);
  const runDir = await fs.mkdtemp(path.join(os.tmpdir(), 'jedi-crash-triage-'));
  const binPath = path.join(runDir, 'target.elf');
  const inputPath = path.join(runDir, 'input.bin');
  const usePrlimit = await prlimitAvailable();

  try {
    await fs.copyFile(srcBinary, binPath);
    await fs.chmod(binPath, 0o555);
    await fs.writeFile(inputPath, input);

    const gdbOk = await gdbAvailable();
    let signal: string | null = null;
    let exitCode: number | null = null;
    let timedOut = false;
    let registers: Record<string, string> = {};
    let faultAddress: string | undefined;
    let siCode: number | undefined;
    let instruction: string | undefined;
    let stackFrames: string[] = [];
    let stackWords: string[] = [];
    let stackSmashing = false;
    let rawGdbOutput: string | undefined;

    if (gdbOk) {
      const argv = mode === 'argv' ? [...argvPrefix, input.toString('utf8').replace(/\0/g, '').slice(0, 8192)] : argvPrefix;
      const runLine =
        mode === 'stdin'
          ? `run ${argv.map(quoteGdbArg).join(' ')} < ${quoteGdbArg(inputPath)}`
          : `run ${argv.map(quoteGdbArg).join(' ')}`;
      const gdbArgs = [
        '-q',
        '-batch',
        '-nx',
        '-ex',
        'set pagination off',
        '-ex',
        'set confirm off',
        '-ex',
        'set width 0',
        ...(options.env
          ? Object.entries(options.env)
              .filter(([k]) => /^[A-Za-z_][A-Za-z0-9_]*$/.test(k))
              .flatMap(([k, v]) => [
                '-ex',
                `set environment ${k}=${String(v).replace(/[\r\n\0]/g, '')}`,
              ])
          : []),
        '-ex',
        runLine,
        '-ex',
        'printf "\\n__JEDI_REGISTERS__\\n"',
        '-ex',
        'info registers',
        '-ex',
        'printf "\\n__JEDI_FAULT__\\n"',
        '-ex',
        'p/x $_siginfo._sifields._sigfault.si_addr',
        '-ex',
        'p/d $_siginfo.si_code',
        '-ex',
        'printf "\\n__JEDI_INSN__\\n"',
        '-ex',
        'x/i $rip',
        '-ex',
        'printf "\\n__JEDI_BT__\\n"',
        '-ex',
        'bt 12',
        '-ex',
        'printf "\\n__JEDI_STACK__\\n"',
        '-ex',
        'x/32gx $rsp',
        binPath,
      ];
      const gdbCmd = usePrlimit ? 'prlimit' : 'gdb';
      const gdbFinalArgs = usePrlimit ? ['--core=0', '--', 'gdb', ...gdbArgs] : gdbArgs;
      try {
        const res = await execFileAsync(gdbCmd, gdbFinalArgs, {
          cwd: runDir,
          timeout: timeoutMs,
          maxBuffer: 2 * 1024 * 1024,
          env: { PATH: process.env.PATH || '/usr/bin:/bin', LANG: 'C.UTF-8', HOME: runDir, TMPDIR: runDir },
        });
        rawGdbOutput = `${res.stdout}\n${res.stderr}`;
      } catch (err: unknown) {
        const e = err as { stdout?: string; stderr?: string; killed?: boolean; signal?: string; code?: number };
        if (e.killed) timedOut = true;
        rawGdbOutput = `${e.stdout || ''}\n${e.stderr || ''}`;
      }

      const out = rawGdbOutput || '';
      const sigMatch = out.match(/Program received signal (SIG[A-Z0-9]+)/);
      if (sigMatch) signal = sigMatch[1];
      if (/exited normally/i.test(out)) exitCode = 0;
      else {
        const exitMatch = out.match(/exited with code (\d+)/);
        if (exitMatch) exitCode = Number(exitMatch[1]);
      }

      registers = parseGdbRegisters(extractBetweenMarkers(out, '__JEDI_REGISTERS__', '__JEDI_FAULT__') || out);
      const faultBlock = extractBetweenMarkers(out, '__JEDI_FAULT__', '__JEDI_INSN__');
      const faultMatch = faultBlock.match(/\$\d+\s*=\s*(?:\([^)]*\)\s*)?(0x[0-9a-f]+)/i);
      if (faultMatch) {
        try {
          faultAddress = `0x${BigInt(faultMatch[1]).toString(16)}`;
        } catch {
          faultAddress = faultMatch[1];
        }
      }
      const siCodeMatch = faultBlock.match(/\$\d+\s*=\s*(-?\d+)/);
      if (siCodeMatch) siCode = Number(siCodeMatch[1]);

      const insnBlock = extractBetweenMarkers(out, '__JEDI_INSN__', '__JEDI_BT__');
      const insnLine = insnBlock
        .split(/\r?\n/)
        .map((l) => l.trim())
        .find((l) => l.includes(':') && /0x[0-9a-f]+/i.test(l));
      instruction = insnLine;

      const btBlock = extractBetweenMarkers(out, '__JEDI_BT__', '__JEDI_STACK__');
      stackFrames = btBlock
        .split(/\r?\n/)
        .map((l) => l.trim())
        .filter((l) => /^#\d+/.test(l));

      const stackBlock = extractBetweenMarkers(out, '__JEDI_STACK__', '__JEDI_END__');
      stackWords = stackBlock
        .split(/\r?\n/)
        .map((l) => l.trim())
        .filter((l) => l.startsWith('0x'))
        .flatMap((l) => l.split(':')[1]?.trim().split(/\s+/) || [])
        .filter((w) => /^0x[0-9a-f]+$/i.test(w));

      stackSmashing = /stack smashing detected|__stack_chk_fail|\*\*\* stack smashing/i.test(out);
    } else {
      const native = await runProgramNatively({
        binPath,
        runDir,
        mode,
        input,
        argvPrefix,
        timeoutMs,
        usePrlimit,
      });
      signal = native.signal;
      exitCode = native.exitCode;
      timedOut = native.timedOut;
      stackSmashing = /stack smashing detected|__stack_chk_fail/i.test(native.stderr);
    }

    if (signal === null && stackFrames.length === 0 && !timedOut) {
      return {
        binaryPath: srcBinary,
        mode,
        inputLength: input.length,
        signal: null,
        exitCode,
        timedOut: false,
        registers,
        registerOffsets: {},
        controlledRegisters: [],
        maxCyclicOffset: null,
        savedRipOffset: null,
        faultType: 'unknown',
        stackFrames: [],
        stackHash: 'no-crash',
        stackSmashing: false,
        ripControlled: false,
        verdict: 'no_crash',
        exploitability:
          exitCode === 0
            ? 'Aucun crash déclenché avec cette entrée.'
            : `Arrêt sans signal de crash (code de sortie ${exitCode ?? 'inconnu'}).`,
        gdbUsed: gdbOk,
        rawGdbOutput,
      };
    }

    if (timedOut) {
      return {
        binaryPath: srcBinary,
        mode,
        inputLength: input.length,
        signal,
        exitCode,
        timedOut: true,
        registers,
        registerOffsets: {},
        controlledRegisters: [],
        maxCyclicOffset: null,
        savedRipOffset: null,
        faultType: 'unknown',
        stackFrames,
        stackHash: buildStackHash(stackFrames, signal, faultAddress),
        stackSmashing: false,
        ripControlled: false,
        verdict: 'timeout',
        exploitability: `Exécution expirée après ${timeoutMs} ms (boucle infinie ou attente d’entrée).`,
        gdbUsed: gdbOk,
        rawGdbOutput,
      };
    }

    // Map cyclic values in registers back to pattern offsets
    const registerOffsets: Record<string, number> = {};
    for (const [reg, hexVal] of Object.entries(registers)) {
      if (reg === 'eflags') continue;
      const off = findCyclicOffset(BigInt(hexVal), pattern);
      if (off !== null) registerOffsets[reg] = off;
    }

    // Also check stack words (e.g. saved return address at [rsp])
    let savedRipOffset: number | null = null;
    for (let i = 0; i < stackWords.length; i++) {
      const off = findCyclicOffset(BigInt(stackWords[i]), pattern);
      if (off !== null) {
        const candidate = off - i * 8;
        if (candidate >= 0) {
          savedRipOffset = candidate;
          break;
        }
      }
    }
    if (savedRipOffset === null && registerOffsets.rip !== undefined) {
      savedRipOffset = registerOffsets.rip;
    }

    const controlledRegisters = Object.keys(registerOffsets);
    // If gdb already unwound a cyclic frame (#1..#N) or the saved return slot on
    // the stack contains a cyclic value, the return address is under attacker control.
    const cyclicReturnFrame = stackFrames.slice(1).some((frame) => {
      const m = frame.match(/0x([0-9a-f]+)/i);
      if (!m) return false;
      try {
        return findCyclicOffset(BigInt(`0x${m[1]}`), pattern) !== null;
      } catch {
        return false;
      }
    });
    if (cyclicReturnFrame && savedRipOffset !== null) {
      // keep offset from stack if available
    } else if (cyclicReturnFrame && registerOffsets.rip === undefined) {
      const frame1 = stackFrames[1]?.match(/0x([0-9a-f]+)/i);
      if (frame1) {
        try {
          savedRipOffset = findCyclicOffset(BigInt(`0x${frame1[1]}`), pattern);
        } catch {
          // ignore
        }
      }
    }
    const ripControlled =
      registerOffsets.rip !== undefined ||
      cyclicReturnFrame ||
      (savedRipOffset !== null && /(^|[\s:])(ret|call|jmp)/i.test(instruction?.trim() || ''));
    const faultType: CrashTriageResult['faultType'] = ripControlled
      ? 'execute'
      : classifyInstructionFault(instruction || '');

    let verdict: CrashVerdictKind = 'crash_only';
    let exploitability = 'Crash isolé sans contrôle évident de registre ou d’adresse.';
    if (ripControlled && registerOffsets.rip !== undefined) {
      verdict = 'controllable_rip';
      exploitability = `Contrôle probable de RIP : motif cyclique observé à l’offset ${registerOffsets.rip} (0x${registerOffsets.rip.toString(16)}) — à confirmer par rejeu ciblé.`;
    } else if (ripControlled && savedRipOffset !== null) {
      verdict = 'controllable_rip';
      exploitability = `Contrôle probable de l’adresse de retour (saved RIP) : offset ${savedRipOffset} (0x${savedRipOffset.toString(16)}) dans le motif cyclique — à confirmer par rejeu ciblé.`;
    } else if (ripControlled) {
      verdict = 'controllable_rip';
      exploitability = 'RIP nul/fautif (déréférencement indirect possible) — vérifier l’offset du pointeur par rejeu.';
    } else if (stackSmashing || /stack smashing detected/i.test(rawGdbOutput || '')) {
      verdict = 'stack_smashing';
      exploitability = 'Débordement de pile détecté (canary / stack protector déclenché), pas de contrôle directs de RIP sans fuite de canary.';
    } else if (controlledRegisters.some((r) => ['rsp', 'rbp', 'rdi', 'rsi', 'rdx', 'rcx'].includes(r))) {
      verdict = 'controlled_register';
      exploitability = `Registres contrôlés par le motif cyclique : ${controlledRegisters.join(', ')}.`;
    } else if (faultType === 'write') {
      verdict = 'write_fault';
      exploitability = 'Écriture en mémoire invalide (write-what-where potentiel à qualifier).';
    } else if (faultType === 'execute') {
      verdict = 'exec_fault';
      exploitability = 'Saut vers une adresse invalide / NX (contrôle d’instruction indirect possible).';
    } else if (faultType === 'read') {
      verdict = 'read_fault';
      exploitability = 'Lecture en mémoire invalide (éventuelle fuite/pivot à qualifier).';
    }

    const maxCyclicOffset = Object.values(registerOffsets).length > 0
      ? Math.max(...Object.values(registerOffsets), savedRipOffset ?? 0)
      : savedRipOffset;

    return {
      binaryPath: srcBinary,
      mode,
      inputLength: input.length,
      signal,
      exitCode,
      timedOut: false,
      registers,
      registerOffsets,
      controlledRegisters,
      maxCyclicOffset,
      savedRipOffset,
      faultAddress,
      faultType,
      siCode,
      instruction,
      stackFrames,
      stackHash: buildStackHash(stackFrames, signal, faultAddress),
      stackSmashing,
      ripControlled,
      verdict,
      exploitability,
      gdbUsed: gdbOk,
      rawGdbOutput,
    };
  } finally {
    await fs.rm(runDir, { recursive: true, force: true }).catch(() => undefined);
  }
}

/**
 * Convenience triage: generates a cyclic pattern of `cyclicLength` bytes, sends
 * it via stdin or argv, runs gdb and reports exact offsets + exploitability.
 */
export async function findCrashOffset(params: GdbRunOptions): Promise<CrashTriageResult> {
  return triageCrashWithGdb(params);
}
