import { spawn } from 'node:child_process';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import type { ElfDetailedMeta } from '../src/types/architecture.ts';
import { analyzeElfBinaryComplete, isElfBinary } from '../src/utils/elfAnalyzer.ts';
import { triageBinaryFile, type BinaryTriageReport } from './binaryFuzzTriage.ts';
import { buildSanitizedEnv, supportsLinuxUnshare } from './sandboxRunner.ts';
import { buildUnshareArgs, isSandboxNetworkIsolationEnabled } from './sandboxNetworkPolicy.ts';

const PWN_TOOLS = [
  'gdb',
  'gdbserver',
  'checksec',
  'strace',
  'ltrace',
  'valgrind',
  'ROPgadget',
  'ropper',
  'pwntools',
  'z3',
  'angr',
  'seccomp-tools',
  'patchelf',
  'pwninit',
  'one_gadget',
  'capstone',
  'keystone',
  'unicorn',
  'afl-fuzz',
  'qemu-x86_64',
  'qemu-system-x86_64',
] as const;

export interface PwnToolAvailability {
  name: string;
  available: boolean;
  detail?: string;
}

export interface LibcResolution {
  libcPath?: string;
  version?: string;
  maxGlibcVersion?: string;
  hasTcache?: boolean;
  hasSafeLinking?: boolean;
  hasHooks?: boolean;
}

export interface PwnTriageReport extends BinaryTriageReport {
  checksecOutput?: string;
  lddOutput?: string;
  seccompToolsOutput?: string;
  seccompLikely: boolean;
  glibc: LibcResolution;
  interestingStrings: string[];
  securityFlags: {
    pie: boolean;
    nx: boolean;
    canary: boolean;
    relro: string;
    fortify: boolean;
  };
  pwnTools: PwnToolAvailability[];
  exploitHints: string[];
}

async function runCmdSafe(
  cmd: string,
  args: string[],
  opts: { cwd?: string; timeoutMs?: number; env?: NodeJS.ProcessEnv; input?: string | Buffer } = {},
): Promise<{ ok: boolean; stdout: string; stderr: string; code: number | null; killed: boolean }> {
  return new Promise((resolve) => {
    const child = spawn(cmd, args, {
      cwd: opts.cwd,
      env: opts.env ?? process.env,
      stdio: ['pipe', 'pipe', 'pipe'],
    });
    let stdout = '';
    let stderr = '';
    let settled = false;
    let killed = false;
    const timer = setTimeout(() => {
      killed = true;
      try {
        child.kill('SIGKILL');
      } catch {
        // already exited
      }
    }, opts.timeoutMs ?? 8000);
    const finish = (code: number | null) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve({ ok: code === 0, stdout, stderr, code, killed });
    };
    child.stdout.on('data', (c: Buffer) => {
      if (stdout.length < 512 * 1024) stdout += c.toString('utf8');
    });
    child.stderr.on('data', (c: Buffer) => {
      if (stderr.length < 256 * 1024) stderr += c.toString('utf8');
    });
    child.on('error', (err) => {
      stderr = stderr || err.message;
      finish(127);
    });
    child.on('close', (code) => finish(code));
    child.stdin.on('error', () => undefined);
    if (opts.input !== undefined) child.stdin.write(opts.input);
    child.stdin.end();
  });
}

async function which(bin: string): Promise<boolean> {
  const r = await runCmdSafe('which', [bin], { timeoutMs: 2000 });
  return r.ok;
}

async function detectPwnTools(): Promise<PwnToolAvailability[]> {
  const pyCheck = await runCmdSafe(
    'python3',
    [
      '-c',
      'import importlib.util,json,sys; mods=sys.argv[1:]; print(json.dumps({m: importlib.util.find_spec(m) is not None for m in mods}))',
      'pwn',
      'z3',
      'angr',
      'capstone',
      'keystone',
      'unicorn',
      'Crypto',
      'ropper',
      'elftools',
    ],
    { timeoutMs: 4000 },
  );
  let pyAvail: Record<string, boolean> = {};
  try {
    pyAvail = JSON.parse(pyCheck.stdout.trim() || '{}');
  } catch {
    pyAvail = {};
  }
  const binNames = PWN_TOOLS.filter((n) => !['pwntools', 'z3', 'angr', 'capstone', 'keystone', 'unicorn'].includes(n));
  const binFlags = await Promise.all(binNames.map((n) => which(n)));
  const binMap = new Map(binNames.map((n, i) => [n, binFlags[i]]));
  return PWN_TOOLS.map((name) => {
    let available = false;
    let detail: string | undefined;
    if (name === 'pwntools') {
      available = Boolean(pyAvail.pwn);
      detail = available ? 'python3 import pwn' : 'pip install pwntools (worker Dockerfile.dynamic)';
    } else if (name === 'z3') {
      available = Boolean(pyAvail.z3);
      detail = available ? 'python3 import z3' : 'pip install z3-solver';
    } else if (name === 'angr') {
      available = Boolean(pyAvail.angr);
      detail = available ? 'python3 import angr' : 'pip install angr';
    } else if (name === 'capstone' || name === 'keystone' || name === 'unicorn') {
      available = Boolean(pyAvail[name]);
      detail = available ? `python3 import ${name}` : `pip install ${name}`;
    } else {
      available = Boolean(binMap.get(name));
      detail = available ? name : `${name} absent de cet hôte (présent dans l’image pwn-worker)`;
    }
    return { name, available, detail };
  });
}

export async function resolveGlibc(binPath: string, bytes: Buffer, elfDetails?: ElfDetailedMeta): Promise<LibcResolution> {
  let libcPath: string | undefined;
  let version: string | undefined;
  const canUnshare = await supportsLinuxUnshare();
  const isolateNetwork = canUnshare && isSandboxNetworkIsolationEnabled();
  if (canUnshare) {
    const runDir = await fs.mkdtemp(path.join(os.tmpdir(), 'jedi-ldd-'));
    try {
      const targetCopy = path.join(runDir, 'target.bin');
      await fs.copyFile(binPath, targetCopy);
      await fs.chmod(targetCopy, 0o555);
      const ldd = await runCmdSafe(
        'unshare',
        [...buildUnshareArgs({ isolateNetwork }), 'ldd', targetCopy],
        { cwd: runDir, env: buildSanitizedEnv(runDir), timeoutMs: 4000 },
      );
      if (ldd.ok) {
        const m = ldd.stdout.match(/(\/\S*libc\.so\.6\S*)/);
        if (m) libcPath = m[1];
      }
    } finally {
      await fs.rm(runDir, { recursive: true, force: true }).catch(() => undefined);
    }
  }
  if (!libcPath) {
    const m2 = (elfDetails?.neededLibs ?? []).find((l) => l.startsWith('libc.so'));
    if (m2) libcPath = undefined; // logical DT_NEEDED name only, no host path
  }
  // Never execute libc directly on the host; extract the banner from file bytes instead.
  if (libcPath) {
    const libcBytes = await fs.readFile(libcPath).catch(() => null);
    if (libcBytes) {
      const vm = libcBytes.toString('latin1').match(/GNU C Library[^\0]{0,80}?(\d+\.\d+(?:\.\d+)?)/);
      if (vm) version = vm[1];
    }
  }
  // Fallback: max GLIBC_2.x version referenced in the binary strings
  const maxMatch = (bytes.toString('latin1').match(/GLIBC_2\.(\d+)/g) || [])
    .map((t) => `2.${t.slice(8)}`)
    .sort((a, b) => {
      const [a1, a2] = a.split('.').map(Number);
      const [b1, b2] = b.split('.').map(Number);
      return a1 - b1 || a2 - b2;
    });
  const maxGlibcVersion = maxMatch.length > 0 ? maxMatch[maxMatch.length - 1] : undefined;
  const effective = version || maxGlibcVersion;
  let major = 2;
  let minor = 0;
  if (effective) {
    const parts = effective.split('.').map(Number);
    major = parts[0] || 2;
    minor = parts[1] || 0;
  }
  const hasTcache = major > 2 || (major === 2 && minor >= 26);
  const hasSafeLinking = major > 2 || (major === 2 && minor >= 32);
  const hasHooks = !(major > 2 || (major === 2 && minor >= 34));
  return { libcPath, version, maxGlibcVersion, hasTcache, hasSafeLinking, hasHooks };
}

function extractInterestingStrings(bytes: Buffer): string[] {
  const text = bytes.toString('latin1');
  const re = /[\x20-\x7e]{4,}/g;
  const hits: string[] = [];
  const seen = new Set<string>();
  let m: RegExpExecArray | null;
  while ((m = re.exec(text)) !== null && hits.length < 80) {
    const s = m[0];
    if (!/(flag|sh|bin|cat|system|exec|pass|win|secret|token|admin|usage|input|%[snp])/i.test(s)) continue;
    if (seen.has(s)) continue;
    if (s.length > 160) continue;
    seen.add(s);
    hits.push(s);
  }
  return hits;
}

export async function triageBinaryPwn(binaryPath: string): Promise<PwnTriageReport> {
  const resolved = path.resolve(binaryPath);
  const bytes = await fs.readFile(resolved);
  const base = await triageBinaryFile(resolved);
  const canUnshare = await supportsLinuxUnshare();
  const isolateNetwork = canUnshare && isSandboxNetworkIsolationEnabled();
  let checksec: Awaited<ReturnType<typeof runCmdSafe>>;
  let ldd: Awaited<ReturnType<typeof runCmdSafe>>;
  let seccomp: Awaited<ReturnType<typeof runCmdSafe>>;
  let pwnTools: PwnToolAvailability[];
  if (canUnshare) {
    const runDir = await fs.mkdtemp(path.join(os.tmpdir(), 'jedi-pwn-triage-'));
    try {
      const targetCopy = path.join(runDir, 'target.bin');
      await fs.copyFile(resolved, targetCopy);
      await fs.chmod(targetCopy, 0o555);
      const sanEnv = buildSanitizedEnv(runDir);
      [checksec, ldd, seccomp, pwnTools] = await Promise.all([
        runCmdSafe('checksec', [`--file=${resolved}`], { timeoutMs: 5000 }),
        runCmdSafe('unshare', [...buildUnshareArgs({ isolateNetwork }), 'ldd', targetCopy], {
          cwd: runDir,
          env: sanEnv,
          timeoutMs: 4000,
        }),
        runCmdSafe('unshare', [...buildUnshareArgs({ isolateNetwork }), 'seccomp-tools', 'dump', targetCopy], {
          cwd: runDir,
          env: sanEnv,
          timeoutMs: 10_000,
        }),
        detectPwnTools(),
      ]);
    } finally {
      await fs.rm(runDir, { recursive: true, force: true }).catch(() => undefined);
    }
  } else {
    const skipped = { ok: false, stdout: '', stderr: 'Isolation unshare indisponible : exécution dynamique ignorée.', code: 126, killed: false };
    [checksec, pwnTools] = await Promise.all([
      runCmdSafe('checksec', [`--file=${resolved}`], { timeoutMs: 5000 }),
      detectPwnTools(),
    ]);
    ldd = skipped;
    seccomp = skipped;
  }

  let elfDetails = base.elfDetails;
  if (!elfDetails && isElfBinary(new Uint8Array(bytes))) {
    elfDetails = analyzeElfBinaryComplete(new Uint8Array(bytes), path.basename(resolved)).project.carteMeta?.elfDetails;
  }

  const lowerText = bytes.toString('latin1').toLowerCase();
  const seccompLikely =
    seccomp.ok ||
    /\bseccomp(_init|_rule|_load|_syscall)\b|\bprctl\b|\bpr_set_no_new_privs\b/.test(lowerText) ||
    (elfDetails?.neededLibs ?? []).some((l) => l.includes('seccomp'));

  const glibc = await resolveGlibc(resolved, bytes, elfDetails);
  const interestingStrings = extractInterestingStrings(bytes);
  const securityFlags = {
    pie: Boolean(elfDetails?.isPie),
    nx: elfDetails ? elfDetails.hasNxStack : true,
    canary: Boolean(elfDetails?.hasCanary),
    relro: elfDetails?.relro ?? 'unknown',
    fortify: Boolean(elfDetails?.hasFortify),
  };

  const exploitHints: string[] = [];
  if (!securityFlags.pie) exploitHints.push('PIE désactivé : adresses de code fixes (pas de fuite nécessaire pour ROP/ret2win).');
  if (!securityFlags.canary) exploitHints.push('Canary absent : overflow de pile direct vers saved RIP.');
  if (!securityFlags.nx) exploitHints.push('NX désactivé : exécution directe de shellcode sur la pile possible.');
  if (securityFlags.relro === 'partial') exploitHints.push('RELRO partiel : GOT en écriture (GOT overwrite possible).');
  if (securityFlags.relro === 'none') exploitHints.push('RELRO absent : GOT pleinement modifiable.');
  if (glibc.hasTcache) exploitHints.push(`glibc ${glibc.version || glibc.maxGlibcVersion || '>=2.26'} : tcache disponible (safe-linking=${glibc.hasSafeLinking ? 'oui' : 'non'}, hooks=${glibc.hasHooks ? 'oui' : 'non'}).`);
  else if (glibc.version || glibc.maxGlibcVersion) exploitHints.push(`glibc ${glibc.version || glibc.maxGlibcVersion} détectée (pas de tcache).`);
  if (seccompLikely) exploitHints.push('Seccomp probablement actif : privilégier open/read/write ou ORW (vérifier seccomp-tools dump).');
  if (base.riskyImports.length > 0) exploitHints.push(`Imports risqués : ${base.riskyImports.join(', ')}.`);

  return {
    ...base,
    elfDetails,
    checksecOutput: checksec.ok ? checksec.stdout.trim().slice(0, 3000) : undefined,
    lddOutput: ldd.ok ? ldd.stdout.trim().slice(0, 3000) : undefined,
    seccompToolsOutput: seccomp.ok ? seccomp.stdout.trim().slice(0, 3000) : undefined,
    seccompLikely,
    glibc,
    interestingStrings,
    securityFlags,
    pwnTools,
    exploitHints,
  };
}

export interface RunBinaryResult {
  exitCode: number | null;
  signal: string | null;
  stdout: string;
  stderr: string;
  durationMs: number;
  timedOut: boolean;
  networkIsolated: boolean;
  argv: string[];
}

async function prlimitAvailable(): Promise<boolean> {
  return which('prlimit');
}

export async function runBinaryLocal(params: {
  binaryPath: string;
  mode?: 'stdin' | 'argv';
  stdin?: Buffer | string;
  stdinHex?: string;
  stdinBase64?: string;
  argv?: string[];
  argvPrefix?: string[];
  env?: Record<string, string>;
  timeoutMs?: number;
  isolateNetwork?: boolean;
}): Promise<RunBinaryResult> {
  const resolved = path.resolve(params.binaryPath);
  const mode = params.mode ?? (params.argv && params.argv.length > 0 ? 'argv' : 'stdin');
  let stdinBuf: Buffer = Buffer.alloc(0);
  if (typeof params.stdin === 'string') stdinBuf = Buffer.from(params.stdin, 'utf8');
  else if (Buffer.isBuffer(params.stdin)) stdinBuf = Buffer.from(params.stdin);
  else if (typeof params.stdinHex === 'string') stdinBuf = Buffer.from(params.stdinHex.replace(/^0x|\\x|[\s]/g, ''), 'hex');
  else if (typeof params.stdinBase64 === 'string') stdinBuf = Buffer.from(params.stdinBase64, 'base64');

  const argv = mode === 'argv' ? [...(params.argvPrefix ?? []), ...(params.argv ?? [])] : [...(params.argvPrefix ?? [])];
  const timeoutMs = Math.max(100, Math.min(params.timeoutMs ?? 5000, 60_000));
  const runDir = await fs.mkdtemp(path.join(os.tmpdir(), 'jedi-runbin-'));
  const binPath = path.join(runDir, 'target.bin');
  const usePrlimit = await prlimitAvailable();
  const canUnshare = params.isolateNetwork !== false ? await supportsLinuxUnshare() : false;
  const isolateNetwork = canUnshare && isSandboxNetworkIsolationEnabled();

  try {
    await fs.copyFile(resolved, binPath);
    await fs.chmod(binPath, 0o555);

    const baseCmd = canUnshare ? 'unshare' : binPath;
    const baseArgs = canUnshare
      ? [...buildUnshareArgs({ isolateNetwork }), binPath, ...argv]
      : argv;
    const finalCmd = usePrlimit ? 'prlimit' : baseCmd;
    const finalArgs = usePrlimit ? ['--core=0', '--', baseCmd, ...baseArgs] : baseArgs;
    const env = {
      ...buildSanitizedEnv(runDir),
      ...(params.env ?? {}),
    };

    const start = Date.now();
    return await new Promise<RunBinaryResult>((resolve) => {
      const child = spawn(finalCmd, finalArgs, {
        cwd: runDir,
        env,
        detached: true,
        stdio: ['pipe', 'pipe', 'pipe'],
      });
      let stdout = '';
      let stderr = '';
      let timedOut = false;
      let settled = false;
      let killTimer: NodeJS.Timeout | undefined;
      const finish = (code: number | null, signal: string | null) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        if (killTimer) clearTimeout(killTimer);
        resolve({
          exitCode: code,
          signal,
          stdout,
          stderr,
          durationMs: Date.now() - start,
          timedOut,
          networkIsolated: isolateNetwork,
          argv,
        });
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
      }, timeoutMs);
      child.stdout.on('data', (c: Buffer) => {
        if (stdout.length < 256 * 1024) stdout += c.toString('utf8');
      });
      child.stderr.on('data', (c: Buffer) => {
        if (stderr.length < 128 * 1024) stderr += c.toString('utf8');
      });
      child.on('error', (err) => {
        stderr = stderr || err.message;
        finish(127, null);
      });
      child.on('close', (code, signal) => finish(code, signal));
      child.stdin.on('error', () => undefined);
      if (mode === 'stdin' && stdinBuf.length > 0) child.stdin.write(stdinBuf);
      child.stdin.end();
    });
  } finally {
    await fs.rm(runDir, { recursive: true, force: true }).catch(() => undefined);
  }
}

export interface Gadget {
  address: string;
  instruction: string;
  source: 'ROPgadget' | 'ropper' | 'builtin-scan';
}

export interface GadgetScanResult {
  binaryPath: string;
  backend: string;
  filter?: string;
  gadgets: Gadget[];
  totalFound: number;
  note?: string;
}

const BUILTIN_GADGETS: Array<{ bytes: number[]; asm: string; label: string }> = [
  { bytes: [0x5f, 0xc3], asm: 'pop rdi ; ret', label: 'pop rdi' },
  { bytes: [0x5e, 0xc3], asm: 'pop rsi ; ret', label: 'pop rsi' },
  { bytes: [0x5a, 0xc3], asm: 'pop rdx ; ret', label: 'pop rdx' },
  { bytes: [0x58, 0xc3], asm: 'pop rax ; ret', label: 'pop rax' },
  { bytes: [0x59, 0xc3], asm: 'pop rcx ; ret', label: 'pop rcx' },
  { bytes: [0x5c, 0xc3], asm: 'pop rsp ; ret', label: 'pop rsp' },
  { bytes: [0x5d, 0xc3], asm: 'pop rbp ; ret', label: 'pop rbp' },
  { bytes: [0xc9, 0xc3], asm: 'leave ; ret', label: 'leave' },
  { bytes: [0x0f, 0x05, 0xc3], asm: 'syscall ; ret', label: 'syscall' },
  { bytes: [0x0f, 0x05], asm: 'syscall', label: 'syscall' },
  { bytes: [0xc3], asm: 'ret', label: 'ret' },
];

function scanBuiltinGadgets(bin: Buffer, filter?: string): Gadget[] {
  const out: Gadget[] = [];
  const seen = new Set<string>();
  const isElf = isElfBinary(new Uint8Array(bin));
  if (!isElf) return out;
  let details: ElfDetailedMeta | undefined;
  try {
    details = analyzeElfBinaryComplete(new Uint8Array(bin), 'target.bin').project.carteMeta?.elfDetails;
  } catch {
    details = undefined;
  }
  if (!details || details.machine !== 'x86-64') {
    return out;
  }
  const execSections = details.sections.filter((s) => s.executable && s.size > 0);
  const filterLower = (filter || '').toLowerCase();

  for (const spec of BUILTIN_GADGETS) {
    if (filterLower && !spec.asm.toLowerCase().includes(filterLower) && !spec.label.includes(filterLower)) {
      // still allow 'ret' filter only for ret-like gadgets
      if (!(filterLower === 'ret' && spec.asm.endsWith('ret'))) continue;
    }
    let foundForSpec = 0;
    for (const sec of execSections) {
      const start = sec.offset;
      const end = Math.min(bin.length, sec.offset + sec.size);
      for (let i = start; i <= end - spec.bytes.length && foundForSpec < 6; i++) {
        let match = true;
        for (let j = 0; j < spec.bytes.length; j++) {
          if (bin[i + j] !== spec.bytes[j]) {
            match = false;
            break;
          }
        }
        if (!match) continue;
        const va = sec.virtualAddress + (i - start);
        const addr = `0x${va.toString(16)}`;
        const key = `${addr}:${spec.asm}`;
        if (seen.has(key)) continue;
        seen.add(key);
        out.push({ address: addr, instruction: spec.asm, source: 'builtin-scan' });
        foundForSpec++;
        if (spec.label === 'ret') break; // one plain ret is enough
      }
    }
  }
  return out;
}

export async function listGadgets(params: {
  binaryPath: string;
  filter?: string;
  maxGadgets?: number;
  depth?: number;
}): Promise<GadgetScanResult> {
  const resolved = path.resolve(params.binaryPath);
  const maxGadgets = Math.max(1, Math.min(params.maxGadgets ?? 60, 500));
  const depth = Math.max(2, Math.min(params.depth ?? 8, 15));
  const filter = params.filter?.trim();
  const filterArg = filter && /^[a-zA-Z0-9_;|% \-.]+$/.test(filter) ? filter : undefined;

  if (await which('ROPgadget')) {
    const args = ['--binary', resolved, '--depth', String(depth), '--nojop', '--nosys'];
    if (filterArg) args.push('--only', filterArg);
    const res = await runCmdSafe('ROPgadget', args, { timeoutMs: 20_000 });
    const combined = `${res.stdout}\n${res.stderr}`;
    if (res.ok || res.stdout.includes('0x')) {
      const gadgets: Gadget[] = [];
      for (const line of res.stdout.split(/\r?\n/)) {
        const m = line.match(/^(0x[0-9a-f]+)\s*:\s*(.+)$/i);
        if (!m) continue;
        gadgets.push({ address: m[1], instruction: m[2].trim(), source: 'ROPgadget' });
        if (gadgets.length >= maxGadgets) break;
      }
      if (gadgets.length > 0) {
        return {
          binaryPath: resolved,
          backend: 'ROPgadget',
          filter,
          gadgets,
          totalFound: gadgets.length,
          note: res.ok ? undefined : combined.slice(0, 300),
        };
      }
    }
  }

  if (await which('ropper')) {
    const args = ['--file', resolved, '--nocolor'];
    if (filterArg) args.push('--search', filterArg);
    else args.push('--search', 'pop %; ret');
    const res = await runCmdSafe('ropper', args, { timeoutMs: 20_000 });
    if (res.ok) {
      const gadgets: Gadget[] = [];
      for (const line of res.stdout.split(/\r?\n/)) {
        const m = line.match(/^(0x[0-9a-f]+)\s*:\s*(.+)$/i);
        if (!m) continue;
        gadgets.push({ address: m[1], instruction: m[2].trim(), source: 'ropper' });
        if (gadgets.length >= maxGadgets) break;
      }
      if (gadgets.length > 0) {
        return { binaryPath: resolved, backend: 'ropper', filter, gadgets, totalFound: gadgets.length };
      }
    }
  }

  // Built-in fallback (x86-64 static scan) so gadget listing works even without pip tooling
  const bin = await fs.readFile(resolved);
  const gadgets = scanBuiltinGadgets(bin, filterArg).slice(0, maxGadgets);
  return {
    binaryPath: resolved,
    backend: 'builtin-scan',
    filter,
    gadgets,
    totalFound: gadgets.length,
    note:
      'ROPgadget/ropper absents : scan intégré x86-64 limité aux motifs pop/ret/syscall/leave. Utilisez l’image pwn-worker pour l’énumération complète.',
  };
}

export interface PythonRunnerResult {
  ok: boolean;
  exitCode: number | null;
  stdout: string;
  stderr: string;
  durationMs: number;
  scriptPath?: string;
  networkIsolated: boolean;
  mountedBinary?: string;
}

async function runPythonInSandbox(params: {
  code: string;
  fileName: string;
  binaryPath?: string;
  env?: Record<string, string>;
  timeoutMs?: number;
  isolateNetwork?: boolean;
}): Promise<PythonRunnerResult> {
  const runDir = await fs.mkdtemp(path.join(os.tmpdir(), 'jedi-py-'));
  const start = Date.now();
  const timeoutMs = Math.max(500, Math.min(params.timeoutMs ?? 20_000, 120_000));
  const canUnshare = params.isolateNetwork ? await supportsLinuxUnshare() : false;
  const isolateNetwork = canUnshare && isSandboxNetworkIsolationEnabled();
  try {
    await fs.writeFile(path.join(runDir, params.fileName), params.code, 'utf8');
    let mountedBinary: string | undefined;
    if (params.binaryPath) {
      mountedBinary = path.join(runDir, 'target.bin');
      await fs.copyFile(path.resolve(params.binaryPath), mountedBinary);
      await fs.chmod(mountedBinary, 0o555);
    }
    const baseEnv: NodeJS.ProcessEnv = {
      ...buildSanitizedEnv(runDir),
      PYTHONPATH: runDir,
      PWNLIB_NOTERM: '1',
      TERM: 'xterm',
      ...(params.env ?? {}),
    };
    if (mountedBinary) {
      baseEnv.JEDI_TARGET = mountedBinary;
      baseEnv.PWN_TARGET = mountedBinary;
    }
    const scriptPath = path.join(runDir, params.fileName);
    const cmd = canUnshare ? 'unshare' : 'python3';
    const args = canUnshare
      ? [...buildUnshareArgs({ isolateNetwork }), 'python3', scriptPath]
      : [scriptPath];
    const res = await new Promise<{ code: number | null; stdout: string; stderr: string; timedOut: boolean }>((resolve) => {
      const child = spawn(cmd, args, {
        cwd: runDir,
        env: baseEnv,
        detached: true,
        stdio: ['pipe', 'pipe', 'pipe'],
      });
      let stdout = '';
      let stderr = '';
      let timedOut = false;
      let settled = false;
      let killTimer: NodeJS.Timeout | undefined;
      const finish = (code: number | null) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        if (killTimer) clearTimeout(killTimer);
        resolve({ code, stdout, stderr, timedOut });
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
        }, 300);
        killTimer.unref();
      }, timeoutMs);
      child.stdout.on('data', (c: Buffer) => {
        if (stdout.length < 256 * 1024) stdout += c.toString('utf8');
      });
      child.stderr.on('data', (c: Buffer) => {
        if (stderr.length < 128 * 1024) stderr += c.toString('utf8');
      });
      child.on('error', (err) => {
        stderr = stderr || err.message;
        finish(127);
      });
      child.on('close', (code, signal) => {
        if (signal) stderr += `\n[signal ${signal}]`;
        finish(code);
      });
      child.stdin.on('error', () => undefined);
      child.stdin.end();
    });
    return {
      ok: res.code === 0,
      exitCode: res.code,
      stdout: res.stdout.slice(0, 256 * 1024),
      stderr: res.stderr.slice(0, 64 * 1024),
      durationMs: Date.now() - start,
      scriptPath,
      networkIsolated: isolateNetwork,
      mountedBinary,
    };
  } finally {
    // Keep script? caller may want export; we remove runDir but export happens via returned code
    await fs.rm(runDir, { recursive: true, force: true }).catch(() => undefined);
  }
}

/**
 * Executes an agent/CLI-provided pwntools script. The target binary (if any) is
 * mounted read-only as `./target.bin` and exposed through $JEDI_TARGET / $PWN_TARGET.
 * Local scripts run inside CLONE_NEWNET when network isolation is active
 * (`JEDI_SANDBOX_NETWORK` != full) and inside other unshare namespaces only in
 * full-network mode. Remote/GDB modes can opt out with isolateNetwork=false.
 */
export async function runPwntoolsScript(params: {
  script: string;
  binaryPath?: string;
  mode?: 'local' | 'gdb' | 'remote';
  remoteHost?: string;
  remotePort?: number;
  timeoutMs?: number;
  isolateNetwork?: boolean;
}): Promise<PythonRunnerResult & { mode: string }> {
  const mode = params.mode ?? 'local';
  const header = [
    `import os, sys`,
    `JEDI_MODE = ${JSON.stringify(mode)}`,
    `JEDI_TARGET = os.environ.get("JEDI_TARGET", "./target.bin")`,
    params.remoteHost ? `JEDI_REMOTE_HOST = ${JSON.stringify(params.remoteHost)}` : `JEDI_REMOTE_HOST = ""`,
    params.remotePort ? `JEDI_REMOTE_PORT = ${Number(params.remotePort)}` : `JEDI_REMOTE_PORT = 0`,
    '',
  ].join('\n');
  // Always define the environment header first; a script may still reassign after.
  const code = `${header}${params.script}`;
  const run = await runPythonInSandbox({
    code,
    fileName: 'solve.py',
    binaryPath: params.binaryPath,
    timeoutMs: params.timeoutMs ?? 25_000,
    isolateNetwork: params.isolateNetwork ?? (mode === 'local'),
    env: { JEDI_MODE: mode },
  });
  return { ...run, mode };
}

export async function runSolveConstraints(params: {
  script: string;
  kind?: 'z3' | 'angr' | 'custom';
  timeoutMs?: number;
}): Promise<PythonRunnerResult & { kind: string }> {
  const kind = params.kind ?? 'z3';
  const preamble =
    kind === 'z3'
      ? `try:\n    from z3 import *\nexcept Exception as e:\n    print("Z3_UNAVAILABLE:", e); raise SystemExit(2)\n`
      : kind === 'angr'
        ? `try:\n    import angr, claripy\nexcept Exception as e:\n    print("ANGR_UNAVAILABLE:", e); raise SystemExit(2)\n`
        : '';
  const code = params.script.includes('from z3 import') || params.script.includes('import angr') ? params.script : `${preamble}\n${params.script}`;
  const res = await runPythonInSandbox({
    code,
    fileName: 'constraints.py',
    timeoutMs: params.timeoutMs ?? 25_000,
    isolateNetwork: false,
  });
  if (!res.ok && /Z3_UNAVAILABLE|ANGR_UNAVAILABLE|No module named/.test(res.stdout.concat(res.stderr))) {
    return {
      ...res,
      kind,
      stderr: `${res.stderr}\nOutil symbolique absent de cet hôte — exécutez via le conteneur jedi-dynamic (Dockerfile.dynamic) ou installez z3-solver/angr.`.slice(0, 4000),
    };
  }
  return { ...res, kind };
}

export async function buildPwnToolMatrix(): Promise<{ tools: PwnToolAvailability[]; readyForPwn: boolean }> {
  const tools = await detectPwnTools();
  const readyForPwn = ['gdb', 'pwntools', 'ROPgadget', 'z3'].every((name) => tools.find((t) => t.name === name)?.available);
  return { tools, readyForPwn };
}

export { detectPwnTools };
