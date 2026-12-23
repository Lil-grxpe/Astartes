import { execFile, spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import zlib from 'node:zlib';
import type {
  CoverageReport,
  ExecutedTestResult,
  LoopbackMockRequestHit,
  PatchVerificationResult,
  SandboxExecutionOptions,
  SandboxIsolationMeta,
  SandboxProvisionStep,
  SupportedLanguage,
  TestScenario,
} from '../src/types/audit.ts';
import { isCppSourceCode } from '../src/utils/auditLogic.ts';
import { emulatePeImageInSandbox } from '../src/utils/cpuEmulator.ts';
import { analyzePeBinaryComplete } from '../src/utils/peAnalyzer.ts';
import { buildUnshareArgs, isSandboxNetworkIsolationEnabled } from './sandboxNetworkPolicy.ts';

const execFileAsync = promisify(execFile);

export interface SandboxExecutionRequest {
  language: SupportedLanguage;
  sourceCode: string;
  testCode: string;
  scenarios: TestScenario[];
  binaryBuffer?: Buffer;
  binaryPath?: string;
  binaryFileName?: string;
  options?: SandboxExecutionOptions;
  timeoutMs?: number;
}

export interface SandboxExecutionResponse {
  toolsInstalled: string[];
  provisionSteps: SandboxProvisionStep[];
  isolation: SandboxIsolationMeta;
  coverage?: CoverageReport;
  results: ExecutedTestResult[];
  rawOutput: string;
  exitCode: number | null;
  totalDurationMs: number;
}

let cachedUnshareSupport: boolean | null = null;
let cachedDetShimPath: string | null = null;

export async function supportsLinuxUnshare(): Promise<boolean> {
  if (cachedUnshareSupport === true) return true;
  if (cachedUnshareSupport === false) return false;
  for (let attempt = 0; attempt < 2; attempt++) {
    try {
      await execFileAsync('unshare', ['-r', '-n', '-i', '-p', '-f', '--mount-proc', 'true'], {
        timeout: 4000,
      });
      cachedUnshareSupport = true;
      return true;
    } catch (err: unknown) {
      const e = err as { killed?: boolean; signal?: string };
      if (attempt === 0 && (e.killed || e.signal === 'SIGTERM')) {
        continue; // retry once on transient load timeout
      }
      if (!e.killed && e.signal !== 'SIGTERM') {
        cachedUnshareSupport = false;
      }
      return false;
    }
  }
  return false;
}

/**
 * Compile et met en cache un shim LD_PRELOAD C minimal pour le déterminisme
 * d'horloge (time / clock_gettime), l'injection de faute réseau libc et le filtrage
 * réseau sortant (blocage des IP non-loopback) lorsque unshare(CLONE_NEWNET) est indisponible.
 */
export async function ensureDeterministicShim(): Promise<string | null> {
  if (cachedDetShimPath) {
    try {
      await fs.access(cachedDetShimPath);
      return cachedDetShimPath;
    } catch {
      cachedDetShimPath = null;
    }
  }

  const shimDir = path.join(os.tmpdir(), `jedi-shims-${process.pid}-${crypto.randomBytes(6).toString('hex')}`);
  const srcPath = path.join(shimDir, 'jedi_det_shim_v2.c');
  const soPath = path.join(shimDir, 'libjedi_det_v2.so');

  const cCode = `#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dlfcn.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>

static int get_fake_epoch(time_t *out) {
    const char *v = getenv("JEDI_FAKETIME_EPOCH");
    if (!v || !*v) return 0;
    char *end = NULL;
    long long parsed = strtoll(v, &end, 10);
    if (end == v) return 0;
    *out = (time_t)parsed;
    return 1;
}

time_t time(time_t *tloc) {
    time_t fake = 0;
    if (get_fake_epoch(&fake)) {
        if (tloc) *tloc = fake;
        return fake;
    }
    time_t (*real_time)(time_t *) = dlsym(RTLD_NEXT, "time");
    return real_time ? real_time(tloc) : (time_t)-1;
}

int clock_gettime(clockid_t clk_id, struct timespec *tp) {
    time_t fake = 0;
    if (clk_id == CLOCK_REALTIME && tp && get_fake_epoch(&fake)) {
        tp->tv_sec = fake;
        tp->tv_nsec = 0;
        return 0;
    }
    int (*real_cg)(clockid_t, struct timespec *) = dlsym(RTLD_NEXT, "clock_gettime");
    return real_cg ? real_cg(clk_id, tp) : -1;
}

static int is_loopback_addr(const struct sockaddr *addr, socklen_t addrlen) {
    if (!addr) return 0;
    if (addr->sa_family == AF_UNIX) return 1;
    if (addr->sa_family == AF_INET && addrlen >= (socklen_t)sizeof(struct sockaddr_in)) {
        const struct sockaddr_in *sin = (const struct sockaddr_in *)addr;
        uint32_t ip = ntohl(sin->sin_addr.s_addr);
        return (ip & 0xFF000000u) == 0x7F000000u;
    }
    if (addr->sa_family == AF_INET6 && addrlen >= (socklen_t)sizeof(struct sockaddr_in6)) {
        const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)addr;
        const unsigned char *b = sin6->sin6_addr.s6_addr;
        int is_v6_lo = 1;
        for (int i = 0; i < 15; i++) {
            if (b[i] != 0) { is_v6_lo = 0; break; }
        }
        if (b[15] != 1) is_v6_lo = 0;
        if (is_v6_lo) return 1;
        int is_v4_mapped_lo = 1;
        for (int i = 0; i < 10; i++) {
            if (b[i] != 0) { is_v4_mapped_lo = 0; break; }
        }
        if (b[10] != 0xff || b[11] != 0xff || b[12] != 127) is_v4_mapped_lo = 0;
        return is_v4_mapped_lo;
    }
    return 1;
}

int connect(int sockfd, const struct sockaddr *addr, socklen_t addrlen) {
    const char *fault = getenv("JEDI_FAULT_MODE");
    if (fault && strcmp(fault, "timeout_or_error") == 0) {
        if (addr && (addr->sa_family == AF_INET || addr->sa_family == AF_INET6)) {
            errno = ECONNREFUSED;
            return -1;
        }
    }
    const char *block_ext = getenv("JEDI_BLOCK_EXTERNAL_NET");
    if (block_ext && strcmp(block_ext, "1") == 0 && addr) {
        if ((addr->sa_family == AF_INET || addr->sa_family == AF_INET6) && !is_loopback_addr(addr, addrlen)) {
            errno = EACCES;
            return -1;
        }
    }
    int (*real_connect)(int, const struct sockaddr *, socklen_t) = dlsym(RTLD_NEXT, "connect");
    return real_connect ? real_connect(sockfd, addr, addrlen) : -1;
}
`;

  try {
    await fs.mkdir(shimDir, { recursive: true, mode: 0o700 });
    await fs.writeFile(srcPath, cCode, { encoding: 'utf8', mode: 0o600 });
    await execFileAsync('gcc', ['-shared', '-fPIC', '-O2', srcPath, '-o', soPath, '-ldl'], {
      timeout: 5000,
    });
    await fs.chmod(soPath, 0o500);
    cachedDetShimPath = soPath;
    return soPath;
  } catch {
    return null;
  }
}

export function resolveSafePath(baseDir: string, relativePath: string): string {
  const normalizedBase = path.resolve(baseDir);
  const resolved = path.resolve(normalizedBase, relativePath);
  if (resolved !== normalizedBase && !resolved.startsWith(normalizedBase + path.sep)) {
    throw new Error(`Chemin hors du périmètre sandbox interdit: ${relativePath}`);
  }
  return resolved;
}

export function buildSanitizedEnv(
  sandboxDir: string,
  extraNodeOptions?: string,
  options?: SandboxExecutionOptions,
  ldPreloadPath?: string | null,
): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {
    PATH: process.env.PATH ?? '/usr/local/bin:/usr/bin:/bin',
    HOME: sandboxDir,
    TMPDIR: sandboxDir,
    TMP: sandboxDir,
    TEMP: sandboxDir,
    NODE_ENV: 'test',
    PYTHONDONTWRITEBYTECODE: '1',
    LANG: 'C.UTF-8',
    ASAN_OPTIONS: 'detect_leaks=0:halt_on_error=1:abort_on_error=1',
    UBSAN_OPTIONS: 'print_stacktrace=1:halt_on_error=1',
    ...(extraNodeOptions ? { NODE_OPTIONS: extraNodeOptions } : {}),
  };

  if (options?.deterministicClockIso) {
    const ms = Date.parse(options.deterministicClockIso);
    if (Number.isFinite(ms)) {
      env.JEDI_FAKETIME_ISO = options.deterministicClockIso;
      env.JEDI_FAKETIME_EPOCH = String(Math.floor(ms / 1000));
    }
  }
  if (typeof options?.randomSeed === 'number' && Number.isFinite(options.randomSeed)) {
    env.JEDI_RANDOM_SEED = String(Math.trunc(options.randomSeed));
  }
  if (options?.faultInjectionMode && options.faultInjectionMode !== 'none') {
    env.JEDI_FAULT_MODE = options.faultInjectionMode;
  }
  if (ldPreloadPath) {
    env.LD_PRELOAD = ldPreloadPath;
  }

  return env;
}

export function parseRangeList(rangeStr: string): number[] {
  const out: number[] = [];
  const tokens = rangeStr
    .trim()
    .split(/[\s,]+/)
    .filter(Boolean);
  for (const tok of tokens) {
    const dash = tok.match(/^(\d+)-(\d+)$/);
    if (dash) {
      const start = parseInt(dash[1], 10);
      const end = parseInt(dash[2], 10);
      for (let n = start; n <= end && n - start < 2000; n++) out.push(n);
    } else if (/^\d+$/.test(tok)) {
      out.push(parseInt(tok, 10));
    }
  }
  return out;
}

export function parseNodeCoverageTable(
  output: string,
  targetFilename: string,
  sourceCode: string,
): CoverageReport | undefined {
  const startIdx = output.indexOf('# start of coverage report');
  const endIdx = output.indexOf('# end of coverage report');
  if (startIdx === -1 || endIdx === -1) return undefined;

  const block = output.slice(startIdx, endIdx);
  const lines = block.split(/\r?\n/);
  const totalLines = sourceCode.split(/\r?\n/).length;

  for (const line of lines) {
    const trimmed = line.replace(/^#\s*/, '').trim();
    if (!trimmed.startsWith(targetFilename)) continue;
    const cols = trimmed.split('|').map((c) => c.trim());
    if (cols.length < 5) continue;

    const linePct = parseFloat(cols[1]) || 0;
    const branchPct = Number.isFinite(parseFloat(cols[2])) ? parseFloat(cols[2]) : null;
    const funcsPct = Number.isFinite(parseFloat(cols[3])) ? parseFloat(cols[3]) : null;
    const uncoveredLines = parseRangeList(cols[4]);
    const uncoveredSet = new Set(uncoveredLines);

    const sourceLines = sourceCode.split(/\r?\n/);
    const coveredLines: number[] = [];
    for (let ln = 1; ln <= sourceLines.length; ln++) {
      const txt = sourceLines[ln - 1].trim();
      if (!txt || txt.startsWith('//') || txt.startsWith('/*') || txt.startsWith('*')) continue;
      if (!uncoveredSet.has(ln)) coveredLines.push(ln);
    }

    return {
      tool: 'Node V8 Coverage',
      linePct,
      branchPct,
      funcsPct,
      coveredLines,
      uncoveredLines,
      totalLines,
    };
  }

  return undefined;
}

export function parseTapOutput(
  tapText: string,
  scenarios: TestScenario[] = [],
): ExecutedTestResult[] {
  const lines = tapText.split(/\r?\n/);
  const results: ExecutedTestResult[] = [];
  const scenarioById = new Map<string, TestScenario>();
  for (const sc of scenarios) {
    scenarioById.set(sc.id.toUpperCase(), sc);
  }

  let i = 0;
  while (i < lines.length) {
    const line = lines[i];
    const match = line.match(/^(ok|not ok)\s+(\d+)\s+-\s+(.*)$/);
    if (!match) {
      i++;
      continue;
    }

    const okFlag = match[1] === 'ok';
    const rawTitle = match[3].trim();
    let durationMs = 0;
    let errorMessage = '';
    let stackTrace = '';
    const yamlLines: string[] = [];

    if (i + 1 < lines.length && lines[i + 1].trim() === '---') {
      i += 2;
      while (i < lines.length && lines[i].trim() !== '...') {
        yamlLines.push(lines[i]);
        i++;
      }
    }

    for (let y = 0; y < yamlLines.length; y++) {
      const yl = yamlLines[y];
      const durMatch = yl.match(/^\s*duration_ms:\s*([0-9.]+)/);
      if (durMatch) {
        durationMs = Math.round(parseFloat(durMatch[1]) * 100) / 100;
      }
      const errMatch = yl.match(/^\s*error:\s*(.+)$/);
      if (errMatch) {
        errorMessage = errMatch[1].replace(/^['"]|['"]$/g, '').trim();
      }
      const stackMatch = yl.match(/^\s*stack:\s*\|-?\s*$/);
      if (stackMatch) {
        const block: string[] = [];
        y++;
        while (y < yamlLines.length && /^\s{4,}/.test(yamlLines[y])) {
          block.push(yamlLines[y].trim());
          y++;
        }
        y--;
        stackTrace = block.join('\n');
      }
    }

    const idMatch = rawTitle.match(/\[(SC-\d+|FUZZ-\d+|COV-\d+)\]/i);
    const extractedId = idMatch ? idMatch[1].toUpperCase() : `SC-${String(results.length + 1).padStart(2, '0')}`;
    const matchedScenario = scenarioById.get(extractedId) ?? scenarios[results.length];
    const iterMatch = rawTitle.match(/\((\d+)\s*it[eé]rations?\)/i);
    const isFuzz = extractedId.startsWith('FUZZ');

    const isTimeout = /timeout|timed out/i.test(errorMessage);
    results.push({
      id: extractedId,
      title: rawTitle.replace(/^\[(SC|FUZZ|COV)-\d+\]\s*/i, '').trim() || matchedScenario?.title || `Test ${results.length + 1}`,
      category: matchedScenario?.category ?? (isFuzz ? 'fuzz_pbt' : 'nominal'),
      status: okFlag ? 'passed' : isTimeout ? 'timeout' : 'failed',
      durationMs,
      stdout: okFlag ? rawTitle : '',
      stderr: okFlag ? '' : errorMessage || 'Assertion échouée',
      errorMessage: okFlag ? undefined : errorMessage || 'Assertion échouée',
      stackTrace: okFlag ? undefined : stackTrace || yamlLines.join('\n').trim(),
      rationale: matchedScenario?.rationale,
      inputSummary: matchedScenario?.inputSummary,
      iterations: iterMatch ? parseInt(iterMatch[1], 10) : isFuzz ? 100 : 1,
    });

    i++;
  }

  return results;
}

function parsePythonResultsAndCoverage(
  rawOutput: string,
  scenarios: TestScenario[] = [],
  totalLines: number,
): { results: ExecutedTestResult[]; coverage?: CoverageReport } {
  const results: ExecutedTestResult[] = [];
  let coverage: CoverageReport | undefined;
  const scenarioById = new Map<string, TestScenario>();
  for (const sc of scenarios) {
    scenarioById.set(sc.id.toUpperCase(), sc);
  }

  for (const line of rawOutput.split(/\r?\n/)) {
    if (line.startsWith('__SONDELAB_COVERAGE__:')) {
      try {
        const cov = JSON.parse(line.slice('__SONDELAB_COVERAGE__:'.length)) as {
          coveredLines: number[];
          uncoveredLines: number[];
          linePct: number;
        };
        coverage = {
          tool: 'Python sys.settrace + AST',
          linePct: cov.linePct,
          branchPct: null,
          funcsPct: null,
          coveredLines: cov.coveredLines,
          uncoveredLines: cov.uncoveredLines,
          totalLines,
        };
      } catch {
        // ignore
      }
      continue;
    }

    if (!line.startsWith('__SONDELAB_RESULT__:')) continue;
    try {
      const payload = JSON.parse(line.slice('__SONDELAB_RESULT__:'.length)) as {
        name: string;
        status: 'passed' | 'failed' | 'error';
        durationMs: number;
        errorMessage?: string;
        stackTrace?: string;
        stdout?: string;
      };
      const idMatch = payload.name.match(/(SC|FUZZ|COV)[_-]?(\d+)/i);
      const extractedId = idMatch
        ? `${idMatch[1].toUpperCase()}-${idMatch[2].padStart(2, '0')}`
        : `SC-${String(results.length + 1).padStart(2, '0')}`;
      const matchedScenario = scenarioById.get(extractedId) ?? scenarios[results.length];
      const isFuzz = extractedId.startsWith('FUZZ');

      results.push({
        id: extractedId,
        title: matchedScenario?.title || payload.name.replace(/^test_(?:SC|FUZZ|COV)?_?\d+_?/i, '').replace(/_/g, ' '),
        category: matchedScenario?.category ?? (isFuzz ? 'fuzz_pbt' : 'nominal'),
        status: payload.status,
        durationMs: payload.durationMs,
        stdout: payload.stdout ?? '',
        stderr: payload.errorMessage ?? '',
        errorMessage: payload.errorMessage,
        stackTrace: payload.stackTrace,
        rationale: matchedScenario?.rationale,
        inputSummary: matchedScenario?.inputSummary,
        iterations: isFuzz ? 100 : 1,
      });
    } catch {
      // Ignore malformed line
    }
  }

  return { results, coverage };
}

function parseCTestResults(
  rawOutput: string,
  scenarios: TestScenario[] = [],
  exitCode: number | null,
): ExecutedTestResult[] {
  const results: ExecutedTestResult[] = [];
  const scenarioById = new Map<string, TestScenario>();
  for (const sc of scenarios) {
    scenarioById.set(sc.id.toUpperCase(), sc);
  }

  for (const line of rawOutput.split(/\r?\n/)) {
    const prefix = line.startsWith('[JEDI_TEST]')
      ? '[JEDI_TEST]'
      : line.startsWith('[SONDELAB_TEST]')
        ? '[SONDELAB_TEST]'
        : null;
    if (!prefix) continue;
    const parts = line.slice(prefix.length).trim().split('|');
    if (parts.length < 4) continue;
    const [rawId, statusRaw, durStr, ...msgParts] = parts;
    const id = rawId.trim().toUpperCase();
    const matchedScenario = scenarioById.get(id) ?? scenarios[results.length];
    const passed = statusRaw.trim().toUpperCase() === 'PASS';
    const msg = msgParts.join('|').trim();
    const isFuzz = id.startsWith('FUZZ');

    results.push({
      id,
      title: matchedScenario?.title || id,
      category: matchedScenario?.category ?? (isFuzz ? 'fuzz_pbt' : 'nominal'),
      status: passed ? 'passed' : 'failed',
      durationMs: Math.max(0, Math.round(parseFloat(durStr) || 0)),
      stdout: passed ? msg : '',
      stderr: passed ? '' : msg,
      errorMessage: passed ? undefined : msg || 'Échec assertion C',
      rationale: matchedScenario?.rationale,
      inputSummary: matchedScenario?.inputSummary,
      iterations: isFuzz ? 100 : 1,
    });
  }

  const hasSanitizerCrash = /AddressSanitizer|runtime error:|Segmentation fault|SIGSEGV|SIGABRT/i.test(rawOutput);
  if ((exitCode !== 0 && exitCode !== null && results.every((r) => r.status === 'passed')) || hasSanitizerCrash) {
    const sanMatch = rawOutput.match(/.*(?:AddressSanitizer|runtime error:)[^\n]*/i);
    results.push({
      id: `SC-${String(results.length + 1).padStart(2, '0')}`,
      title: hasSanitizerCrash
        ? 'Trappe Sanitizer ASan/UBSan déclenchée dans le binaire'
        : 'Interruption critique du binaire (Crash / Signal)',
      category: 'security',
      status: 'failed',
      durationMs: 0,
      stdout: '',
      stderr: rawOutput.slice(-1800),
      errorMessage: sanMatch
        ? sanMatch[0].trim()
        : `Processus terminé anormalement (code ${exitCode}) — probable déréférencement NULL ou dépassement mémoire.`,
      stackTrace: rawOutput.slice(-1800),
      iterations: 1,
    });
  }

  return results;
}

async function parseGcovFile(runDir: string, totalLines: number): Promise<CoverageReport | undefined> {
  try {
    const entries = await fs.readdir(runDir);
    const gcovFile = entries.find((f) => f.endsWith('target.c.gcov') || f.endsWith('target.cpp.gcov'));
    if (!gcovFile) return undefined;
    const text = await fs.readFile(resolveSafePath(runDir, gcovFile), 'utf8');
    const coveredLines: number[] = [];
    const uncoveredLines: number[] = [];

    for (const line of text.split(/\r?\n/)) {
      const m = line.match(/^\s*([^:]+):\s*(\d+):/);
      if (!m) continue;
      const execMark = m[1].trim();
      const lineNum = parseInt(m[2], 10);
      if (lineNum <= 0) continue;
      if (execMark === '#####' || execMark === '=====') {
        uncoveredLines.push(lineNum);
      } else if (/^\d+/.test(execMark)) {
        coveredLines.push(lineNum);
      }
    }

    const totalExec = coveredLines.length + uncoveredLines.length;
    const linePct = totalExec > 0 ? Math.round((coveredLines.length / totalExec) * 10000) / 100 : 0;
    return {
      tool: 'gcc gcov',
      linePct,
      branchPct: null,
      funcsPct: null,
      coveredLines,
      uncoveredLines,
      totalLines,
    };
  } catch {
    return undefined;
  }
}

async function provisionMissingJsImports(
  runDir: string,
  sourceCode: string,
  provisionSteps: SandboxProvisionStep[],
): Promise<string[]> {
  const installed: string[] = [];
  const importRegex = /(?:import\s+[\s\S]*?\s+from\s+['"]([^'"]+)['"]|require\s*\(\s*['"]([^'"]+)['"]\s*\))/g;
  const specifiers = new Set<string>();
  let match: RegExpExecArray | null;
  while ((match = importRegex.exec(sourceCode)) !== null) {
    const spec = match[1] || match[2];
    if (spec && !spec.startsWith('node:')) {
      specifiers.add(spec);
    }
  }

  for (const spec of specifiers) {
    if (spec.startsWith('./') || spec.startsWith('../')) {
      const cleanRel = spec.endsWith('.ts') || spec.endsWith('.js') || spec.endsWith('.mjs') ? spec : `${spec}.ts`;
      const targetStubPath = resolveSafePath(runDir, cleanRel);
      try {
        await fs.access(targetStubPath);
      } catch {
        const start = Date.now();
        await fs.mkdir(path.dirname(targetStubPath), { recursive: true });
        await fs.writeFile(
          targetStubPath,
          `// Double contractuel Jedi avec injection de fautes pour ${spec}
const faultMode = process.env.JEDI_FAULT_MODE || 'none';
const createContractDouble = (name) => new Proxy(function () {}, {
  apply(_t, _this, _args) {
    if (faultMode === 'timeout_or_error') {
      throw new Error('[JEDI_FAULT:503] Timeout/défaillance injectée sur ' + name);
    }
    if (faultMode === 'corrupt_payload') {
      return { error: true, amount: Number.NaN, items: null, truncated: true };
    }
    if (faultMode === 'stale_read') {
      return { stale: true, version: 0, cachedAt: 0 };
    }
    return undefined;
  },
  get(_t, prop) {
    if (prop === 'then') return undefined;
    return createContractDouble(name + '.' + String(prop));
  },
});
export default createContractDouble(${JSON.stringify(spec)});
`,
          'utf8',
        );
        provisionSteps.push({
          step: `Double contractuel ${spec}`,
          detail: `Module relatif remplacé par un double à injection de fautes dans ${path.basename(targetStubPath)}`,
          status: 'done',
          durationMs: Date.now() - start,
        });
        installed.push(`stub:${spec}`);
      }
    }
  }

  return installed;
}

function buildJsDeterminismPreload(options: SandboxExecutionOptions): string {
  const epochMs = options.deterministicClockIso ? Date.parse(options.deterministicClockIso) : Number.NaN;
  const hasClock = Number.isFinite(epochMs);
  const seed = typeof options.randomSeed === 'number' && Number.isFinite(options.randomSeed)
    ? Math.trunc(options.randomSeed) >>> 0
    : null;

  return `// Jedi Determinism Preload (horloge figée + PRNG déterministe Mulberry32)
${
  seed !== null
    ? `let _jediSeed = ${seed} >>> 0;
Math.random = function jediSeededRandom() {
  _jediSeed = (_jediSeed + 0x6D2B79F5) >>> 0;
  let t = Math.imul(_jediSeed ^ (_jediSeed >>> 15), 1 | _jediSeed);
  t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
  return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
};`
    : ''
}
${
  hasClock
    ? `const _RealDate = Date;
const _fixedMs = ${epochMs};
class JediFixedDate extends _RealDate {
  constructor(...args) {
    if (args.length === 0) super(_fixedMs);
    else super(...args);
  }
  static now() {
    return _fixedMs;
  }
}
globalThis.Date = JediFixedDate;`
    : ''
}
`;
}

function namespaceConfinementLabel(namespaces: string[]): string | null {
  if (namespaces.length === 0) return null;
  return namespaces.includes('CLONE_NEWNET')
    ? 'unshare(CLONE_NEWNET)'
    : 'unshare(user/pid/ipc/mount)';
}

function buildNetnsLoopbackSupervisorScript(): string {
  return `import datetime, fcntl, http.server, json, os, resource, socket, struct, subprocess, sys, threading

sep_idx = sys.argv.index('--')
cmd = sys.argv[sep_idx + 1:]
meta_path = os.environ.get('JEDI_MOCK_META_PATH', '_jedi_mock_hits.json')
fault_mode = os.environ.get('JEDI_FAULT_MODE', 'none')
cpu_sec = int(os.environ.get('JEDI_RLIMIT_CPU', '0') or '0')
fsize_bytes = int(os.environ.get('JEDI_RLIMIT_FSIZE', '0') or '0')
nofile = int(os.environ.get('JEDI_RLIMIT_NOFILE', '0') or '0')

loopback_up = False
try:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    ifr = struct.pack('16sH', b'lo', 0x1 | 0x8 | 0x40)
    fcntl.ioctl(sock.fileno(), 0x8914, ifr)
    sock.close()
    loopback_up = True
except Exception:
    loopback_up = False

hits = []
hits_lock = threading.Lock()
http_port = None
tcp_port = None
http_srv = None
tcp_sock = None
stop_tcp = threading.Event()

if loopback_up:
    class JediMockHandler(http.server.BaseHTTPRequestHandler):
        def _respond(self, method):
            length = int(self.headers.get('Content-Length', '0') or '0')
            if length > 0:
                _ = self.rfile.read(min(length, 65536))
            status = 200
            if fault_mode == 'timeout_or_error':
                status = 503
                body = json.dumps({'ok': False, 'error': 'JEDI_FAULT_503', 'path': self.path}).encode('utf-8')
            elif fault_mode == 'corrupt_payload':
                status = 200
                body = b'{"ok":true,"amount":NaN,"truncated":'
            elif fault_mode == 'stale_read':
                status = 200
                body = json.dumps({'ok': True, 'stale': True, 'version': 0, 'path': self.path}).encode('utf-8')
            else:
                body = json.dumps({'ok': True, 'mock': True, 'method': method, 'path': self.path, 'data': {'status': 'nominal'}}).encode('utf-8')
            with hits_lock:
                if len(hits) < 64:
                    hits.append({
                        'timestamp': datetime.datetime.now(datetime.timezone.utc).isoformat(),
                        'protocol': 'http',
                        'method': method,
                        'path': self.path,
                        'statusCode': status,
                        'mode': fault_mode,
                    })
            self.send_response(status)
            self.send_header('Content-Type', 'application/json')
            self.send_header('X-Jedi-Mock-Mode', fault_mode)
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        def do_GET(self): self._respond('GET')
        def do_POST(self): self._respond('POST')
        def do_PUT(self): self._respond('PUT')
        def do_DELETE(self): self._respond('DELETE')
        def do_PATCH(self): self._respond('PATCH')
        def log_message(self, *args): pass

    try:
        http_srv = http.server.ThreadingHTTPServer(('127.0.0.1', 0), JediMockHandler)
        http_port = http_srv.server_address[1]
        threading.Thread(target=http_srv.serve_forever, daemon=True).start()
    except Exception:
        http_port = None

    try:
        tcp_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        tcp_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        tcp_sock.bind(('127.0.0.1', 0))
        tcp_sock.listen(16)
        tcp_sock.settimeout(0.15)
        tcp_port = tcp_sock.getsockname()[1]

        def tcp_loop():
            while not stop_tcp.is_set():
                try:
                    conn, _ = tcp_sock.accept()
                except socket.timeout:
                    continue
                except Exception:
                    break
                try:
                    conn.settimeout(0.5)
                    data = conn.recv(4096)
                    code = 503 if fault_mode == 'timeout_or_error' else 200
                    with hits_lock:
                        if len(hits) < 64:
                            hits.append({
                                'timestamp': datetime.datetime.now(datetime.timezone.utc).isoformat(),
                                'protocol': 'tcp',
                                'method': 'TCP',
                                'path': f'127.0.0.1:{tcp_port}',
                                'statusCode': code,
                                'mode': fault_mode,
                            })
                    if fault_mode == 'timeout_or_error':
                        conn.close()
                    else:
                        reply = b'JEDI_TCP_MOCK_OK:' + data[:128]
                        conn.sendall(reply)
                        conn.close()
                except Exception:
                    try:
                        conn.close()
                    except Exception:
                        pass

        threading.Thread(target=tcp_loop, daemon=True).start()
    except Exception:
        tcp_port = None

child_env = os.environ.copy()
if http_port:
    child_env['JEDI_MOCK_HTTP_URL'] = f'http://127.0.0.1:{http_port}'
if tcp_port:
    child_env['JEDI_MOCK_TCP_PORT'] = str(tcp_port)
child_env['NO_PROXY'] = '127.0.0.1,localhost'

def apply_rlimits():
    try:
        if cpu_sec > 0:
            resource.setrlimit(resource.RLIMIT_CPU, (cpu_sec, cpu_sec))
        if fsize_bytes > 0:
            resource.setrlimit(resource.RLIMIT_FSIZE, (fsize_bytes, fsize_bytes))
        if nofile > 0:
            soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
            target = min(nofile, hard) if hard != resource.RLIM_INFINITY else nofile
            resource.setrlimit(resource.RLIMIT_NOFILE, (target, hard))
    except Exception:
        pass

proc = subprocess.run(cmd, env=child_env, preexec_fn=apply_rlimits)

stop_tcp.set()
if http_srv:
    try:
        http_srv.shutdown()
        http_srv.server_close()
    except Exception:
        pass
if tcp_sock:
    try:
        tcp_sock.close()
    except Exception:
        pass

try:
    with open(meta_path, 'w', encoding='utf-8') as f:
        json.dump({
            'loopbackEnabled': loopback_up,
            'mockHttpUrl': f'http://127.0.0.1:{http_port}' if http_port else None,
            'mockTcpPort': tcp_port,
            'hits': hits,
        }, f)
except Exception:
    pass

sys.exit(proc.returncode)
`;
}

async function runProcess(
  command: string,
  args: string[],
  cwd: string,
  env: NodeJS.ProcessEnv,
  timeoutMs: number,
  useKernelIsolation = false,
  rlimits?: { cpuSec: number; fileSizeMb: number; nofile: number },
  enableLoopbackMock = true,
): Promise<{
  stdout: string;
  stderr: string;
  exitCode: number | null;
  timedOut: boolean;
  namespaces: string[];
  rlimitsApplied: string[];
  loopbackEnabled?: boolean;
  mockHttpUrl?: string;
  mockTcpPort?: number;
  networkMockHits?: LoopbackMockRequestHit[];
}> {
  let finalCmd = command;
  let finalArgs = args;
  let namespaces: string[] = [];
  const rlimitsApplied: string[] = [];
  const runEnv: NodeJS.ProcessEnv = { ...env };
  const isolateNetwork = useKernelIsolation && isSandboxNetworkIsolationEnabled();
  const canUnshare = useKernelIsolation && (await supportsLinuxUnshare());
  const mockMetaFile = path.join(cwd, `_jedi_mock_hits_${crypto.randomBytes(4).toString('hex')}.json`);

  if (rlimits) {
    const cpuSec = Math.max(2, Math.min(60, Math.ceil(rlimits.cpuSec)));
    const fileSizeBytes = Math.max(1024 * 1024, Math.min(256 * 1024 * 1024, Math.ceil(rlimits.fileSizeMb * 1024 * 1024)));
    const nofile = Math.max(64, Math.min(1024, rlimits.nofile));
    rlimitsApplied.push(`RLIMIT_CPU=${cpuSec}s`, `RLIMIT_FSIZE=${rlimits.fileSizeMb}MB`, `RLIMIT_NOFILE=${nofile}`);
    runEnv.JEDI_RLIMIT_CPU = String(cpuSec);
    runEnv.JEDI_RLIMIT_FSIZE = String(fileSizeBytes);
    runEnv.JEDI_RLIMIT_NOFILE = String(nofile);
  }

  let usedLoopbackSupervisor = false;
  if (canUnshare && enableLoopbackMock && isolateNetwork) {
    const supervisorPath = path.join(cwd, '_jedi_netns_mock.py');
    await fs.writeFile(supervisorPath, buildNetnsLoopbackSupervisorScript(), 'utf8');
    runEnv.JEDI_MOCK_META_PATH = mockMetaFile;
    finalCmd = 'unshare';
    finalArgs = [...buildUnshareArgs({ isolateNetwork }), 'python3', supervisorPath, '--', command, ...args];
    namespaces = ['CLONE_NEWUSER', 'CLONE_NEWNET', 'CLONE_NEWIPC', 'CLONE_NEWPID'];
    usedLoopbackSupervisor = true;
  } else {
    if (rlimits) {
      const cpuSec = Math.max(2, Math.min(60, Math.ceil(rlimits.cpuSec)));
      const fileBlocks = Math.max(1024, Math.min(131072, Math.ceil(rlimits.fileSizeMb * 2048)));
      const nofile = Math.max(64, Math.min(1024, rlimits.nofile));
      finalCmd = '/bin/sh';
      finalArgs = [
        '-c',
        `ulimit -t ${cpuSec} 2>/dev/null || true; ulimit -f ${fileBlocks} 2>/dev/null || true; ulimit -n ${nofile} 2>/dev/null || true; exec "$@"`,
        'jedi-rlimit',
        command,
        ...args,
      ];
    }
    if (canUnshare) {
      finalArgs = [...buildUnshareArgs({ isolateNetwork }), finalCmd, ...finalArgs];
      finalCmd = 'unshare';
      namespaces = [
        'CLONE_NEWUSER',
        ...(isolateNetwork ? ['CLONE_NEWNET'] : []),
        'CLONE_NEWIPC',
        'CLONE_NEWPID',
      ];
    }
  }

  let stdout = '';
  let stderr = '';
  let exitCode: number | null = 0;
  let timedOut = false;

  const maxOutputBytes = 2 * 1024 * 1024;
  await new Promise<void>((resolve) => {
    let stdoutBytes = 0;
    let stderrBytes = 0;
    let settled = false;
    let killTimer: NodeJS.Timeout | undefined;
    const finish = () => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (killTimer) clearTimeout(killTimer);
      resolve();
    };

    const child = spawn(finalCmd, finalArgs, {
      cwd,
      env: runEnv,
      detached: true,
      stdio: ['ignore', 'pipe', 'pipe'],
    });

    const killTree = (sig: NodeJS.Signals) => {
      if (child.pid) {
        try {
          process.kill(-child.pid, sig);
          return;
        } catch {
          // fallback to direct child kill
        }
      }
      try {
        child.kill(sig);
      } catch {
        // already exited
      }
    };

    const timer = setTimeout(() => {
      timedOut = true;
      killTree('SIGTERM');
      killTimer = setTimeout(() => killTree('SIGKILL'), 600);
      killTimer.unref();
    }, timeoutMs);

    let stdoutTruncated = false;
    let stderrTruncated = false;
    child.stdout?.on('data', (chunk: Buffer) => {
      if (stdoutBytes >= maxOutputBytes) {
        if (!stdoutTruncated) {
          stdoutTruncated = true;
          stdout += `\n[output truncated at ${maxOutputBytes} bytes]\n`;
        }
        return;
      }
      const slice = chunk.subarray(0, maxOutputBytes - stdoutBytes);
      stdoutBytes += slice.length;
      stdout += slice.toString('utf8');
      if (slice.length < chunk.length && !stdoutTruncated) {
        stdoutTruncated = true;
        stdout += `\n[output truncated at ${maxOutputBytes} bytes]\n`;
      }
    });
    child.stderr?.on('data', (chunk: Buffer) => {
      if (stderrBytes >= maxOutputBytes) {
        if (!stderrTruncated) {
          stderrTruncated = true;
          stderr += `\n[output truncated at ${maxOutputBytes} bytes]\n`;
        }
        return;
      }
      const slice = chunk.subarray(0, maxOutputBytes - stderrBytes);
      stderrBytes += slice.length;
      stderr += slice.toString('utf8');
      if (slice.length < chunk.length && !stderrTruncated) {
        stderrTruncated = true;
        stderr += `\n[output truncated at ${maxOutputBytes} bytes]\n`;
      }
    });
    child.on('error', (err) => {
      stderr = stderr || err.message || 'Échec de lancement du processus sandbox.';
      exitCode = 1;
      finish();
    });
    child.on('close', (code) => {
      exitCode = typeof code === 'number' ? code : 1;
      finish();
    });
  });

  let loopbackEnabled: boolean | undefined;
  let mockHttpUrl: string | undefined;
  let mockTcpPort: number | undefined;
  let networkMockHits: LoopbackMockRequestHit[] | undefined;

  if (usedLoopbackSupervisor) {
    try {
      const rawMeta = await fs.readFile(mockMetaFile, 'utf8');
      const parsedMeta = JSON.parse(rawMeta) as {
        loopbackEnabled?: boolean;
        mockHttpUrl?: string | null;
        mockTcpPort?: number | null;
        hits?: LoopbackMockRequestHit[];
      };
      loopbackEnabled = Boolean(parsedMeta.loopbackEnabled);
      mockHttpUrl = parsedMeta.mockHttpUrl ?? undefined;
      mockTcpPort = parsedMeta.mockTcpPort ?? undefined;
      networkMockHits = Array.isArray(parsedMeta.hits) ? parsedMeta.hits : [];
    } catch {
      // meta file optional on timeout
    } finally {
      await fs.rm(mockMetaFile, { force: true }).catch(() => undefined);
    }
  }

  return {
    stdout,
    stderr,
    exitCode,
    timedOut,
    namespaces,
    rlimitsApplied,
    loopbackEnabled,
    mockHttpUrl,
    mockTcpPort,
    networkMockHits,
  };
}

async function findAvailableHostBinary(candidates: string[]): Promise<string | null> {
  for (const bin of candidates) {
    try {
      await execFileAsync('which', [bin], { timeout: 1500 });
      return bin;
    } catch {
      // try next candidate
    }
  }
  return null;
}

function inspectZipCentralDirectory(buf: Buffer): {
  entries: string[];
  hasAndroidManifest: boolean;
  dexFiles: string[];
  nativeAbis: string[];
  manifestPreview: string;
} {
  const entries: string[] = [];
  const dexFiles: string[] = [];
  const abiSet = new Set<string>();
  let manifestPreview = '';
  let hasAndroidManifest = false;

  // Locate End of Central Directory (PK\x05\x06) scanning backwards from tail
  let eocdOffset = -1;
  const minScan = Math.max(0, buf.length - 65560);
  for (let i = buf.length - 22; i >= minScan; i--) {
    if (buf[i] === 0x50 && buf[i + 1] === 0x4b && buf[i + 2] === 0x05 && buf[i + 3] === 0x06) {
      eocdOffset = i;
      break;
    }
  }

  const pushName = (name: string) => {
    if (!name || entries.length >= 256) return;
    entries.push(name);
    if (name === 'AndroidManifest.xml') hasAndroidManifest = true;
    if (/^classes\d*\.dex$/i.test(name)) dexFiles.push(name);
    const abiMatch = name.match(/^lib\/([^/]+)\//);
    if (abiMatch) abiSet.add(abiMatch[1]);
  };

  if (eocdOffset !== -1 && eocdOffset + 20 <= buf.length) {
    const cdSize = buf.readUInt32LE(eocdOffset + 12);
    const cdOffset = buf.readUInt32LE(eocdOffset + 16);
    if (cdOffset < buf.length) {
      let cursor = cdOffset;
      const limit = Math.min(buf.length, cdOffset + cdSize);
      while (cursor + 46 <= limit && entries.length < 256) {
        if (buf.readUInt32LE(cursor) !== 0x02014b50) break;
        const method = buf.readUInt16LE(cursor + 10);
        const compSize = buf.readUInt32LE(cursor + 20);
        const nameLen = buf.readUInt16LE(cursor + 28);
        const extraLen = buf.readUInt16LE(cursor + 30);
        const commentLen = buf.readUInt16LE(cursor + 32);
        const localHdrOff = buf.readUInt32LE(cursor + 42);
        const nameStart = cursor + 46;
        if (nameStart + nameLen > buf.length) break;
        const name = buf.subarray(nameStart, nameStart + nameLen).toString('utf8');
        pushName(name);

        if (
          name === 'META-INF/MANIFEST.MF' &&
          !manifestPreview &&
          localHdrOff + 30 <= buf.length &&
          buf.readUInt32LE(localHdrOff) === 0x04034b50
        ) {
          const lNameLen = buf.readUInt16LE(localHdrOff + 26);
          const lExtraLen = buf.readUInt16LE(localHdrOff + 28);
          const dataOff = localHdrOff + 30 + lNameLen + lExtraLen;
          if (dataOff + compSize <= buf.length && compSize > 0 && compSize < 65536) {
            try {
              const rawSlice = buf.subarray(dataOff, dataOff + compSize);
              const text =
                method === 0
                  ? rawSlice.toString('utf8')
                  : method === 8
                    ? zlib.inflateRawSync(rawSlice).toString('utf8')
                    : '';
              manifestPreview = text.slice(0, 600).trim();
            } catch {
              // ignore corrupt deflate entry
            }
          }
        }
        cursor = nameStart + nameLen + extraLen + commentLen;
      }
    }
  } else {
    // Fallback: scan local file headers PK\x03\x04 sequentially
    let cursor = 0;
    while (cursor + 30 < buf.length && entries.length < 120) {
      const idx = buf.indexOf(Buffer.from([0x50, 0x4b, 0x03, 0x04]), cursor);
      if (idx === -1 || idx + 30 > buf.length) break;
      const nameLen = buf.readUInt16LE(idx + 26);
      if (nameLen > 0 && nameLen < 260 && idx + 30 + nameLen <= buf.length) {
        pushName(buf.subarray(idx + 30, idx + 30 + nameLen).toString('utf8'));
      }
      cursor = idx + 30 + nameLen;
    }
  }

  return {
    entries,
    hasAndroidManifest,
    dexFiles,
    nativeAbis: Array.from(abiSet),
    manifestPreview,
  };
}

function inspectMachOBuffer(buf: Buffer): { arch: string; fileType: string; dylibs: string[] } {
  let arch = 'Mach-O';
  let fileType = 'inconnu';
  if (buf.length >= 20) {
    const magicBE = buf.readUInt32BE(0);
    const magicLE = buf.readUInt32LE(0);
    if (magicBE === 0xcafebabe) {
      arch = `Universal FAT (${buf.readUInt32BE(4)} slice(s))`;
      fileType = 'FAT_ARCHIVE';
    } else if (magicLE === 0xfeedfacf || magicLE === 0xfeedface) {
      const cpu = buf.readUInt32LE(4);
      const ft = buf.readUInt32LE(12);
      arch =
        cpu === 0x01000007
          ? 'x86_64'
          : cpu === 0x0100000c
            ? 'ARM64'
            : cpu === 7
              ? 'x86'
              : `CPU(0x${cpu.toString(16)})`;
      fileType =
        ft === 2 ? 'MH_EXECUTE' : ft === 6 ? 'MH_DYLIB' : ft === 8 ? 'MH_BUNDLE' : `Type(${ft})`;
    }
  }
  const text = buf.subarray(0, Math.min(buf.length, 512 * 1024)).toString('latin1');
  const dylibMatches = text.match(/\/(?:usr\/lib|System\/Library|@rpath|@loader_path)[^\x00-\x1f"']+\.(?:dylib|framework[^\x00-\x1f]*)/g) ?? [];
  return {
    arch,
    fileType,
    dylibs: Array.from(new Set(dylibMatches)).slice(0, 12),
  };
}

export async function executeInSandbox(
  request: SandboxExecutionRequest,
): Promise<SandboxExecutionResponse> {
  const totalStart = Date.now();
  const sandboxId = crypto.randomUUID();
  const baseDir = path.join(os.tmpdir(), 'jedi-sandboxes');
  const runDir = path.join(baseDir, sandboxId);
  const timeoutMs = request.timeoutMs ?? 12000;
  const memoryLimitMb = 256;
  const options: SandboxExecutionOptions = {
    blockNetwork: request.options?.blockNetwork ?? true,
    enableLoopbackMock: request.options?.enableLoopbackMock ?? true,
    deterministicClockIso: request.options?.deterministicClockIso,
    randomSeed: request.options?.randomSeed ?? 42,
    enableSanitizers: request.options?.enableSanitizers ?? true,
    faultInjectionMode: request.options?.faultInjectionMode ?? 'none',
    isolationRing: request.options?.isolationRing ?? 0,
    maxCpuSec: request.options?.maxCpuSec,
    maxProcesses: request.options?.maxProcesses,
    maxFileSizeMb: request.options?.maxFileSizeMb,
  };
  const provisionSteps: SandboxProvisionStep[] = [];
  const toolsInstalled: string[] = [];

  await fs.mkdir(runDir, { recursive: true });

  const networkIsolationEnabled = isSandboxNetworkIsolationEnabled();
  const effectiveBlockNetwork = Boolean(options.blockNetwork && networkIsolationEnabled);
  const canUnshareForNet = effectiveBlockNetwork && (await supportsLinuxUnshare());
  const needsLdPreloadNetBlock = Boolean(effectiveBlockNetwork && !canUnshareForNet);

  const needsShim =
    Boolean(options.deterministicClockIso) ||
    (options.faultInjectionMode && options.faultInjectionMode !== 'none') ||
    needsLdPreloadNetBlock;

  // Note: ASan conflicts with unrelated LD_PRELOAD libraries unless libasan loads first;
  // enable LD_PRELOAD for Node/Python or C/Binary when ASan is not attached.
  const canAttachLdPreload =
    needsShim && (request.language === 'typescript' || request.language === 'javascript' || request.language === 'python' || !options.enableSanitizers);
  const shimPath = canAttachLdPreload ? await ensureDeterministicShim() : null;

  const env = buildSanitizedEnv(
    runDir,
    request.language === 'typescript' || request.language === 'javascript'
      ? `--max-old-space-size=${memoryLimitMb}`
      : undefined,
    options,
    shimPath,
  );
  if (needsLdPreloadNetBlock && shimPath) {
    env.JEDI_BLOCK_EXTERNAL_NET = '1';
  }
  const hasLdNetBlock = Boolean(needsLdPreloadNetBlock && shimPath);
  const resolveNetMeta = (namespaces: string[]) => {
    const hasNetns = namespaces.includes('CLONE_NEWNET');
    return {
      networkIsolated: hasNetns || hasLdNetBlock,
      networkIsolationMode: (hasNetns ? 'unshare_netns' : hasLdNetBlock ? 'ld_preload_connect' : 'none') as
        | 'unshare_netns'
        | 'ld_preload_connect'
        | 'none',
    };
  };

  try {
    if (request.language === 'typescript' || request.language === 'javascript') {
      const isTs = request.language === 'typescript';
      const targetFilename = isTs ? 'target.ts' : 'target.mjs';
      const testFilename = isTs ? 'target.test.ts' : 'target.test.mjs';
      const targetFilePath = resolveSafePath(runDir, targetFilename);
      const testFilePath = resolveSafePath(runDir, testFilename);

      const stepWriteStart = Date.now();
      await fs.writeFile(
        resolveSafePath(runDir, 'package.json'),
        JSON.stringify({ name: 'jedi-sandbox-run', private: true, type: 'module' }, null, 2),
        'utf8',
      );
      await fs.writeFile(targetFilePath, request.sourceCode, 'utf8');
      await fs.writeFile(testFilePath, request.testCode, 'utf8');
      await fs.chmod(targetFilePath, 0o444);

      const stubTools = await provisionMissingJsImports(runDir, request.sourceCode, provisionSteps);
      toolsInstalled.push(...stubTools);

      const preloadArgs: string[] = [];
      if (options.deterministicClockIso || typeof options.randomSeed === 'number') {
        const preloadPath = resolveSafePath(runDir, '_jedi_det_preload.mjs');
        await fs.writeFile(preloadPath, buildJsDeterminismPreload(options), 'utf8');
        preloadArgs.push('--import', './_jedi_det_preload.mjs');
        toolsInstalled.push('det-preload(clock+prng)');
      }

      const rlimitCfg = {
        cpuSec: options.maxCpuSec ?? Math.ceil(timeoutMs / 1000) + 2,
        fileSizeMb: options.maxFileSizeMb ?? 16,
        nofile: 128,
      };

      let runnerBinary = 'node --test --experimental-test-coverage';
      let execRes = await runProcess(
        'node',
        [...preloadArgs, '--test', '--experimental-test-coverage', '--test-reporter=tap', testFilename],
        runDir,
        env,
        timeoutMs,
        options.blockNetwork,
        rlimitCfg,
        options.enableLoopbackMock !== false,
      );

      let combined = [execRes.stdout, execRes.stderr].filter(Boolean).join('\n');
      let parsed = parseTapOutput(execRes.stdout || combined, request.scenarios);
      const coverage = parseNodeCoverageTable(combined, targetFilename, request.sourceCode);

      if (isTs && parsed.length === 0 && /ERR_UNSUPPORTED_TYPESCRIPT_SYNTAX|SyntaxError/i.test(combined)) {
        const localTsx = path.resolve(process.cwd(), 'node_modules/.bin/tsx');
        runnerBinary = 'tsx --test';
        execRes = await runProcess(
          localTsx,
          [...preloadArgs, '--test', '--test-reporter=tap', testFilename],
          runDir,
          env,
          timeoutMs,
          options.blockNetwork,
          rlimitCfg,
          options.enableLoopbackMock !== false,
        );
        combined = [execRes.stdout, execRes.stderr].filter(Boolean).join('\n');
        parsed = parseTapOutput(execRes.stdout || combined, request.scenarios);
        toolsInstalled.push('tsx', 'node:test', 'node:assert/strict');
      } else {
        toolsInstalled.push('node:test', 'node:assert/strict', 'v8-coverage');
      }
      {
        const nsLabel = namespaceConfinementLabel(execRes.namespaces);
        if (nsLabel) toolsInstalled.push(nsLabel);
      }
      if (shimPath) toolsInstalled.push('LD_PRELOAD libjedi_det');

      provisionSteps.push({
        step: 'Confinement noyau Linux & source RO',
        detail: `${targetFilename} RO (0444) · Namespaces: ${execRes.namespaces.join(', ') || 'env assaini'} · Heap ${memoryLimitMb} Mo`,
        status: 'done',
        durationMs: Date.now() - stepWriteStart,
      });

      provisionSteps.push({
        step: `Collecte couverture & exécution (${runnerBinary})`,
        detail: coverage
          ? `Couverture lignes mesurée: ${coverage.linePct.toFixed(1)}% (${coverage.uncoveredLines.length} ligne(s) non atteinte(s))`
          : 'Exécution TAP terminée en environnement isolé',
        status: 'done',
        durationMs: Date.now() - totalStart,
      });

      if (execRes.timedOut) {
        parsed.push({
          id: 'SC-TIMEOUT',
          title: 'Délai maximal dépassé dans le sandbox (boucle infinie ou blocage)',
          category: 'concurrency_state',
          status: 'timeout',
          durationMs: timeoutMs,
          stdout: execRes.stdout.slice(-1000),
          stderr: `Exécution interrompue après ${timeoutMs} ms`,
          errorMessage: `Délai d'exécution dépassé (${timeoutMs} ms) — probable boucle infinie ou récursion non bornée.`,
          iterations: 1,
        });
      } else if (parsed.length === 0 && execRes.exitCode === 0) {
        parsed = [
          {
            id: 'SC-EMPTY',
            title: 'Aucun test détecté dans la sortie du sandbox',
            category: 'malformed',
            status: 'error',
            durationMs: Date.now() - totalStart,
            stdout: execRes.stdout.slice(0, 2000),
            stderr: execRes.stderr.slice(0, 2000),
            errorMessage: 'Le harnais s’est terminé avec code 0 sans exécuter de test vérifiable.',
            iterations: 0,
          },
        ];
      } else if (parsed.length === 0 && execRes.exitCode !== 0) {
        parsed = [
          {
            id: 'SC-RUNTIME',
            title: 'Erreur de compilation ou d’exécution du module',
            category: 'malformed',
            status: 'error',
            durationMs: Date.now() - totalStart,
            stdout: execRes.stdout,
            stderr: execRes.stderr,
            errorMessage: execRes.stderr.split('\n')[0] || 'Erreur runtime dans le sandbox',
            stackTrace: execRes.stderr,
            iterations: 1,
          },
        ];
      }

      return {
        toolsInstalled,
        provisionSteps,
        isolation: {
          sandboxId,
          readOnlySource: true,
          envSanitized: true,
          ...resolveNetMeta(execRes.namespaces),
          loopbackEnabled: execRes.loopbackEnabled,
          mockHttpUrl: execRes.mockHttpUrl,
          mockTcpPort: execRes.mockTcpPort,
          networkMockHits: execRes.networkMockHits,
          namespaces: execRes.namespaces,
          rlimitsApplied: execRes.rlimitsApplied,
          isolationRing: options.isolationRing ?? 0,
          sanitizersActive: [],
          deterministicClockIso: options.deterministicClockIso,
          randomSeed: options.randomSeed,
          memoryLimitMb,
          timeoutMs,
          runnerBinary,
        },
        coverage,
        results: parsed,
        rawOutput: combined,
        exitCode: execRes.exitCode,
        totalDurationMs: Date.now() - totalStart,
      };
    }

    if (request.language === 'python') {
      const stepWriteStart = Date.now();
      const targetPyPath = resolveSafePath(runDir, 'target_module.py');
      await fs.writeFile(targetPyPath, request.sourceCode, 'utf8');
      await fs.writeFile(resolveSafePath(runDir, 'test_target.py'), request.testCode, 'utf8');
      await fs.chmod(targetPyPath, 0o444);

      const pyRunnerScript = `import ast, contextlib, io, json, os, random, sys, time, unittest

target_abs = os.path.abspath('target_module.py')
with open(target_abs, 'r', encoding='utf-8') as f:
    src_text = f.read()

fake_epoch = os.environ.get('JEDI_FAKETIME_EPOCH')
if fake_epoch:
    try:
        fixed_ts = float(fake_epoch)
        time.time = lambda: fixed_ts
    except Exception:
        pass

rand_seed = os.environ.get('JEDI_RANDOM_SEED')
if rand_seed:
    try:
        random.seed(int(rand_seed))
    except Exception:
        pass

exec_lines = set()
try:
    tree = ast.parse(src_text)
    for node in ast.walk(tree):
        if isinstance(node, ast.stmt) and hasattr(node, 'lineno'):
            exec_lines.add(node.lineno)
except Exception:
    pass

hit_lines = set()
def tracer(frame, event, arg):
    if event == 'line' and os.path.abspath(frame.f_code.co_filename) == target_abs:
        hit_lines.add(frame.f_lineno)
    return tracer

loader = unittest.TestLoader()
suite = loader.discover('.', pattern='test_target.py')

def iter_tests(s):
    for item in s:
        if isinstance(item, unittest.TestSuite):
            yield from iter_tests(item)
        else:
            yield item

sys.settrace(tracer)
for test_case in iter_tests(suite):
    buf = io.StringIO()
    res = unittest.TestResult()
    start = time.perf_counter()
    with contextlib.redirect_stdout(buf):
        test_case.run(res)
    elapsed_ms = round((time.perf_counter() - start) * 1000, 2)
    status = "passed"
    err_msg = None
    stack = None
    if res.failures:
        status = "failed"
        stack = res.failures[0][1]
        err_msg = stack.strip().splitlines()[-1] if stack.strip() else "AssertionError"
    elif res.errors:
        status = "error"
        stack = res.errors[0][1]
        err_msg = stack.strip().splitlines()[-1] if stack.strip() else "RuntimeError"
    print("__SONDELAB_RESULT__:" + json.dumps({
        "name": test_case._testMethodName,
        "status": status,
        "durationMs": elapsed_ms,
        "errorMessage": err_msg,
        "stackTrace": stack,
        "stdout": buf.getvalue()
    }), flush=True)
sys.settrace(None)

if exec_lines:
    covered = sorted(exec_lines & hit_lines)
    uncovered = sorted(exec_lines - hit_lines)
    pct = round((len(covered) / len(exec_lines)) * 100, 2)
else:
    covered = sorted(hit_lines)
    uncovered = []
    pct = 100.0 if covered else 0.0

print("__SONDELAB_COVERAGE__:" + json.dumps({
    "coveredLines": covered,
    "uncoveredLines": uncovered,
    "linePct": pct
}), flush=True)
`;
      await fs.writeFile(resolveSafePath(runDir, '_sondelab_py_runner.py'), pyRunnerScript, 'utf8');
      const execRes = await runProcess(
        'python3',
        ['_sondelab_py_runner.py'],
        runDir,
        env,
        timeoutMs,
        options.blockNetwork,
        {
          cpuSec: options.maxCpuSec ?? Math.ceil(timeoutMs / 1000) + 2,
          fileSizeMb: options.maxFileSizeMb ?? 16,
          nofile: 128,
        },
        options.enableLoopbackMock !== false,
      );
      toolsInstalled.push('python3', 'unittest (isolé)', 'sys.settrace + AST coverage');
      {
        const nsLabel = namespaceConfinementLabel(execRes.namespaces);
        if (nsLabel) toolsInstalled.push(nsLabel);
      }
      if (shimPath) toolsInstalled.push('LD_PRELOAD libjedi_det');

      provisionSteps.push({
        step: 'Confinement noyau Python & traceur AST',
        detail: `target_module.py RO (0444) · Namespaces: ${execRes.namespaces.join(', ') || 'env assaini'} · ${execRes.rlimitsApplied.join(', ')}`,
        status: 'done',
        durationMs: Date.now() - stepWriteStart,
      });

      const combined = [execRes.stdout, execRes.stderr].filter(Boolean).join('\n');
      const totalLines = request.sourceCode.split(/\r?\n/).length;
      let { results, coverage } = parsePythonResultsAndCoverage(execRes.stdout, request.scenarios, totalLines);

      if (execRes.timedOut) {
        results.push({
          id: 'SC-TIMEOUT',
          title: 'Délai maximal dépassé dans le sandbox Python',
          category: 'concurrency_state',
          status: 'timeout',
          durationMs: timeoutMs,
          stdout: execRes.stdout.slice(-1000),
          stderr: `Exécution interrompue après ${timeoutMs} ms`,
          errorMessage: `Délai d'exécution dépassé (${timeoutMs} ms).`,
          iterations: 1,
        });
      } else if (results.length === 0 && execRes.exitCode === 0) {
        results = [
          {
            id: 'SC-EMPTY',
            title: 'Aucun test détecté dans la sortie Python',
            category: 'malformed',
            status: 'error',
            durationMs: Date.now() - totalStart,
            stdout: execRes.stdout.slice(0, 2000),
            stderr: execRes.stderr.slice(0, 2000),
            errorMessage: 'Le harnais Python s’est terminé avec code 0 sans exécuter de test vérifiable.',
            iterations: 0,
          },
        ];
      } else if (results.length === 0 && execRes.exitCode !== 0) {
        results = [
          {
            id: 'SC-PY-LOAD',
            title: 'Erreur de syntaxe ou d’import Python',
            category: 'malformed',
            status: 'error',
            durationMs: Date.now() - totalStart,
            stdout: execRes.stdout,
            stderr: execRes.stderr,
            errorMessage: execRes.stderr.trim().split('\n').pop() || 'Erreur Python',
            stackTrace: execRes.stderr,
            iterations: 1,
          },
        ];
      }

      return {
        toolsInstalled,
        provisionSteps,
        isolation: {
          sandboxId,
          readOnlySource: true,
          envSanitized: true,
          ...resolveNetMeta(execRes.namespaces),
          loopbackEnabled: execRes.loopbackEnabled,
          mockHttpUrl: execRes.mockHttpUrl,
          mockTcpPort: execRes.mockTcpPort,
          networkMockHits: execRes.networkMockHits,
          namespaces: execRes.namespaces,
          rlimitsApplied: execRes.rlimitsApplied,
          isolationRing: options.isolationRing ?? 0,
          sanitizersActive: [],
          deterministicClockIso: options.deterministicClockIso,
          randomSeed: options.randomSeed,
          memoryLimitMb,
          timeoutMs,
          runnerBinary: 'python3 unittest + sys.settrace',
        },
        coverage,
        results,
        rawOutput: combined,
        exitCode: execRes.exitCode,
        totalDurationMs: Date.now() - totalStart,
      };
    }

    if (request.language === 'binary') {
      if (!request.binaryPath && (!request.binaryBuffer || request.binaryBuffer.length === 0)) {
        throw new Error('Aucun binaire fourni pour le mode Binaire.');
      }

      const stepWriteStart = Date.now();
      const binFilePath = resolveSafePath(runDir, 'target_binary.so');
      let mountedSizeBytes = 0;
      if (request.binaryPath) {
        const stat = await fs.stat(request.binaryPath);
        mountedSizeBytes = stat.size;
        await fs.copyFile(request.binaryPath, binFilePath);
        await fs.chmod(binFilePath, 0o444);
      } else {
        mountedSizeBytes = request.binaryBuffer!.length;
        await fs.writeFile(binFilePath, request.binaryBuffer!);
        await fs.chmod(binFilePath, 0o444);
      }

      // Sniff binary magic bytes so non-ELF targets (WASM, PE, Mach-O, APK, RAW) get honest, format-specific execution
      const hdrFh = await fs.open(binFilePath, 'r');
      const magicBuf = Buffer.alloc(Math.min(64, mountedSizeBytes));
      try {
        await hdrFh.read(magicBuf, 0, magicBuf.length, 0);
      } finally {
        await hdrFh.close();
      }

      const isElf =
        magicBuf.length >= 4 &&
        magicBuf[0] === 0x7f &&
        magicBuf[1] === 0x45 &&
        magicBuf[2] === 0x4c &&
        magicBuf[3] === 0x46;
      const isWasm =
        magicBuf.length >= 4 &&
        magicBuf[0] === 0x00 &&
        magicBuf[1] === 0x61 &&
        magicBuf[2] === 0x73 &&
        magicBuf[3] === 0x6d;
      const isPe = magicBuf.length >= 2 && magicBuf[0] === 0x4d && magicBuf[1] === 0x5a;
      const isMachO =
        magicBuf.length >= 4 &&
        ((magicBuf[0] === 0xcf && magicBuf[1] === 0xfa && magicBuf[2] === 0xed && magicBuf[3] === 0xfe) ||
          (magicBuf[0] === 0xce && magicBuf[1] === 0xfa && magicBuf[2] === 0xed && magicBuf[3] === 0xfe) ||
          (magicBuf[0] === 0xca && magicBuf[1] === 0xfe && magicBuf[2] === 0xba && magicBuf[3] === 0xbe));
      const isZipApk =
        magicBuf.length >= 4 &&
        magicBuf[0] === 0x50 &&
        magicBuf[1] === 0x4b &&
        magicBuf[2] === 0x03 &&
        magicBuf[3] === 0x04;

      provisionSteps.push({
        step: 'Montage binaire complet RO (chmod 0444)',
        detail: `${request.binaryFileName || 'target_binary.so'} (${mountedSizeBytes} o) monté entier sans extraction isolée${request.binaryPath ? ' (streaming disque)' : ''}`,
        status: 'done',
        durationMs: Date.now() - stepWriteStart,
      });

      // 1) Real native WebAssembly execution inside Node V8 sandbox
      if (isWasm) {
        const wasmDriverPath = resolveSafePath(runDir, '_jedi_wasm_probe.mjs');
        const wasmRunnerScript = `import fs from 'node:fs';
const bytes = fs.readFileSync('target_binary.so');
const imports = { env: new Proxy({}, { get: () => () => 0 }), wasi_snapshot_preview1: new Proxy({}, { get: () => () => 0 }) };
try {
  const mod = new WebAssembly.Module(bytes);
  const inst = new WebAssembly.Instance(mod, imports);
  const exportsList = Object.entries(inst.exports).filter(([, v]) => typeof v === 'function');
  console.log('ok 1 - [SC-01] Module WebAssembly instancié (' + exportsList.length + ' export(s) fonctionnel(s))');
  let idx = 2;
  for (const [name, fn] of exportsList.slice(0, 6)) {
    const arity = fn.length;
    const probeSets = [
      Array(arity).fill(0),
      Array(arity).fill(-1),
      Array(arity).fill(2147483647),
      Array(arity).fill(-2147483648),
    ];
    let trapped = null;
    for (const args of probeSets) {
      try {
        fn(...args);
      } catch (e) {
        trapped = { args, err: e?.message || String(e) };
        break;
      }
    }
    if (trapped) {
      console.log('not ok ' + idx + ' - [SC-0' + idx + '] Trap WebAssembly sur ' + name + ' : ' + trapped.err);
    } else {
      console.log('ok ' + idx + ' - [SC-0' + idx + '] Export WASM ' + name + ' stable sur bornes int32');
    }
    idx++;
  }
} catch (err) {
  console.log('not ok 1 - [SC-01] Instanciation WebAssembly échouée : ' + (err?.message || String(err)));
}
`;
        await fs.writeFile(wasmDriverPath, wasmRunnerScript, 'utf8');
        const execRes = await runProcess(
          'node',
          ['_jedi_wasm_probe.mjs'],
          runDir,
          env,
          timeoutMs,
          options.blockNetwork,
          { cpuSec: 6, fileSizeMb: 16, nofile: 128 },
          options.enableLoopbackMock !== false,
        );
        toolsInstalled.push('Node WebAssembly VM');
        {
          const nsLabel = namespaceConfinementLabel(execRes.namespaces);
          if (nsLabel) toolsInstalled.push(nsLabel);
        }
        const combined = [execRes.stdout, execRes.stderr].filter(Boolean).join('\n');
        const parsed = parseTapOutput(execRes.stdout || combined, request.scenarios);
        if (execRes.timedOut) {
          parsed.push({
            id: 'SC-TIMEOUT',
            title: 'Délai maximal dépassé dans le sandbox WebAssembly',
            category: 'concurrency_state',
            status: 'timeout',
            durationMs: timeoutMs,
            stdout: execRes.stdout.slice(-1000),
            stderr: `Exécution interrompue après ${timeoutMs} ms`,
            errorMessage: `Délai d'exécution dépassé (${timeoutMs} ms).`,
            iterations: 1,
          });
        } else if (parsed.length === 0 && execRes.exitCode === 0) {
          parsed.push({
            id: 'SC-EMPTY',
            title: 'Aucun test WASM détecté dans la sortie',
            category: 'malformed',
            status: 'error',
            durationMs: Date.now() - totalStart,
            stdout: execRes.stdout.slice(0, 2000),
            stderr: execRes.stderr.slice(0, 2000),
            errorMessage: 'Exécution WASM terminée avec code 0 sans résultat vérifiable.',
            iterations: 0,
          });
        }
        return {
          toolsInstalled,
          provisionSteps: [
            ...provisionSteps,
            {
              step: 'Exécution WebAssembly confinée (Node V8 WASM)',
              detail: `${parsed.length} sonde(s) WASM exécutée(s) · Namespaces: ${execRes.namespaces.join(', ') || 'env assaini'}`,
              status: 'done',
              durationMs: Date.now() - totalStart,
            },
          ],
          isolation: {
            sandboxId,
            readOnlySource: true,
            envSanitized: true,
            networkIsolated: execRes.namespaces.includes('CLONE_NEWNET'),
            loopbackEnabled: execRes.loopbackEnabled,
            mockHttpUrl: execRes.mockHttpUrl,
            mockTcpPort: execRes.mockTcpPort,
            networkMockHits: execRes.networkMockHits,
            namespaces: execRes.namespaces,
            rlimitsApplied: execRes.rlimitsApplied,
            isolationRing: options.isolationRing ?? 0,
            sanitizersActive: ['WebAssembly Trap Guard'],
            deterministicClockIso: options.deterministicClockIso,
            randomSeed: options.randomSeed,
            memoryLimitMb,
            timeoutMs,
            runnerBinary: 'node WebAssembly VM',
          },
          results: parsed,
          rawOutput: combined,
          exitCode: execRes.exitCode,
          totalDurationMs: Date.now() - totalStart,
        };
      }

      // 2) Check ELF host architecture compatibility or execute/inspect non-Linux formats cleanly
      let nonExecutableReason: string | null = null;
      let matchingQemuBin: string | null = null;
      let elfMachineLabel = '';

      if (isElf) {
        const elfHdr = await runProcess('readelf', ['-h', 'target_binary.so'], runDir, env, 3000, false);
        const machineLine = elfHdr.stdout.match(/Machine:\s*(.+)/i)?.[1] || '';
        elfMachineLabel = machineLine.trim();
        const hostArch = process.arch; // e.g. 'x64'
        const isHostCompatibleElf =
          (hostArch === 'x64' && /x86-64|80386|386/i.test(machineLine)) ||
          (hostArch === 'arm64' && /aarch64|arm/i.test(machineLine));
        if (machineLine && !isHostCompatibleElf) {
          const qemuCandidates = /aarch64|arm64/i.test(machineLine)
            ? ['qemu-aarch64-static', 'qemu-aarch64']
            : /\barm\b/i.test(machineLine)
              ? ['qemu-arm-static', 'qemu-arm']
              : /risc-?v/i.test(machineLine)
                ? ['qemu-riscv64-static', 'qemu-riscv64']
                : /mips/i.test(machineLine)
                  ? ['qemu-mipsel-static', 'qemu-mipsel', 'qemu-mips-static', 'qemu-mips']
                  : /powerpc|ppc/i.test(machineLine)
                    ? ['qemu-ppc64le-static', 'qemu-ppc64le', 'qemu-ppc']
                    : [];
          matchingQemuBin = qemuCandidates.length > 0 ? await findAvailableHostBinary(qemuCandidates) : null;
          if (!matchingQemuBin) {
            const expectedQemu = qemuCandidates[0] || 'qemu-user';
            nonExecutableReason = `ELF multi-architecture (${elfMachineLabel}) incompatible avec l'hôte ${hostArch} : binaire ${expectedQemu} absent sur cet hôte.`;
          }
        }
      } else if (isPe) {
        // Run real bounded x86/x64 PE CPU emulation + static PE structure inspection in sandbox
        const probeRes = await runProcess('file', ['-b', 'target_binary.so'], runDir, env, 4000, options.blockNetwork);
        const readCap = Math.min(mountedSizeBytes, 16 * 1024 * 1024);
        const peSlice = Buffer.alloc(readCap);
        const fh = await fs.open(binFilePath, 'r');
        try {
          await fh.read(peSlice, 0, readCap, 0);
        } finally {
          await fh.close();
        }
        const peBytes = new Uint8Array(peSlice.buffer, peSlice.byteOffset, peSlice.byteLength);
        const emuRes = emulatePeImageInSandbox(peBytes, { maxSteps: 60_000 });
        const peProject = analyzePeBinaryComplete(peBytes, request.binaryFileName || 'target.exe').project;
        const peMeta = peProject.carteMeta?.peDetails;
        const obfuscation = peProject.carteMeta?.obfuscationSignals ?? [];

        const detailLines = [
          `Format détecté : ${probeRes.stdout.trim() || 'Windows PE'}`,
          peMeta
            ? `PE${peMeta.isPe64 ? '32+ (x64)' : '32 (x86)'} · Entry RVA ${peMeta.entryPointRva} · ${peMeta.sections.length} section(s) · ${peMeta.importDlls.length} DLL(s) importée(s)`
            : 'En-tête PE analysé',
          emuRes
            ? `Émulation CPU x86/x64 bornée : ${emuRes.stepsExecuted} instruction(s) exécutée(s), arrêt=${emuRes.stopReason}, ${emuRes.totalWrittenBytes} octet(s) écrits en RAM virtuelle${emuRes.oepVa ? `, OEP détecté à 0x${emuRes.oepVa.toString(16)}` : ''}`
            : 'Émulation CPU : entrée hors x86/x64 ou image tronquée.',
          emuRes && emuRes.resolvedApis.length > 0
            ? `API Win32 résolues : ${emuRes.resolvedApis
                .slice(0, 10)
                .map((a) => `${a.dll}!${a.apiName} (${a.algorithm})`)
                .join(', ')}`
            : 'Aucun appel IAT intercepté dans la fenêtre bornée.',
          obfuscation.length > 0
            ? `Signaux d’obfuscation/packer : ${obfuscation.map((o) => o.category).join(' ; ')}`
            : 'Aucun signal d’obfuscation critique sur les sections.',
          '[LIMITATION] Exécution Win32 native impossible (Wine/noyau Windows absent) ; émulateur CPU borné (non équivalent QEMU/Unicorn complet).',
        ];

        toolsInstalled.push('file', 'peAnalyzer', 'cpuEmulator x86/x64 (borné 60k insns)');
        provisionSteps.push({
          step: 'Inspection PE + émulation CPU x86/x64 bornée (Win32 absent)',
          detail: `${emuRes?.stepsExecuted ?? 0} instructions émulées · ${peMeta?.importDlls.length ?? 0} DLL(s)`,
          status: 'done',
          durationMs: Date.now() - totalStart,
        });

        return {
          toolsInstalled,
          provisionSteps,
          isolation: {
            sandboxId,
            readOnlySource: true,
            envSanitized: true,
            ...resolveNetMeta(probeRes.namespaces),
            namespaces: probeRes.namespaces,
            sanitizersActive: ['Émulateur CPU x86/x64 borné'],
            memoryLimitMb,
            timeoutMs,
            runnerBinary: 'peAnalyzer + cpuEmulator borné (sans noyau Win32)',
          },
          results: [
            {
              id: 'SC-PE-EMU',
              title: 'Inspection PE & émulation CPU bornée (noyau Win32 absent)',
              category: 'nominal',
              status: 'passed',
              durationMs: Date.now() - totalStart,
              stdout: detailLines.join('\n'),
              stderr: '',
              iterations: emuRes?.stepsExecuted ?? 1,
            },
          ],
          rawOutput: detailLines.join('\n'),
          exitCode: 0,
          totalDurationMs: Date.now() - totalStart,
        };
      } else if (isZipApk) {
        const probeRes = await runProcess('file', ['-b', 'target_binary.so'], runDir, env, 4000, options.blockNetwork);
        const readCap = Math.min(mountedSizeBytes, 16 * 1024 * 1024);
        const zipBuf = Buffer.alloc(readCap);
        const fh = await fs.open(binFilePath, 'r');
        try {
          await fh.read(zipBuf, 0, readCap, 0);
        } finally {
          await fh.close();
        }
        const zipMeta = inspectZipCentralDirectory(zipBuf);
        const archiveLines = [
          `Format détecté : ${probeRes.stdout.trim() || 'Archive ZIP/JAR/APK'}`,
          `Entrées ZIP inspectées : ${zipMeta.entries.length} · AndroidManifest=${zipMeta.hasAndroidManifest ? 'oui' : 'non'} · DEX=${zipMeta.dexFiles.join(', ') || 'aucun'} · ABIs natifs=${zipMeta.nativeAbis.join(', ') || 'aucun'}`,
          zipMeta.manifestPreview ? `MANIFEST.MF :\n${zipMeta.manifestPreview}` : '',
          '[LIMITATION] Runtime Dalvik/ART/JVM complet absent du sandbox Linux : exécution applicative Android/Java non effectuée.',
        ].filter(Boolean);

        toolsInstalled.push('file', 'ZIP Central Directory Inspector');
        provisionSteps.push({
          step: 'Inspection archive APK/JAR (Dalvik/JVM absent)',
          detail: `${zipMeta.entries.length} entrée(s) · ${zipMeta.dexFiles.length} DEX · ${zipMeta.nativeAbis.length} ABI natif(s)`,
          status: 'done',
          durationMs: Date.now() - totalStart,
        });

        return {
          toolsInstalled,
          provisionSteps,
          isolation: {
            sandboxId,
            readOnlySource: true,
            envSanitized: true,
            ...resolveNetMeta(probeRes.namespaces),
            namespaces: probeRes.namespaces,
            sanitizersActive: [],
            memoryLimitMb,
            timeoutMs,
            runnerBinary: 'Inspection ZIP/APK/JAR statique (sans runtime JVM/ART)',
          },
          results: [
            {
              id: 'SC-ARCHIVE-INSPECT',
              title: 'Inspection ZIP/APK/JAR RO (runtime Dalvik/ART/JVM absent)',
              category: 'nominal',
              status: 'passed',
              durationMs: Date.now() - totalStart,
              stdout: archiveLines.join('\n'),
              stderr: '',
              iterations: 1,
            },
          ],
          rawOutput: archiveLines.join('\n'),
          exitCode: 0,
          totalDurationMs: Date.now() - totalStart,
        };
      } else if (isMachO) {
        const probeRes = await runProcess('file', ['-b', 'target_binary.so'], runDir, env, 4000, options.blockNetwork);
        const readCap = Math.min(mountedSizeBytes, 2 * 1024 * 1024);
        const machoBuf = Buffer.alloc(readCap);
        const fh = await fs.open(binFilePath, 'r');
        try {
          await fh.read(machoBuf, 0, readCap, 0);
        } finally {
          await fh.close();
        }
        const machoMeta = inspectMachOBuffer(machoBuf);
        const machoLines = [
          `Format détecté : ${probeRes.stdout.trim() || 'Mach-O'}`,
          `Architecture : ${machoMeta.arch} · Type : ${machoMeta.fileType}`,
          machoMeta.dylibs.length > 0 ? `Bibliothèques liées : ${machoMeta.dylibs.join(', ')}` : 'Aucune référence LC_LOAD_DYLIB détectée.',
          '[LIMITATION] Noyau Darwin/XNU absent de cet hôte Linux : exécution dynamique Mach-O impossible.',
        ];
        toolsInstalled.push('file', 'Mach-O Header Inspector');
        provisionSteps.push({
          step: 'Inspection Mach-O RO (noyau Darwin/XNU absent)',
          detail: `${machoMeta.arch} (${machoMeta.fileType}) · ${machoMeta.dylibs.length} dylib(s)`,
          status: 'done',
          durationMs: Date.now() - totalStart,
        });
        return {
          toolsInstalled,
          provisionSteps,
          isolation: {
            sandboxId,
            readOnlySource: true,
            envSanitized: true,
            ...resolveNetMeta(probeRes.namespaces),
            namespaces: probeRes.namespaces,
            sanitizersActive: [],
            memoryLimitMb,
            timeoutMs,
            runnerBinary: 'Inspection Mach-O statique (sans noyau Darwin/XNU)',
          },
          results: [
            {
              id: 'SC-MACHO-INSPECT',
              title: 'Inspection en-tête Mach-O RO (noyau Darwin/XNU absent)',
              category: 'nominal',
              status: 'passed',
              durationMs: Date.now() - totalStart,
              stdout: machoLines.join('\n'),
              stderr: '',
              iterations: 1,
            },
          ],
          rawOutput: machoLines.join('\n'),
          exitCode: 0,
          totalDurationMs: Date.now() - totalStart,
        };
      } else {
        nonExecutableReason = 'Format binaire brut/inconnu non chargeable nativement via dlopen().';
      }

      if (isElf && matchingQemuBin) {
        const execQemu = await runProcess(
          matchingQemuBin,
          ['./target_binary.so'],
          runDir,
          env,
          Math.min(timeoutMs, 6000),
          options.blockNetwork,
          undefined,
          options.enableLoopbackMock !== false,
        );
        toolsInstalled.push(matchingQemuBin, 'ELF multi-arch RO');
        provisionSteps.push({
          step: `Exécution ELF multi-arch via ${matchingQemuBin}`,
          detail: `Architecture ${elfMachineLabel} · code sortie=${execQemu.exitCode}`,
          status: execQemu.exitCode === 0 ? 'done' : 'failed',
          durationMs: Date.now() - totalStart,
        });
        const combinedQemu = [execQemu.stdout, execQemu.stderr].filter(Boolean).join('\n');
        return {
          toolsInstalled,
          provisionSteps,
          isolation: {
            sandboxId,
            readOnlySource: true,
            envSanitized: true,
            ...resolveNetMeta(execQemu.namespaces),
            loopbackEnabled: execQemu.loopbackEnabled,
            namespaces: execQemu.namespaces,
            sanitizersActive: ['QEMU user-mode'],
            memoryLimitMb,
            timeoutMs,
            runnerBinary: matchingQemuBin,
          },
          results: [
            execQemu.timedOut
              ? {
                  id: 'SC-TIMEOUT',
                  title: `Délai maximal dépassé (QEMU ${elfMachineLabel})`,
                  category: 'concurrency_state',
                  status: 'timeout',
                  durationMs: Math.min(timeoutMs, 6000),
                  stdout: execQemu.stdout.slice(-1000),
                  stderr: `Exécution QEMU interrompue après ${Math.min(timeoutMs, 6000)} ms`,
                  errorMessage: `Délai d'exécution QEMU dépassé (${Math.min(timeoutMs, 6000)} ms).`,
                  iterations: 1,
                }
              : {
                  id: 'SC-QEMU-EXEC',
                  title: `Exécution ELF ${elfMachineLabel} via ${matchingQemuBin}`,
                  category: 'nominal',
                  status: execQemu.exitCode === 0 ? 'passed' : 'failed',
                  durationMs: Date.now() - totalStart,
                  stdout: execQemu.stdout.slice(0, 3000),
                  stderr: execQemu.stderr.slice(0, 1500),
                  errorMessage: execQemu.exitCode === 0 ? undefined : execQemu.stderr.split('\n')[0] || 'Erreur QEMU',
                  iterations: 1,
            },
          ],
          rawOutput: combinedQemu,
          exitCode: execQemu.exitCode,
          totalDurationMs: Date.now() - totalStart,
        };
      }

      if (nonExecutableReason) {
        const probeRes = await runProcess(
          'file',
          ['-b', 'target_binary.so'],
          runDir,
          env,
          4000,
          options.blockNetwork,
        );
        toolsInstalled.push('file', 'inspection statique RO');
        provisionSteps.push({
          step: 'Exécution native impossible sur cet hôte',
          detail: nonExecutableReason,
          status: 'skipped',
          durationMs: Date.now() - totalStart,
        });
        return {
          toolsInstalled,
          provisionSteps,
          isolation: {
            sandboxId,
            readOnlySource: true,
            envSanitized: true,
            ...resolveNetMeta(probeRes.namespaces),
            namespaces: probeRes.namespaces,
            sanitizersActive: [],
            memoryLimitMb,
            timeoutMs,
            runnerBinary: `Inspection statique uniquement (${nonExecutableReason})`,
          },
          results: [
            {
              id: 'SC-STATIC-ONLY',
              title: 'Inspection statique RO (exécution native indisponible)',
              category: 'nominal',
              status: 'passed',
              durationMs: Date.now() - totalStart,
              stdout: `Format détecté : ${probeRes.stdout.trim() || 'binaire'}\nNote : ${nonExecutableReason}`,
              stderr: '',
              iterations: 1,
            },
          ],
          rawOutput: `${probeRes.stdout.trim()}\n[LIMITATION] ${nonExecutableReason}`,
          exitCode: 0,
          totalDurationMs: Date.now() - totalStart,
        };
      }

      await fs.writeFile(resolveSafePath(runDir, 'test_target.c'), request.testCode, 'utf8');

      const compileStart = Date.now();
      const sanFlags = options.enableSanitizers !== false ? ['-fsanitize=address,undefined'] : [];
      let compileRes = await runProcess(
        'gcc',
        ['-Wall', '-Wextra', '-g', ...sanFlags, 'test_target.c', '-o', 'test_bin', '-ldl', '-lm'],
        runDir,
        env,
        timeoutMs,
        false,
      );
      let sanitizersActive = options.enableSanitizers !== false ? ['ASan', 'UBSan'] : [];
      let compilerFlags = `gcc -Wall -g ${sanFlags.join(' ')} -ldl`.trim();

      if (compileRes.exitCode !== 0 && sanFlags.length > 0) {
        compileRes = await runProcess(
          'gcc',
          ['-Wall', '-Wextra', '-g', '-fsanitize=undefined', 'test_target.c', '-o', 'test_bin', '-ldl', '-lm'],
          runDir,
          env,
          timeoutMs,
          false,
        );
        sanitizersActive = ['UBSan'];
        compilerFlags = 'gcc -Wall -g -fsanitize=undefined -ldl';

        if (compileRes.exitCode !== 0 && /asan|ubsan|sanitizer|cannot find|peut pas trouver|libasan|libubsan/i.test(compileRes.stderr)) {
          compileRes = await runProcess(
            'gcc',
            ['-Wall', '-Wextra', '-g', 'test_target.c', '-o', 'test_bin', '-ldl', '-lm'],
            runDir,
            env,
            timeoutMs,
            false,
          );
          sanitizersActive = [];
          compilerFlags = 'gcc -Wall -g -ldl';
        }
      }

      if (compileRes.exitCode !== 0) {
        return {
          toolsInstalled: ['gcc', 'dlopen(RO)', ...sanitizersActive],
          provisionSteps: [
            ...provisionSteps,
            {
              step: 'Compilation harnais dlopen + Sanitizers',
              detail: 'Erreur de compilation du harnais C',
              status: 'failed',
              durationMs: Date.now() - compileStart,
            },
          ],
          isolation: {
            sandboxId,
            readOnlySource: true,
            envSanitized: true,
            networkIsolated: false,
            namespaces: [],
            sanitizersActive,
            memoryLimitMb,
            timeoutMs,
            runnerBinary: compilerFlags,
          },
          results: [
            {
              id: 'SC-COMPILE',
              title: 'Échec de compilation du harnais binaire C',
              category: 'malformed',
              status: 'error',
              durationMs: Date.now() - totalStart,
              stdout: compileRes.stdout,
              stderr: compileRes.stderr,
              errorMessage: compileRes.stderr.split('\n')[0] || 'Erreur gcc',
              stackTrace: compileRes.stderr,
              iterations: 1,
            },
          ],
          rawOutput: [compileRes.stdout, compileRes.stderr].filter(Boolean).join('\n'),
          exitCode: compileRes.exitCode,
          totalDurationMs: Date.now() - totalStart,
        };
      }

      const execRes = await runProcess(
        './test_bin',
        [],
        runDir,
        env,
        timeoutMs,
        options.blockNetwork,
        undefined,
        options.enableLoopbackMock !== false,
      );
      toolsInstalled.push('dlopen(ELF RO 0444)', ...sanitizersActive);
      {
        const nsLabel = namespaceConfinementLabel(execRes.namespaces);
        if (nsLabel) toolsInstalled.push(nsLabel);
      }

      provisionSteps.push({
        step: 'Exécution binaire confinée (dlopen + ASan/UBSan)',
        detail: `Namespaces: ${execRes.namespaces.join(', ') || 'env assaini'} · Sanitizers: ${sanitizersActive.join(', ') || 'aucun'}`,
        status: 'done',
        durationMs: Date.now() - compileStart,
      });

      const combined = [compileRes.stderr, execRes.stdout, execRes.stderr].filter(Boolean).join('\n');
      const parsed = parseCTestResults(combined, request.scenarios, execRes.exitCode);
      if (execRes.timedOut) {
        parsed.push({
          id: 'SC-TIMEOUT',
          title: 'Délai maximal dépassé dans le sandbox binaire (dlopen)',
          category: 'concurrency_state',
          status: 'timeout',
          durationMs: timeoutMs,
          stdout: execRes.stdout.slice(-1000),
          stderr: `Exécution interrompue après ${timeoutMs} ms`,
          errorMessage: `Délai d'exécution dépassé (${timeoutMs} ms).`,
          iterations: 1,
        });
      } else if (parsed.length === 0 && execRes.exitCode === 0) {
        parsed.push({
          id: 'SC-EMPTY',
          title: 'Aucun test binaire détecté dans la sortie',
          category: 'malformed',
          status: 'error',
          durationMs: Date.now() - totalStart,
          stdout: execRes.stdout.slice(0, 2000),
          stderr: execRes.stderr.slice(0, 2000),
          errorMessage: 'Le harnais binaire s’est terminé avec code 0 sans exécuter de test vérifiable.',
          iterations: 0,
        });
      }

      return {
        toolsInstalled,
        provisionSteps,
        isolation: {
          sandboxId,
          readOnlySource: true,
          envSanitized: true,
          networkIsolated: execRes.namespaces.includes('CLONE_NEWNET'),
          loopbackEnabled: execRes.loopbackEnabled,
          mockHttpUrl: execRes.mockHttpUrl,
          mockTcpPort: execRes.mockTcpPort,
          networkMockHits: execRes.networkMockHits,
          namespaces: execRes.namespaces,
          rlimitsApplied: execRes.rlimitsApplied,
          isolationRing: options.isolationRing ?? 0,
          sanitizersActive,
          deterministicClockIso: options.deterministicClockIso,
          randomSeed: options.randomSeed,
          memoryLimitMb,
          timeoutMs,
          runnerBinary: compilerFlags,
        },
        results: parsed,
        rawOutput: combined,
        exitCode: execRes.exitCode,
        totalDurationMs: Date.now() - totalStart,
      };
    }

    // C / C++ language sandbox with ASan + UBSan + gcov
    const isCpp = isCppSourceCode(request.sourceCode) || isCppSourceCode(request.testCode);
    const targetSrcName = isCpp ? 'target.cpp' : 'target.c';
    const testSrcName = isCpp ? 'test_target.cpp' : 'test_target.c';
    const compiler = isCpp ? 'g++' : 'gcc';
    const baseCompileFlags = isCpp
      ? ['-std=c++17', '-Wall', '-Wextra', '-g', '-fprofile-arcs', '-ftest-coverage']
      : ['-Wall', '-Wextra', '-g', '-fprofile-arcs', '-ftest-coverage'];

    const stepWriteStart = Date.now();
    const targetCPath = resolveSafePath(runDir, targetSrcName);
    await fs.writeFile(targetCPath, request.sourceCode, 'utf8');
    const normalizedTestCode = isCpp
      ? request.testCode.replace(/#include\s*"target\.c"/g, '#include "target.cpp"')
      : request.testCode;
    await fs.writeFile(resolveSafePath(runDir, testSrcName), normalizedTestCode, 'utf8');
    await fs.chmod(targetCPath, 0o444);
    provisionSteps.push({
      step: `Espace de compilation ${isCpp ? 'C++17' : 'C'} confiné`,
      detail: `Sources ${targetSrcName} (0444) et harnais ${testSrcName} préparés`,
      status: 'done',
      durationMs: Date.now() - stepWriteStart,
    });

    const compileStart = Date.now();
    const sanFlags = options.enableSanitizers !== false ? ['-fsanitize=address,undefined'] : [];
    let sanitizersActive = options.enableSanitizers !== false ? ['ASan', 'UBSan'] : [];
    let compileRes = await runProcess(
      compiler,
      [...baseCompileFlags, ...sanFlags, testSrcName, '-o', 'test_bin', '-lm'],
      runDir,
      env,
      timeoutMs,
      false,
    );
    let compilerFlags = `${compiler} ${baseCompileFlags.join(' ')} ${sanFlags.join(' ')}`.trim();

    if (compileRes.exitCode !== 0 && /asan|ubsan|sanitizer|cannot find|peut pas trouver|libasan|libubsan/i.test(compileRes.stderr)) {
      compileRes = await runProcess(
        compiler,
        [...baseCompileFlags, '-fsanitize=undefined', testSrcName, '-o', 'test_bin', '-lm'],
        runDir,
        env,
        timeoutMs,
        false,
      );
      sanitizersActive = ['UBSan'];
      compilerFlags = `${compiler} ${baseCompileFlags.join(' ')} -fsanitize=undefined`;

      if (compileRes.exitCode !== 0 && /ubsan|sanitizer|cannot find|peut pas trouver|libasan|libubsan/i.test(compileRes.stderr)) {
        compileRes = await runProcess(
          compiler,
          [...baseCompileFlags, testSrcName, '-o', 'test_bin', '-lm'],
          runDir,
          env,
          timeoutMs,
          false,
        );
        sanitizersActive = [];
        compilerFlags = `${compiler} ${baseCompileFlags.join(' ')}`;
      }
    }

    toolsInstalled.push(compilerFlags, 'gcov', isCpp ? 'harnais Jedi C++' : 'harnais Jedi C', ...sanitizersActive);
    provisionSteps.push({
      step: `Compilation ${isCpp ? 'C++17' : 'C'} instrumentée (gcov + Sanitizers)`,
      detail: compileRes.exitCode === 0 ? `Compilé (${compilerFlags})` : 'Erreur de compilation détectée',
      status: compileRes.exitCode === 0 ? 'done' : 'failed',
      durationMs: Date.now() - compileStart,
    });

    if (compileRes.exitCode !== 0) {
      return {
        toolsInstalled,
        provisionSteps,
        isolation: {
          sandboxId,
          readOnlySource: true,
          envSanitized: true,
          networkIsolated: false,
          networkIsolationMode: 'none',
          namespaces: [],
          sanitizersActive,
          memoryLimitMb,
          timeoutMs,
          runnerBinary: compilerFlags,
        },
        results: [
          {
            id: 'SC-COMPILE',
            title: `Échec de compilation ${isCpp ? 'C++' : 'C'} dans le sandbox`,
            category: 'malformed',
            status: 'error',
            durationMs: Date.now() - totalStart,
            stdout: compileRes.stdout,
            stderr: compileRes.stderr,
            errorMessage: compileRes.stderr.split('\n')[0] || `Erreur ${compiler}`,
            stackTrace: compileRes.stderr,
            iterations: 1,
          },
        ],
        rawOutput: [compileRes.stdout, compileRes.stderr].filter(Boolean).join('\n'),
        exitCode: compileRes.exitCode,
        totalDurationMs: Date.now() - totalStart,
      };
    }

    const execRes = await runProcess(
      './test_bin',
      [],
      runDir,
      env,
      timeoutMs,
      options.blockNetwork,
      {
        cpuSec: options.maxCpuSec ?? Math.ceil(timeoutMs / 1000) + 2,
        fileSizeMb: options.maxFileSizeMb ?? 16,
        nofile: 128,
      },
      options.enableLoopbackMock !== false,
    );
    {
      const nsLabel = namespaceConfinementLabel(execRes.namespaces);
      if (nsLabel) toolsInstalled.push(nsLabel);
    }
    if (hasLdNetBlock) toolsInstalled.push('LD_PRELOAD(connect_filter)');
    const gcovInput = await fs
      .readdir(runDir)
      .then((files) => files.find((f) => f.endsWith('.gcda')) || files.find((f) => f.endsWith('.gcno')) || testSrcName)
      .catch(() => testSrcName);
    await runProcess('gcov', [gcovInput], runDir, env, 3000, false).catch(() => undefined);
    const totalLines = request.sourceCode.split(/\r?\n/).length;
    const coverage = await parseGcovFile(runDir, totalLines);
    const combined = [compileRes.stderr, execRes.stdout, execRes.stderr].filter(Boolean).join('\n');
    const parsed = parseCTestResults(combined, request.scenarios, execRes.exitCode);
    if (execRes.timedOut) {
      parsed.push({
        id: 'SC-TIMEOUT',
        title: `Délai maximal dépassé dans le sandbox ${isCpp ? 'C++' : 'C'}`,
        category: 'concurrency_state',
        status: 'timeout',
        durationMs: timeoutMs,
        stdout: execRes.stdout.slice(-1000),
        stderr: `Exécution interrompue après ${timeoutMs} ms`,
        errorMessage: `Délai d'exécution dépassé (${timeoutMs} ms).`,
        iterations: 1,
      });
    } else if (parsed.length === 0 && execRes.exitCode === 0) {
      parsed.push({
        id: 'SC-EMPTY',
        title: `Aucun test ${isCpp ? 'C++' : 'C'} détecté dans la sortie`,
        category: 'malformed',
        status: 'error',
        durationMs: Date.now() - totalStart,
        stdout: execRes.stdout.slice(0, 2000),
        stderr: execRes.stderr.slice(0, 2000),
        errorMessage: `Le harnais ${isCpp ? 'C++' : 'C'} s’est terminé avec code 0 sans exécuter de test vérifiable.`,
        iterations: 0,
      });
    }

    return {
      toolsInstalled,
      provisionSteps,
      isolation: {
        sandboxId,
        readOnlySource: true,
        envSanitized: true,
        ...resolveNetMeta(execRes.namespaces),
        loopbackEnabled: execRes.loopbackEnabled,
        mockHttpUrl: execRes.mockHttpUrl,
        mockTcpPort: execRes.mockTcpPort,
        networkMockHits: execRes.networkMockHits,
        namespaces: execRes.namespaces,
        rlimitsApplied: execRes.rlimitsApplied,
        isolationRing: options.isolationRing ?? 0,
        sanitizersActive,
        deterministicClockIso: options.deterministicClockIso,
        randomSeed: options.randomSeed,
        memoryLimitMb,
        timeoutMs,
        runnerBinary: compilerFlags,
      },
      coverage,
      results: parsed,
      rawOutput: combined,
      exitCode: execRes.exitCode,
      totalDurationMs: Date.now() - totalStart,
    };
  } finally {
    await fs.rm(runDir, { recursive: true, force: true }).catch(() => undefined);
  }
}

export async function verifyPatchInSandbox(params: {
  bugId: string;
  language: SupportedLanguage;
  originalSourceCode: string;
  patchedSourceCode: string;
  targetFunction?: string;
  projectName?: string;
  testCode: string;
  scenarios: TestScenario[];
}): Promise<PatchVerificationResult> {
  const start = Date.now();
  const [beforeRun, afterRun] = await Promise.all([
    executeInSandbox({
      language: params.language,
      sourceCode: params.originalSourceCode,
      testCode: params.testCode,
      scenarios: params.scenarios,
    }),
    executeInSandbox({
      language: params.language,
      sourceCode: params.patchedSourceCode,
      testCode: params.testCode,
      scenarios: params.scenarios,
    }),
  ]);

  const beforePassed = beforeRun.results.filter((r) => r.status === 'passed').length;
  const beforeFailed = beforeRun.results.length - beforePassed;
  const afterPassed = afterRun.results.filter((r) => r.status === 'passed').length;
  const afterFailed = afterRun.results.length - afterPassed;

  const beforeFailedIds = new Set(beforeRun.results.filter((r) => r.status !== 'passed').map((r) => r.id));
  const afterPassedIds = new Set(afterRun.results.filter((r) => r.status === 'passed').map((r) => r.id));
  const gate1CounterExampleFixed =
    beforeFailedIds.size > 0 &&
    Array.from(beforeFailedIds).every((id) => afterPassedIds.has(id));
  const gate2RegressionSuitePassed = afterRun.results.length > 0 && afterFailed === 0 && afterPassed >= beforePassed;

  // Gate 3: Differential Fuzzing Campaign on patched target (Section 7.3)
  let gate3DifferentialFuzzPassed = true;
  let differentialFuzzExecs = 0;
  let differentialFuzzNewFailures = 0;

  if (
    gate2RegressionSuitePassed &&
    params.targetFunction &&
    (params.language === 'typescript' || params.language === 'javascript' || params.language === 'python' || params.language === 'c')
  ) {
    try {
      const { runCoverageGuidedFuzzing } = await import('./fuzzEngine.ts');
      const [origFuzz, patchedFuzz] = await Promise.all([
        runCoverageGuidedFuzzing({
          projectName: params.projectName || 'apr-diff',
          language: params.language,
          sourceCode: params.originalSourceCode,
          targetFunction: params.targetFunction,
          budgetMs: 650,
          maxExecutions: 70,
          seed: 1337,
          store: null,
        }),
        runCoverageGuidedFuzzing({
          projectName: params.projectName || 'apr-diff',
          language: params.language,
          sourceCode: params.patchedSourceCode,
          targetFunction: params.targetFunction,
          budgetMs: 650,
          maxExecutions: 70,
          seed: 1337,
          store: null,
        }),
      ]);

      differentialFuzzExecs = patchedFuzz.totalExecutions;
      const origSigs = new Set(origFuzz.counterExamples.map((c) => `${c.errorType}:${c.errorMessage.slice(0, 60)}`));
      const newFailures = patchedFuzz.counterExamples.filter(
        (c) => !origSigs.has(`${c.errorType}:${c.errorMessage.slice(0, 60)}`),
      );
      differentialFuzzNewFailures = newFailures.length;
      gate3DifferentialFuzzPassed = differentialFuzzNewFailures === 0;
    } catch {
      // Do not silently treat an errored differential fuzz gate as passed.
      gate3DifferentialFuzzPassed = false;
    }
  }

  const verified = gate1CounterExampleFixed && gate2RegressionSuitePassed && gate3DifferentialFuzzPassed;

  return {
    bugId: params.bugId,
    verified,
    beforePassed,
    beforeFailed,
    afterPassed,
    afterFailed,
    gate1CounterExampleFixed,
    gate2RegressionSuitePassed,
    gate3DifferentialFuzzPassed,
    differentialFuzzExecs,
    differentialFuzzNewFailures,
    afterCoverage: afterRun.coverage,
    rawOutput: afterRun.rawOutput,
    durationMs: Date.now() - start,
    patchedSourceCode: params.patchedSourceCode,
  };
}
