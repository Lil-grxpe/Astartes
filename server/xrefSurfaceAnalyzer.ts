import { spawn } from 'node:child_process';
import fs from 'node:fs/promises';
import path from 'node:path';
import type { GhidraDecompiledFunction } from '../src/types/audit.ts';
import { analyzeElfBinaryComplete, isElfBinary } from '../src/utils/elfAnalyzer.ts';
import { runGhidraAnalysis } from './ghidraRunner.ts';

const INPUT_SOURCE_SYMBOLS = new Set([
  'read', 'pread', 'pread64', 'readv', 'fread', 'fgets', 'gets', 'getline', 'getdelim',
  'recv', 'recvfrom', 'recvmsg', 'recvmmsg', 'accept', 'accept4', 'socket', 'listen',
  'scanf', 'fscanf', 'sscanf', 'vscanf', 'vfscanf', 'vsscanf',
  'getenv', 'open', 'openat', 'fopen', 'mmap', 'dlopen',
]);

const ENTRY_FUNCTION_PATTERNS = /^(main|wmain|WinMain|DllMain|_start|parse|decode|deserialize|unmarshal|handle|process|dispatch|recv|read_packet|on_message)/i;

const DANGEROUS_SINKS: Record<string, { category: string; severity: 'critique' | 'elevee' | 'moyenne' }> = {
  gets: { category: 'buffer_overflow', severity: 'critique' },
  strcpy: { category: 'buffer_overflow', severity: 'critique' },
  strcat: { category: 'buffer_overflow', severity: 'critique' },
  sprintf: { category: 'buffer_overflow', severity: 'critique' },
  vsprintf: { category: 'buffer_overflow', severity: 'critique' },
  system: { category: 'command_injection', severity: 'critique' },
  popen: { category: 'command_injection', severity: 'critique' },
  execve: { category: 'command_injection', severity: 'critique' },
  execl: { category: 'command_injection', severity: 'critique' },
  execlp: { category: 'command_injection', severity: 'critique' },
  execvp: { category: 'command_injection', severity: 'critique' },
  memcpy: { category: 'memory_copy', severity: 'elevee' },
  memmove: { category: 'memory_copy', severity: 'elevee' },
  strncpy: { category: 'memory_copy', severity: 'elevee' },
  strncat: { category: 'memory_copy', severity: 'elevee' },
  snprintf: { category: 'format_buffer', severity: 'moyenne' },
  vsnprintf: { category: 'format_buffer', severity: 'moyenne' },
  printf: { category: 'format_string', severity: 'elevee' },
  fprintf: { category: 'format_string', severity: 'elevee' },
  scanf: { category: 'input_parse', severity: 'elevee' },
  sscanf: { category: 'input_parse', severity: 'elevee' },
  fscanf: { category: 'input_parse', severity: 'elevee' },
  alloca: { category: 'stack_alloc', severity: 'elevee' },
  realloc: { category: 'heap_alloc', severity: 'moyenne' },
  malloc: { category: 'heap_alloc', severity: 'moyenne' },
  calloc: { category: 'heap_alloc', severity: 'moyenne' },
  free: { category: 'heap_free', severity: 'moyenne' },
  dlopen: { category: 'dynamic_load', severity: 'elevee' },
  realpath: { category: 'path_handling', severity: 'moyenne' },
  mktemp: { category: 'insecure_tmp', severity: 'moyenne' },
  tmpnam: { category: 'insecure_tmp', severity: 'moyenne' },
};

export interface XrefPathFinding {
  sourceFunction: string;
  sourceKind: 'entry_point' | 'input_caller' | 'parser_name';
  sinkSymbol: string;
  sinkCategory: string;
  sinkSeverity: 'critique' | 'elevee' | 'moyenne';
  path: string[];
  distance: number;
  riskScore: number;
  interestingStrings: string[];
}

export interface TaintFlowFinding {
  functionName: string;
  sourceExpr: string;
  taintedVar: string;
  sinkCall: string;
  sinkCategory: string;
  lineSnippet: string;
}

export interface XrefSurfaceReport {
  fileName: string;
  backend: 'ghidra' | 'objdump-fallback' | 'imports-only';
  functionsAnalyzed: number;
  entryFunctions: string[];
  inputSourcesFound: string[];
  dangerousSinksFound: string[];
  reachablePaths: XrefPathFinding[];
  taintFlows: TaintFlowFinding[];
  indirectCalls: Array<{ functionName: string; expr: string }>;
  topFuzzTargets: Array<{ name: string; riskScore: number; reasons: string[] }>;
  limitations: string[];
}

const TAINT_SOURCE_CALL_RE = /\b(read|pread|fread|fgets|gets|getline|recv|recvfrom|recvmsg|getenv|scanf|sscanf|fscanf)\s*\(([^;]{0,120})\)/g;
const INDIRECT_PSEUDOC_RE = /\(\*\s*([a-zA-Z_][a-zA-Z0-9_]*)\s*\)\s*\(/g;
const INDIRECT_OBJDUMP_RE = /\b(?:callq?|jmpq?)\s+\*%\w+|\bblr\s+x\d+|\bjalr\s+\$\w+/;

function extractParamNames(signature?: string): string[] {
  const sigParams = (signature || '').match(/\(([^)]*)\)/)?.[1] || '';
  if (!sigParams.trim() || sigParams.trim() === 'void') return [];
  return sigParams.split(',').map((p) => {
    const m = p.trim().match(/([a-zA-Z_][a-zA-Z0-9_]*)$/);
    return m ? m[1] : '';
  });
}

/**
 * 2-pass intra- + inter-procedural taint analyzer over Ghidra pseudo-C:
 * - Pass 1 seeds taint from input sources and propagates through assignments,
 *   recording tainted global variables and tainted argument indices passed to callees.
 * - Pass 2 re-runs callees with those inherited tainted parameters and globals.
 */
function analyzeIntraProceduralTaint(functions: GhidraDecompiledFunction[]): {
  taintFlows: TaintFlowFinding[];
  indirectCalls: Array<{ functionName: string; expr: string }>;
} {
  const taintFlows: TaintFlowFinding[] = [];
  const indirectCalls: Array<{ functionName: string; expr: string }> = [];
  const seenFlow = new Set<string>();
  const seenIndirect = new Set<string>();
  const sinkNames = Object.keys(DANGEROUS_SINKS);
  const sinkRe = new RegExp(`\\b(${sinkNames.join('|')})\\s*\\(([^;]{0,160})\\)`, 'g');
  const fnByName = new Map<string, GhidraDecompiledFunction>();
  for (const fn of functions) fnByName.set(cleanSym(fn.name), fn);

  const inheritedParamTaint = new Map<string, Map<number, string>>(); // calleeName -> (paramIdx -> sourceDesc)
  const taintedGlobals = new Map<string, string>(); // g_*/DAT_* global -> sourceDesc

  const runPass = (pass: 1 | 2) => {
    for (const fn of functions) {
      const code = fn.pseudoC || '';
      if (!code) continue;
      const fnClean = cleanSym(fn.name);
      const lines = code.split(/\r?\n/);
      const params = extractParamNames(fn.signature);
      const taintedVars = new Map<string, string>();

      if (ENTRY_FUNCTION_PATTERNS.test(fn.name)) {
        for (const p of params) {
          if (p && /^(argv|buf|buffer|data|src|input|payload|packet|msg|str|req)/i.test(p)) {
            taintedVars.set(p, `param:${p}`);
          }
        }
      }

      if (pass === 2) {
        const inherited = inheritedParamTaint.get(fnClean);
        if (inherited) {
          for (const [idx, src] of inherited.entries()) {
            const pName = params[idx];
            if (pName) taintedVars.set(pName, src);
          }
        }
        for (const [gName, gSrc] of taintedGlobals.entries()) {
          taintedVars.set(gName, gSrc);
        }
      }

      for (const rawLine of lines) {
        const line = rawLine.trim();
        if (!line) continue;

        if (pass === 1) {
          for (const im of line.matchAll(INDIRECT_PSEUDOC_RE)) {
            const expr = im[0].slice(0, 60);
            const ik = `${fn.name}|${expr}`;
            if (!seenIndirect.has(ik)) {
              seenIndirect.add(ik);
              indirectCalls.push({ functionName: fn.name, expr });
            }
          }
        }

        // Seed taint from input source calls
        for (const sm of line.matchAll(TAINT_SOURCE_CALL_RE)) {
          const srcName = sm[1];
          const argList = sm[2].split(',').map((a) => a.trim());
          const lhs = line.match(/\b([a-zA-Z_][a-zA-Z0-9_]*)\s*=\s*/)?.[1];
          if (lhs) taintedVars.set(lhs, `${srcName}()`);
          const candidateArgIdx = srcName === 'read' || srcName === 'pread' || srcName === 'recv' || srcName === 'recvfrom' || srcName === 'sscanf' || srcName === 'fscanf' ? 1 : 0;
          const bufVar = argList[candidateArgIdx]?.replace(/^[&\s(*]+/, '').match(/^([a-zA-Z_][a-zA-Z0-9_]*)/)?.[1];
          if (bufVar && bufVar.length >= 1) taintedVars.set(bufVar, `${srcName}()`);
        }

        // Propagate taint through assignments (including `char *p = buf;`)
        const assignM = line.match(/^(?:[a-zA-Z_][a-zA-Z0-9_\s*]*[\s*]+)?([a-zA-Z_][a-zA-Z0-9_]*)\s*=\s*(.+?);/);
        if (assignM) {
          const lhs = assignM[1];
          const rhs = assignM[2];
          for (const [tv, src] of taintedVars.entries()) {
            if (new RegExp(`\\b${tv}\\b`).test(rhs)) {
              if (!taintedVars.has(lhs)) taintedVars.set(lhs, src);
              if (/^(g_|DAT_)/.test(lhs) && !taintedGlobals.has(lhs)) {
                taintedGlobals.set(lhs, `${fnClean}:${src}`);
              }
              break;
            }
          }
        }

        // Pass 1: propagate tainted args into local callee summaries
        if (pass === 1) {
          for (const cm of line.matchAll(/\b([a-zA-Z_][a-zA-Z0-9_]*)\s*\(([^;]{0,160})\)/g)) {
            const callee = cleanSym(cm[1]);
            if (!fnByName.has(callee) || callee === fnClean) continue;
            const callArgs = cm[2].split(',').map((a) => a.trim());
            for (let idx = 0; idx < callArgs.length; idx++) {
              for (const [tv, src] of taintedVars.entries()) {
                if (new RegExp(`\\b${tv}\\b`).test(callArgs[idx])) {
                  const map = inheritedParamTaint.get(callee) ?? new Map<number, string>();
                  if (!map.has(idx)) map.set(idx, `${fnClean}->${src}`);
                  inheritedParamTaint.set(callee, map);
                  break;
                }
              }
            }
          }
        }

        // Detect tainted flows reaching dangerous sinks
        for (const km of line.matchAll(sinkRe)) {
          const sinkName = km[1];
          const sinkArgs = km[2];
          for (const [tv, src] of taintedVars.entries()) {
            if (new RegExp(`\\b${tv}\\b`).test(sinkArgs)) {
              const key = `${fn.name}|${tv}|${sinkName}`;
              if (!seenFlow.has(key)) {
                seenFlow.add(key);
                taintFlows.push({
                  functionName: fn.name,
                  sourceExpr: src,
                  taintedVar: tv,
                  sinkCall: sinkName,
                  sinkCategory: DANGEROUS_SINKS[sinkName].category,
                  lineSnippet: line.slice(0, 140),
                });
              }
            }
          }
        }
      }
    }
  };

  runPass(1);
  runPass(2);
  return {
    taintFlows: taintFlows.slice(0, 60),
    indirectCalls: indirectCalls.slice(0, 40),
  };
}

function cleanSym(raw: string): string {
  return raw
    .split('@')[0]
    .replace(/^__isoc99_/, '')
    .replace(/^_+/, (m) => (m.length > 2 ? m : ''))
    .trim();
}

function buildGraphFromGhidra(functions: GhidraDecompiledFunction[]): {
  calleesByFn: Map<string, string[]>;
  callersByFn: Map<string, string[]>;
  stringsByFn: Map<string, string[]>;
  stackSizeByFn: Map<string, number>;
} {
  const calleesByFn = new Map<string, string[]>();
  const callersByFn = new Map<string, string[]>();
  const stringsByFn = new Map<string, string[]>();
  const stackSizeByFn = new Map<string, number>();

  for (const fn of functions) {
    const fnName = cleanSym(fn.name);
    const callees = (fn.calledFunctions ?? []).map((c) => cleanSym(c)).filter(Boolean);
    const callers = (fn.callers ?? []).map((c) => cleanSym(c)).filter(Boolean);
    calleesByFn.set(fnName, Array.from(new Set(callees)));
    callersByFn.set(fnName, Array.from(new Set(callers)));
    stringsByFn.set(fnName, (fn.referencedStrings ?? []).slice(0, 12));
    const maxStack = (fn.stackFrame ?? []).reduce((acc, v) => acc + Math.max(0, v.size || 0), 0);
    stackSizeByFn.set(fnName, maxStack);
  }
  return { calleesByFn, callersByFn, stringsByFn, stackSizeByFn };
}

async function buildGraphFromObjdump(binaryPath: string): Promise<{
  calleesByFn: Map<string, string[]>;
  stringsByFn: Map<string, string[]>;
  indirectCalls: Array<{ functionName: string; expr: string }>;
} | null> {
  try {
    // Streaming ligne par ligne : l'ancien execFile (maxBuffer 12 Mio, 15 s)
    // échouait sur tout gros binaire dont le désassemblage dépasse quelques
    // Mio — exactement les cas où le fallback objdump est nécessaire.
    const calleesByFn = new Map<string, string[]>();
    const stringsByFn = new Map<string, string[]>();
    const indirectCalls: Array<{ functionName: string; expr: string }> = [];
    let currentFn: string | null = null;
    const envTimeoutMs = Math.floor(Number(process.env.JEDI_OBJDUMP_TIMEOUT_MS));
    const timeoutMs =
      Number.isFinite(envTimeoutMs) && envTimeoutMs > 0 ? Math.min(envTimeoutMs, 600_000) : 120_000;
    const child = spawn('objdump', ['-d', '--demangle', binaryPath], { stdio: ['ignore', 'pipe', 'pipe'] });
    let buffer = '';
    let stderrTail = '';
    let linesSeen = 0;
    const MAX_LINES = 20_000_000;
    const handleLine = (line: string) => {
      linesSeen++;
      const fnMatch = line.match(/^[0-9a-fA-F]+\s+<([^>]+)>:\s*$/);
      if (fnMatch) {
        currentFn = cleanSym(fnMatch[1]);
        if (!calleesByFn.has(currentFn)) calleesByFn.set(currentFn, []);
        return;
      }
      if (!currentFn) return;
      if (INDIRECT_OBJDUMP_RE.test(line)) {
        indirectCalls.push({ functionName: currentFn, expr: line.replace(/^\s*[0-9a-f]+:\s*(?:[0-9a-f]{2}\s+)+/, '').trim().slice(0, 60) });
      }
      // Match x86/x64 `call` and ARM/AArch64 `bl`
      const callMatch = line.match(/\b(?:callq?|bl|jal)\s+[0-9a-fA-Fx]+\s+<([^>]+)>/);
      if (callMatch) {
        const callee = cleanSym(callMatch[1]);
        if (callee && callee !== currentFn) {
          const list = calleesByFn.get(currentFn)!;
          if (!list.includes(callee)) list.push(callee);
        }
      }
    };
    const exitCode = await new Promise<number>((resolve, reject) => {
      const timer = setTimeout(() => {
        child.kill('SIGKILL');
        reject(new Error(`objdump timeout (${timeoutMs} ms)`));
      }, timeoutMs);
      child.stdout.setEncoding('utf8');
      child.stdout.on('data', (chunk: string) => {
        if (linesSeen > MAX_LINES) {
          child.kill('SIGKILL');
          clearTimeout(timer);
          reject(new Error('objdump: limite de lignes désassemblées atteinte'));
          return;
        }
        buffer += chunk;
        let idx = buffer.indexOf('\n');
        while (idx >= 0) {
          handleLine(buffer.slice(0, idx).replace(/\r$/, ''));
          buffer = buffer.slice(idx + 1);
          idx = buffer.indexOf('\n');
        }
      });
      child.stderr.on('data', (c: Buffer) => {
        stderrTail = (stderrTail + c.toString('utf8')).slice(-2000);
      });
      child.on('error', (err) => {
        clearTimeout(timer);
        reject(err);
      });
      child.on('close', (code) => {
        clearTimeout(timer);
        resolve(code ?? 1);
      });
    });
    if (buffer) handleLine(buffer.replace(/\r$/, ''));
    if (exitCode !== 0) {
      throw new Error(`objdump exit ${exitCode}: ${stderrTail}`);
    }
    return { calleesByFn, stringsByFn, indirectCalls: indirectCalls.slice(0, 40) };
  } catch {
    return null;
  }
}

function computeReachability(params: {
  calleesByFn: Map<string, string[]>;
  stringsByFn: Map<string, string[]>;
  stackSizeByFn?: Map<string, number>;
  maxDepth?: number;
  maxPaths?: number;
}): {
  entryFunctions: string[];
  inputSourcesFound: string[];
  dangerousSinksFound: string[];
  reachablePaths: XrefPathFinding[];
  topFuzzTargets: Array<{ name: string; riskScore: number; reasons: string[] }>;
} {
  const maxDepth = params.maxDepth ?? 6;
  const maxPaths = params.maxPaths ?? 50;
  const inputSourcesSet = new Set<string>();
  const dangerousSinksSet = new Set<string>();
  const entryCandidates: Array<{ name: string; kind: XrefPathFinding['sourceKind'] }> = [];

  for (const [fn, callees] of params.calleesByFn.entries()) {
    let callsInput = false;
    for (const c of callees) {
      if (INPUT_SOURCE_SYMBOLS.has(c)) {
        inputSourcesSet.add(c);
        callsInput = true;
      }
      if (DANGEROUS_SINKS[c]) {
        dangerousSinksSet.add(c);
      }
    }
    if (fn === 'main' || fn === '_start' || fn === 'WinMain' || fn === 'DllMain') {
      entryCandidates.push({ name: fn, kind: 'entry_point' });
    } else if (ENTRY_FUNCTION_PATTERNS.test(fn)) {
      entryCandidates.push({ name: fn, kind: 'parser_name' });
    } else if (callsInput) {
      entryCandidates.push({ name: fn, kind: 'input_caller' });
    }
  }

  const reachablePaths: XrefPathFinding[] = [];
  const seenKey = new Set<string>();
  const targetScores = new Map<string, { score: number; reasons: Set<string> }>();

  for (const entry of entryCandidates) {
    const queue: Array<{ node: string; path: string[] }> = [{ node: entry.name, path: [entry.name] }];
    const visited = new Set<string>([entry.name]);
    while (queue.length > 0 && reachablePaths.length < maxPaths * 2) {
      const cur = queue.shift()!;
      if (cur.path.length > maxDepth + 1) continue;
      const callees = params.calleesByFn.get(cur.node) ?? [];
      for (const callee of callees) {
        const sinkInfo = DANGEROUS_SINKS[callee];
        if (sinkInfo) {
          const fullPath = [...cur.path, callee];
          const key = `${entry.name}→${callee}`;
          if (!seenKey.has(key)) {
            seenKey.add(key);
            const dist = fullPath.length - 1;
            const sevWeight = sinkInfo.severity === 'critique' ? 50 : sinkInfo.severity === 'elevee' ? 30 : 15;
            const kindWeight = entry.kind === 'input_caller' ? 25 : entry.kind === 'parser_name' ? 20 : 15;
            const stackBonus = Math.min(15, Math.floor((params.stackSizeByFn?.get(entry.name) ?? 0) / 128));
            const riskScore = Math.min(100, sevWeight + kindWeight + stackBonus - Math.max(0, (dist - 1) * 5));
            const interestingStrings = (params.stringsByFn.get(entry.name) ?? []).slice(0, 6);
            reachablePaths.push({
              sourceFunction: entry.name,
              sourceKind: entry.kind,
              sinkSymbol: callee,
              sinkCategory: sinkInfo.category,
              sinkSeverity: sinkInfo.severity,
              path: fullPath,
              distance: dist,
              riskScore,
              interestingStrings,
            });
            const prev = targetScores.get(entry.name) ?? { score: 0, reasons: new Set<string>() };
            prev.score = Math.max(prev.score, riskScore);
            prev.reasons.add(`${sinkInfo.category} (${callee}, d=${dist})`);
            targetScores.set(entry.name, prev);
          }
        }
        if (!visited.has(callee) && params.calleesByFn.has(callee) && cur.path.length <= maxDepth) {
          visited.add(callee);
          queue.push({ node: callee, path: [...cur.path, callee] });
        }
      }
    }
  }

  reachablePaths.sort((a, b) => b.riskScore - a.riskScore || a.distance - b.distance);
  const topFuzzTargets = Array.from(targetScores.entries())
    .map(([name, info]) => ({ name, riskScore: info.score, reasons: Array.from(info.reasons).slice(0, 4) }))
    .sort((a, b) => b.riskScore - a.riskScore)
    .slice(0, 12);

  return {
    entryFunctions: entryCandidates.map((e) => e.name).slice(0, 40),
    inputSourcesFound: Array.from(inputSourcesSet).sort(),
    dangerousSinksFound: Array.from(dangerousSinksSet).sort(),
    reachablePaths: reachablePaths.slice(0, maxPaths),
    topFuzzTargets,
  };
}

/**
 * Analyzes binary attack surface via xrefs and call-graph reachability from
 * input/entry functions to dangerous sinks (memcpy, strcpy, sprintf, system, alloc...).
 * Uses Ghidra Headless when available, otherwise falls back cleanly to objdump -d or ELF imports.
 */
export async function analyzeXrefAttackSurface(params: {
  binaryPath: string;
  useGhidra?: boolean;
  maxDepth?: number;
  maxPaths?: number;
  ghidraFunctionsOverride?: GhidraDecompiledFunction[];
}): Promise<XrefSurfaceReport> {
  const resolved = path.resolve(params.binaryPath);
  const fileName = path.basename(resolved);
  const limitations: string[] = [];

  if (params.ghidraFunctionsOverride && params.ghidraFunctionsOverride.length > 0) {
    const graph = buildGraphFromGhidra(params.ghidraFunctionsOverride);
    const taint = analyzeIntraProceduralTaint(params.ghidraFunctionsOverride);
    const reach = computeReachability({
      calleesByFn: graph.calleesByFn,
      stringsByFn: graph.stringsByFn,
      stackSizeByFn: graph.stackSizeByFn,
      maxDepth: params.maxDepth,
      maxPaths: params.maxPaths,
    });
    return {
      fileName,
      backend: 'ghidra',
      functionsAnalyzed: graph.calleesByFn.size,
      ...reach,
      taintFlows: taint.taintFlows,
      indirectCalls: taint.indirectCalls,
      limitations: [
        'Taint intra-procédural + atteignabilité call-graph Ghidra (les flux via mémoire globale/heap multi-fonctions restent à valider par PoC).',
      ],
    };
  }

  if (params.useGhidra !== false) {
    const ghidra = await runGhidraAnalysis({ binaryPath: resolved, timeoutMs: 90_000 }).catch(() => null);
    if (ghidra?.available && ghidra.functions.length > 0) {
      const graph = buildGraphFromGhidra(ghidra.functions);
      const taint = analyzeIntraProceduralTaint(ghidra.functions);
      const reach = computeReachability({
        calleesByFn: graph.calleesByFn,
        stringsByFn: graph.stringsByFn,
        stackSizeByFn: graph.stackSizeByFn,
        maxDepth: params.maxDepth,
        maxPaths: params.maxPaths,
      });
      return {
        fileName,
        backend: 'ghidra',
        functionsAnalyzed: graph.calleesByFn.size,
        ...reach,
        taintFlows: taint.taintFlows,
        indirectCalls: taint.indirectCalls,
        limitations: [
          'Taint intra-procédural + atteignabilité call-graph Ghidra (appels indirects listés dans indirectCalls).',
        ],
      };
    }
    limitations.push('Ghidra Headless indisponible ou sans sortie : repli sur objdump -d / imports ELF.');
  }

  const obj = await buildGraphFromObjdump(resolved);
  if (obj && obj.calleesByFn.size > 0) {
    const reach = computeReachability({
      calleesByFn: obj.calleesByFn,
      stringsByFn: obj.stringsByFn,
      maxDepth: params.maxDepth,
      maxPaths: params.maxPaths,
    });
    limitations.push('Fallback objdump : appels indirects et call-graph extraits, mais sans taint pseudo-C ni xrefs de chaînes Ghidra.');
    return {
      fileName,
      backend: 'objdump-fallback',
      functionsAnalyzed: obj.calleesByFn.size,
      ...reach,
      taintFlows: [],
      indirectCalls: obj.indirectCalls,
      limitations,
    };
  }

  // Last fallback: ELF imports only
  const bytes = await fs.readFile(resolved);
  const inputSourcesFound: string[] = [];
  const dangerousSinksFound: string[] = [];
  if (isElfBinary(new Uint8Array(bytes))) {
    const analysis = analyzeElfBinaryComplete(new Uint8Array(bytes), fileName);
    for (const node of analysis.project.nodes) {
      const name = cleanSym(node.name);
      if (INPUT_SOURCE_SYMBOLS.has(name) && !inputSourcesFound.includes(name)) inputSourcesFound.push(name);
      if (DANGEROUS_SINKS[name] && !dangerousSinksFound.includes(name)) dangerousSinksFound.push(name);
    }
  }
  limitations.push('objdump et Ghidra indisponibles : seuls les imports ELF ont pu être listés (pas de chemins source→sink).');
  return {
    fileName,
    backend: 'imports-only',
    functionsAnalyzed: 0,
    entryFunctions: [],
    inputSourcesFound,
    dangerousSinksFound,
    reachablePaths: [],
    taintFlows: [],
    indirectCalls: [],
    topFuzzTargets: [],
    limitations,
  };
}
