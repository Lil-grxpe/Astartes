import { execFile } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import type {
  AstSliceResult,
  FuzzCampaignReport,
  FuzzCounterExample,
  SandboxExecutionOptions,
  SupportedLanguage,
} from '../src/types/audit.ts';
import { isCppSourceCode } from '../src/utils/auditLogic.ts';
import { sliceProgramAst } from './astSlicer.ts';
import { buildSanitizedEnv, resolveSafePath, supportsLinuxUnshare } from './sandboxRunner.ts';
import { buildUnshareArgs, isSandboxNetworkIsolationEnabled } from './sandboxNetworkPolicy.ts';
import { getJediStore, type JediStore } from './storage.ts';

const execFileAsync = promisify(execFile);

export interface FuzzCampaignRequest {
  projectName: string;
  language: SupportedLanguage;
  sourceCode: string;
  targetFunction: string;
  astSlice?: AstSliceResult;
  budgetMs?: number;
  maxExecutions?: number;
  seed?: number;
  options?: SandboxExecutionOptions;
  extraSeeds?: unknown[];
  store?: JediStore | null;
}

function buildConstraintDictionary(slice: AstSliceResult): {
  numbers: number[];
  strings: string[];
  booleans: boolean[];
  objectKeys: string[];
} {
  const numbers = new Set<number>([
    0, -0, 1, -1, 2, -2, 10, 100, -100, 0.1, 0.2, 0.5, 99.99,
    2147483647, -2147483648, Number.MAX_SAFE_INTEGER,
  ]);
  const strings = new Set<string>(['', ' ', '0', '-1', 'null', 'undefined', 'admin', '__proto__', 'A'.repeat(64)]);
  const booleans = [true, false];
  const objectKeys = new Set<string>();

  for (const pred of slice.branchPredicates) {
    for (const lit of pred.extractedLiterals) {
      if (typeof lit === 'number' && Number.isFinite(lit)) {
        numbers.add(lit);
        numbers.add(lit - 1);
        numbers.add(lit + 1);
        if (lit !== 0) numbers.add(-lit);
      } else if (typeof lit === 'string') {
        strings.add(lit);
        strings.add(lit.toLowerCase());
        strings.add(lit.toUpperCase());
      }
    }
    // Extract property accesses like `item.price`, `cart.qty`, `token.exp`
    const propMatches = pred.expression.matchAll(/\b[a-zA-Z_][a-zA-Z0-9_]*\.([a-zA-Z_][a-zA-Z0-9_]*)\b/g);
    for (const pm of propMatches) {
      if (pm[1] && !['length', 'size', 'includes', 'startsWith', 'endsWith', 'trim', 'test'].includes(pm[1])) {
        objectKeys.add(pm[1]);
      }
    }
  }

  // Also mine field names from minimalCompilableSlice interfaces/types
  const fieldMatches = slice.minimalCompilableSlice.matchAll(/^\s*([a-zA-Z_][a-zA-Z0-9_]*)\??\s*:\s*([^;\n]+)/gm);
  for (const fm of fieldMatches) {
    if (fm[1] && fm[1] !== 'return' && fm[1] !== 'case' && fm[1] !== 'default') {
      objectKeys.add(fm[1]);
    }
  }

  return {
    numbers: Array.from(numbers),
    strings: Array.from(strings),
    booleans,
    objectKeys: Array.from(objectKeys).slice(0, 16),
  };
}

function synthesizeInitialSeeds(
  slice: AstSliceResult,
  dict: ReturnType<typeof buildConstraintDictionary>,
): Array<{ source: 'dictionary' | 'constraint_solver'; args: unknown[] }> {
  const params = slice.parameters.length > 0 ? slice.parameters : [{ name: 'input', typeHint: 'unknown', optional: false }];
  const seeds: Array<{ source: 'dictionary' | 'constraint_solver'; args: unknown[] }> = [];

  const sampleObject = (numVal: number, strVal: string) => {
    const obj: Record<string, unknown> = {};
    const keys = dict.objectKeys.length > 0 ? dict.objectKeys : ['id', 'price', 'qty', 'amount', 'value'];
    for (const k of keys.slice(0, 6)) {
      if (/name|code|id|token|tier|role|email|key|str|type|status/i.test(k)) {
        obj[k] = strVal;
      } else if (/active|enabled|valid|is[A-Z]|has[A-Z]|flag/i.test(k)) {
        obj[k] = numVal >= 0;
      } else {
        obj[k] = numVal;
      }
    }
    return obj;
  };

  const candidatesForType = (typeHint: string): unknown[] => {
    const t = typeHint.toLowerCase();
    if (t.includes('[]') || t.startsWith('array') || t.startsWith('list')) {
      const innerObj1 = sampleObject(dict.numbers[2] ?? 10, dict.strings[4] ?? 'item');
      const innerObjNeg = sampleObject(-10, '');
      const innerObjZero = sampleObject(0, '');
      const innerObjHuge = sampleObject(1000000, 'VIP');
      return [
        [],
        [innerObj1],
        [innerObj1, innerObjNeg],
        [innerObjZero],
        [innerObjHuge, innerObjHuge],
        [dict.numbers[0], dict.numbers[1], dict.numbers[2]],
        [null],
      ];
    }
    if (t.includes('number') || t.includes('int') || t.includes('float')) {
      return [...dict.numbers.slice(0, 10), Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY];
    }
    if (t.includes('string') || t.includes('str')) {
      return dict.strings.slice(0, 10);
    }
    if (t.includes('bool')) {
      return [true, false];
    }
    if (t.includes('record') || t.includes('dict') || t.includes('{') || /^[A-Z]/.test(typeHint.trim())) {
      return [
        sampleObject(10, dict.strings[0] || 'test'),
        sampleObject(-1, dict.strings[4] || 'admin'),
        sampleObject(0, ''),
        {},
        null,
      ];
    }
    return [
      0,
      -1,
      100,
      '',
      dict.strings[4] ?? 'test',
      [],
      sampleObject(10, 'test'),
      null,
    ];
  };

  const perParam = params.map((p) => candidatesForType(p.typeHint));
  const maxVariants = Math.max(...perParam.map((c) => c.length), 1);

  for (let i = 0; i < Math.min(maxVariants * 2, 24); i++) {
    const args = perParam.map((pool, pIdx) => pool[(i + pIdx) % pool.length]);
    seeds.push({ source: i < 8 ? 'constraint_solver' : 'dictionary', args });
  }

  // Add explicit null / undefined / empty-argument edge vectors
  seeds.push({ source: 'dictionary', args: params.map(() => null) });
  seeds.push({ source: 'dictionary', args: params.map(() => undefined) });

  return seeds;
}

function buildNodeGreyboxWorkerScript(): string {
  return `import fs from 'node:fs';
import inspector from 'node:inspector';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const config = JSON.parse(fs.readFileSync('fuzz_config.json', 'utf8'));
const targetAbs = path.resolve(config.targetFilename);
const targetUrl = pathToFileURL(targetAbs).href;
const sourceLines = fs.readFileSync(targetAbs, 'utf8').split(/\\r?\\n/);

// Build line offset map for V8 precise coverage -> line numbers
const lineStarts = [0];
for (let i = 0; i < sourceLines.length; i++) {
  lineStarts.push(lineStarts[i] + sourceLines[i].length + 1);
}
function offsetToLine(offset) {
  let lo = 0, hi = lineStarts.length - 1;
  while (lo < hi) {
    const mid = (lo + hi + 1) >> 1;
    if (lineStarts[mid] <= offset) lo = mid;
    else hi = mid - 1;
  }
  return Math.min(sourceLines.length, lo + 1);
}

// Seeded Mulberry32 PRNG
let prngState = (config.seed >>> 0) || 42;
function rand() {
  prngState = (prngState + 0x6D2B79F5) >>> 0;
  let t = Math.imul(prngState ^ (prngState >>> 15), 1 | prngState);
  t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
  return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
}
function randInt(max) {
  return Math.floor(rand() * max);
}

function cloneVal(v) {
  if (v === null || typeof v !== 'object') return v;
  if (Array.isArray(v)) return v.map(cloneVal);
  const out = {};
  for (const k of Object.keys(v)) out[k] = cloneVal(v[k]);
  return out;
}

function safeSerialize(v) {
  return JSON.stringify(v, (_k, val) => {
    if (typeof val === 'number' && !Number.isFinite(val)) return String(val);
    if (typeof val === 'bigint') return val.toString();
    return val;
  });
}

function mutateValue(val, dict, depth = 0) {
  if (depth > 3) return val;
  const r = rand();
  if (typeof val === 'number') {
    if (r < 0.15) return Number.NaN;
    if (r < 0.25) return r < 0.2 ? Number.POSITIVE_INFINITY : Number.NEGATIVE_INFINITY;
    if (r < 0.45 && dict.numbers.length > 0) return dict.numbers[randInt(dict.numbers.length)];
    if (r < 0.65) return -val;
    if (r < 0.8) return val + (randInt(21) - 10);
    return val * (rand() < 0.5 ? 2 : 0.5);
  }
  if (typeof val === 'string') {
    if (r < 0.3 && dict.strings.length > 0) return dict.strings[randInt(dict.strings.length)];
    if (r < 0.45) return '';
    if (r < 0.6) return val + val;
    if (r < 0.75) return val.slice(0, Math.max(0, val.length - 1));
    const special = ['\\0', '../', "' OR 1=1--", 'NaN', '-1', '999999999999'];
    return val + special[randInt(special.length)];
  }
  if (typeof val === 'boolean') return !val;
  if (val === null || val === undefined) {
    if (r < 0.5 && dict.numbers.length > 0) return dict.numbers[randInt(dict.numbers.length)];
    return dict.strings[randInt(Math.max(1, dict.strings.length))] ?? '';
  }
  if (Array.isArray(val)) {
    const copy = val.map((x) => cloneVal(x));
    if (copy.length === 0) {
      copy.push(dict.numbers[randInt(Math.max(1, dict.numbers.length))] ?? 0);
      return copy;
    }
    if (r < 0.25) {
      copy.splice(randInt(copy.length), 1);
      return copy;
    }
    if (r < 0.5 && copy.length < 12) {
      copy.push(mutateValue(copy[randInt(copy.length)], dict, depth + 1));
      return copy;
    }
    const idx = randInt(copy.length);
    copy[idx] = mutateValue(copy[idx], dict, depth + 1);
    return copy;
  }
  if (typeof val === 'object') {
    const copy = cloneVal(val);
    const keys = Object.keys(copy);
    if (keys.length === 0) {
      const k = dict.objectKeys[randInt(Math.max(1, dict.objectKeys.length))] || 'value';
      copy[k] = dict.numbers[randInt(Math.max(1, dict.numbers.length))] ?? -1;
      return copy;
    }
    const k = keys[randInt(keys.length)];
    if (r < 0.15) {
      delete copy[k];
    } else {
      copy[k] = mutateValue(copy[k], dict, depth + 1);
    }
    return copy;
  }
  return val;
}

function mutateArgs(args, dict) {
  const copy = args.map(cloneVal);
  if (copy.length === 0) return copy;
  const idx = randInt(copy.length);
  copy[idx] = mutateValue(copy[idx], dict, 0);
  if (copy.length > 1 && rand() < 0.35) {
    const idx2 = randInt(copy.length);
    copy[idx2] = mutateValue(copy[idx2], dict, 0);
  }
  return copy;
}

function hasFiniteInputsOnly(args) {
  const check = (v) => {
    if (typeof v === 'number') return Number.isFinite(v);
    if (Array.isArray(v)) return v.every(check);
    if (v && typeof v === 'object') return Object.values(v).every(check);
    return true;
  };
  return check(args);
}

function checkReturnAnomaly(ret, args) {
  if (typeof ret === 'number' && !Number.isFinite(ret)) {
    return { type: 'InvariantViolation', message: 'Valeur de retour non finie (' + String(ret) + ') détectée par le fuzzer' };
  }
  if (ret && typeof ret === 'object') {
    for (const [k, v] of Object.entries(ret)) {
      if (typeof v === 'number' && !Number.isFinite(v)) {
        return { type: 'InvariantViolation', message: 'Champ numérique non fini retourné (' + k + '=' + String(v) + ')' };
      }
      if (/total|amount|balance|price|subtotal|tax/i.test(k) && typeof v === 'number' && v < 0 && hasFiniteInputsOnly(args)) {
        return { type: 'InvariantViolation', message: 'Invariant financier violé: ' + k + ' négatif (' + v + ')' };
      }
    }
  }
  return null;
}

const mod = await import(targetUrl);
let targetFn = mod[config.targetFunction];
if (typeof targetFn !== 'function' && mod.default && typeof mod.default === 'function') {
  targetFn = mod.default;
}
if (typeof targetFn !== 'function' && mod.default && typeof mod.default[config.targetFunction] === 'function') {
  targetFn = mod.default[config.targetFunction].bind(mod.default);
}
if (typeof targetFn !== 'function') {
  for (const val of Object.values(mod)) {
    if (typeof val === 'function') {
      targetFn = val;
      break;
    }
  }
}

if (typeof targetFn !== 'function') {
  console.log('__JEDI_FUZZ_REPORT__:' + JSON.stringify({
    error: 'Fonction cible non exportée ou introuvable: ' + config.targetFunction,
  }));
  process.exit(0);
}

function runSingle(args) {
  try {
    const cloned = args.map(cloneVal);
    const ret = targetFn(...cloned);
    if (ret && typeof ret.then === 'function') {
      return { ok: true, asyncSkipped: true };
    }
    const anomaly = checkReturnAnomaly(ret, args);
    if (anomaly) {
      return { ok: false, errorType: anomaly.type, errorMessage: anomaly.message, stackTrace: '' };
    }
    return { ok: true };
  } catch (err) {
    return {
      ok: false,
      errorType: err?.name || 'Error',
      errorMessage: err?.message || String(err),
      stackTrace: typeof err?.stack === 'string' ? err.stack.split('\\n').slice(0, 6).join('\\n') : '',
    };
  }
}

// Delta-debugging / Binary-search automatic shrinker (Section 5.2)
function shrinkValue(val, testCandidate) {
  let best = val;
  let steps = 0;

  if (typeof best === 'number' && Number.isFinite(best)) {
    for (const quick of [0, 1, -1]) {
      if (quick !== best && testCandidate(quick)) {
        best = quick;
        steps++;
        if (best === 0) return { value: best, steps };
      }
    }
    let lo = 0;
    let hi = best;
    for (let i = 0; i < 12; i++) {
      const mid = Math.trunc((lo + hi) / 2);
      if (mid === hi || mid === lo) break;
      if (testCandidate(mid)) {
        best = mid;
        hi = mid;
        steps++;
      } else {
        lo = mid;
      }
    }
    return { value: best, steps };
  }

  if (typeof best === 'string' && best.length > 0) {
    if (testCandidate('')) return { value: '', steps: steps + 1 };
    let changed = true;
    while (changed && best.length > 1 && steps < 25) {
      changed = false;
      const half = Math.max(1, Math.floor(best.length / 2));
      const left = best.slice(0, half);
      const right = best.slice(half);
      if (testCandidate(left)) {
        best = left;
        steps++;
        changed = true;
      } else if (testCandidate(right)) {
        best = right;
        steps++;
        changed = true;
      } else {
        const shorter = best.slice(0, best.length - 1);
        if (testCandidate(shorter)) {
          best = shorter;
          steps++;
          changed = true;
        }
      }
    }
    return { value: best, steps };
  }

  if (Array.isArray(best)) {
    if (best.length > 0 && testCandidate([])) return { value: [], steps: steps + 1 };
    let idx = 0;
    while (idx < best.length && steps < 30) {
      const without = best.filter((_, i) => i !== idx);
      if (testCandidate(without)) {
        best = without;
        steps++;
      } else {
        idx++;
      }
    }
    for (let i = 0; i < best.length && steps < 45; i++) {
      const sub = shrinkValue(best[i], (cand) => {
        const next = best.slice();
        next[i] = cand;
        return testCandidate(next);
      });
      if (sub.steps > 0) {
        best = best.slice();
        best[i] = sub.value;
        steps += sub.steps;
      }
    }
    return { value: best, steps };
  }

  if (best && typeof best === 'object') {
    const keys = Object.keys(best);
    for (const k of keys) {
      if (steps >= 30) break;
      const without = { ...best };
      delete without[k];
      if (testCandidate(without)) {
        best = without;
        steps++;
      }
    }
    for (const k of Object.keys(best)) {
      if (steps >= 45) break;
      const sub = shrinkValue(best[k], (cand) => testCandidate({ ...best, [k]: cand }));
      if (sub.steps > 0) {
        best = { ...best, [k]: sub.value };
        steps += sub.steps;
      }
    }
    return { value: best, steps };
  }

  return { value: best, steps };
}

function normalizeErrSig(msg) {
  return String(msg || '').replace(/-?\\d+(?:\\.\\d+)?/g, '#').slice(0, 80);
}

function shrinkArgs(originalArgs, targetErrType, targetErrMsg) {
  let best = originalArgs.map(cloneVal);
  let totalSteps = 0;
  const targetMsgSig = normalizeErrSig(targetErrMsg);
  for (let i = 0; i < best.length; i++) {
    const res = shrinkValue(best[i], (cand) => {
      const next = best.map(cloneVal);
      next[i] = cand;
      const r = runSingle(next);
      return !r.ok && r.errorType === targetErrType && normalizeErrSig(r.errorMessage) === targetMsgSig;
    });
    if (res.steps > 0) {
      best[i] = res.value;
      totalSteps += res.steps;
    }
  }
  return { minimized: best, steps: totalSteps };
}

// Activate real V8 precise coverage via node:inspector
const session = new inspector.Session();
session.connect();
const post = (method, params) =>
  new Promise((resolve, reject) =>
    session.post(method, params || {}, (err, res) => (err ? reject(err) : resolve(res))),
  );

await post('Profiler.enable');
await post('Profiler.startPreciseCoverage', { callCount: true, detailed: true });

async function collectHitLines() {
  const { result } = await post('Profiler.takePreciseCoverage');
  const lines = new Set();
  for (const script of result) {
    if (script.url !== targetUrl) continue;
    for (const fn of script.functions) {
      for (const range of fn.ranges) {
        if (range.count > 0) {
          const startL = offsetToLine(range.startOffset);
          const endL = offsetToLine(Math.max(range.startOffset, range.endOffset - 1));
          for (let l = startL; l <= endL; l++) {
            const txt = (sourceLines[l - 1] || '').trim();
            if (txt && !txt.startsWith('//') && !txt.startsWith('/*') && !txt.startsWith('*') && txt !== '{' && txt !== '}') {
              lines.add(l);
            }
          }
        }
      }
    }
  }
  return lines;
}

const executableLines = [];
for (let i = 0; i < sourceLines.length; i++) {
  const t = sourceLines[i].trim();
  if (!t || t.startsWith('//') || t.startsWith('/*') || t.startsWith('*') || t.startsWith('import ') || t.startsWith('interface ') || t.startsWith('type ') || t === '{' || t === '}') continue;
  executableLines.push(i + 1);
}
const execSet = new Set(executableLines);

const startTime = Date.now();
const budgetMs = Math.max(400, Math.min(config.budgetMs || 2500, 10000));
const maxExecutions = Math.max(40, Math.min(config.maxExecutions || 450, 2000));

const corpus = [];
const interestingSeeds = [];
const globalHitLines = new Set();
const seenFailures = new Map();
const counterExamples = [];
const coverageTimeline = [];

let totalExecutions = 0;
let execsSinceLastGain = 0;
let plateausDetected = 0;

function computeLinePct() {
  if (execSet.size === 0) return 0;
  let hits = 0;
  for (const l of globalHitLines) if (execSet.has(l)) hits++;
  return Math.round((hits / execSet.size) * 1000) / 10;
}

async function evaluateSeed(args, source) {
  totalExecutions++;
  const res = runSingle(args);
  const batchLines = await collectHitLines();
  let gained = 0;
  for (const l of batchLines) {
    if (!globalHitLines.has(l)) {
      globalHitLines.add(l);
      gained++;
    }
  }

  if (gained > 0 || corpus.length < 4) {
    corpus.push({ args: args.map(cloneVal), source, linesCovered: batchLines.size });
    if (gained > 0) {
      execsSinceLastGain = 0;
      interestingSeeds.push({ input: args.map(cloneVal), source, linesCovered: batchLines.size });
      coverageTimeline.push({ execs: totalExecutions, linePct: computeLinePct(), corpusSize: corpus.length });
    }
  } else {
    execsSinceLastGain++;
    if (execsSinceLastGain === 60) {
      plateausDetected++;
    }
  }

  if (!res.ok) {
    const sig = res.errorType + ':' + String(res.errorMessage || '').slice(0, 80);
    if (!seenFailures.has(sig) && counterExamples.length < 8) {
      seenFailures.set(sig, true);
      const shrunk = shrinkArgs(args, res.errorType, res.errorMessage);
      counterExamples.push({
        id: 'FUZZ-CE-' + String(counterExamples.length + 1).padStart(2, '0'),
        originalInput: JSON.parse(safeSerialize(args)),
        minimizedInput: JSON.parse(safeSerialize(shrunk.minimized)),
        shrinkSteps: shrunk.steps,
        errorType: res.errorType,
        errorMessage: res.errorMessage,
        stackTrace: res.stackTrace || '',
        lineHitCount: batchLines.size,
        discoveredAtMs: Date.now() - startTime,
        source,
      });
    }
  }
}

// Phase 1: Evaluate persisted CAS corpus + constraint solver + dictionary seeds
for (const item of config.initialSeeds) {
  if (Date.now() - startTime > budgetMs || totalExecutions >= maxExecutions) break;
  await evaluateSeed(item.args, item.source);
}

// Phase 2: Coverage-guided greybox mutation loop
while (Date.now() - startTime < budgetMs && totalExecutions < maxExecutions) {
  const parent = corpus.length > 0 ? corpus[randInt(corpus.length)] : { args: [0] };
  const mutated = mutateArgs(parent.args, config.dict);
  await evaluateSeed(mutated, 'mutator');
}

await post('Profiler.stopPreciseCoverage');
session.disconnect();

const durationMs = Math.max(1, Date.now() - startTime);
const coveredLines = Array.from(globalHitLines).filter((l) => execSet.has(l)).sort((a, b) => a - b);
const uncoveredLines = executableLines.filter((l) => !globalHitLines.has(l));
if (coverageTimeline.length === 0 || coverageTimeline[coverageTimeline.length - 1].execs !== totalExecutions) {
  coverageTimeline.push({ execs: totalExecutions, linePct: computeLinePct(), corpusSize: corpus.length });
}

console.log('__JEDI_FUZZ_REPORT__:' + JSON.stringify({
  durationMs,
  totalExecutions,
  execsPerSecond: Math.round((totalExecutions / durationMs) * 1000),
  corpusFinalSize: corpus.length,
  peakLineCoveragePct: computeLinePct(),
  coveredLines,
  uncoveredLines,
  plateausDetected,
  counterExamples,
  interestingSeeds: interestingSeeds.slice(0, 32),
  coverageTimeline: coverageTimeline.slice(0, 40),
}));
`;
}

function buildPythonGreyboxWorkerScript(): string {
  return `import ast, copy, json, math, os, random, sys, time, traceback
import target_module

with open('fuzz_config.json', 'r', encoding='utf-8') as f:
    config = json.load(f)

target_abs = os.path.abspath('target_module.py')
with open(target_abs, 'r', encoding='utf-8') as f:
    src_text = f.read()

exec_lines = set()
try:
    tree = ast.parse(src_text)
    for node in ast.walk(tree):
        if isinstance(node, ast.stmt) and hasattr(node, 'lineno'):
            exec_lines.add(node.lineno)
except Exception:
    pass

rng = random.Random(int(config.get('seed', 42)))
target_fn = getattr(target_module, config['targetFunction'], None)
if not callable(target_fn):
    for name in dir(target_module):
        if not name.startswith('_'):
            cand = getattr(target_module, name)
            if callable(cand):
                target_fn = cand
                break

if not callable(target_fn):
    print('__JEDI_FUZZ_REPORT__:' + json.dumps({'error': 'Fonction cible introuvable: ' + config['targetFunction']}))
    sys.exit(0)

def mutate_val(val, d, depth=0):
    if depth > 3:
        return val
    r = rng.random()
    if isinstance(val, bool):
        return not val
    if isinstance(val, (int, float)):
        if r < 0.15:
            return float('nan')
        if r < 0.25:
            return float('inf') if r < 0.2 else float('-inf')
        if r < 0.45 and d['numbers']:
            return rng.choice(d['numbers'])
        if r < 0.65:
            return -val
        return val + rng.randint(-10, 10)
    if isinstance(val, str):
        if r < 0.35 and d['strings']:
            return rng.choice(d['strings'])
        if r < 0.5:
            return ''
        if r < 0.7:
            return val + val
        return val + rng.choice(['\\x00', '../', '-1', 'NaN'])
    if isinstance(val, list):
        cp = copy.deepcopy(val)
        if not cp:
            cp.append(rng.choice(d['numbers']) if d['numbers'] else 0)
            return cp
        if r < 0.3:
            cp.pop(rng.randrange(len(cp)))
            return cp
        idx = rng.randrange(len(cp))
        cp[idx] = mutate_val(cp[idx], d, depth + 1)
        return cp
    if isinstance(val, dict):
        cp = copy.deepcopy(val)
        if not cp:
            k = rng.choice(d['objectKeys']) if d['objectKeys'] else 'value'
            cp[k] = -1
            return cp
        k = rng.choice(list(cp.keys()))
        if r < 0.15:
            del cp[k]
        else:
            cp[k] = mutate_val(cp[k], d, depth + 1)
        return cp
    return rng.choice(d['numbers']) if d['numbers'] else 0

def run_single(args):
    hit = set()
    def tracer(frame, event, arg):
        if event == 'line' and os.path.abspath(frame.f_code.co_filename) == target_abs:
            hit.add(frame.f_lineno)
        return tracer
    sys.settrace(tracer)
    try:
        ret = target_fn(*copy.deepcopy(args))
        sys.settrace(None)
        if isinstance(ret, float) and (math.isnan(ret) or math.isinf(ret)):
            return False, 'InvariantViolation', f'Valeur flottante non finie retournée: {ret}', '', hit
        return True, '', '', '', hit
    except Exception as e:
        sys.settrace(None)
        return False, type(e).__name__, str(e), ''.join(traceback.format_exc().splitlines()[-5:]), hit

def shrink_val(val, check_fn):
    best = val
    steps = 0
    if isinstance(best, (int, float)) and not isinstance(best, bool) and math.isfinite(best):
        for q in (0, 1, -1):
            if q != best and check_fn(q):
                best = q
                steps += 1
                if best == 0:
                    return best, steps
        lo, hi = 0, best
        for _ in range(10):
            mid = int((lo + hi) / 2)
            if mid == hi or mid == lo:
                break
            if check_fn(mid):
                best = mid
                hi = mid
                steps += 1
            else:
                lo = mid
        return best, steps
    if isinstance(best, str) and best:
        if check_fn(''):
            return '', steps + 1
        while len(best) > 1 and steps < 20:
            half = max(1, len(best) // 2)
            if check_fn(best[:half]):
                best = best[:half]
                steps += 1
            elif check_fn(best[half:]):
                best = best[half:]
                steps += 1
            else:
                break
        return best, steps
    if isinstance(best, list):
        if best and check_fn([]):
            return [], steps + 1
        i = 0
        while i < len(best) and steps < 25:
            cand = best[:i] + best[i+1:]
            if check_fn(cand):
                best = cand
                steps += 1
            else:
                i += 1
        return best, steps
    return best, steps

import re as _re
def norm_err_sig(msg):
    return _re.sub(r'-?\\d+(?:\\.\\d+)?', '#', str(msg or ''))[:80]

def shrink_args(args, err_type, err_msg):
    best = copy.deepcopy(args)
    total_steps = 0
    target_sig = norm_err_sig(err_msg)
    for i in range(len(best)):
        def check(c):
            nxt = copy.deepcopy(best)
            nxt[i] = c
            ok, et, em, _, _ = run_single(nxt)
            return (not ok) and et == err_type and norm_err_sig(em) == target_sig
        b, st = shrink_val(best[i], check)
        if st > 0:
            best[i] = b
            total_steps += st
    return best, total_steps

def sanitize_json(v):
    if isinstance(v, float) and not math.isfinite(v):
        return str(v)
    if isinstance(v, list):
        return [sanitize_json(x) for x in v]
    if isinstance(v, dict):
        return {str(k): sanitize_json(val) for k, val in v.items()}
    return v

start = time.perf_counter()
budget_s = max(0.4, min(config.get('budgetMs', 2500) / 1000.0, 10.0))
max_execs = max(40, min(config.get('maxExecutions', 450), 2000))
d = config['dict']

corpus = []
interesting = []
global_hits = set()
seen_failures = set()
counter_examples = []
timeline = []
total_execs = 0
since_gain = 0
plateaus = 0

def pct():
    if not exec_lines:
        return 0.0
    return round((len(global_hits & exec_lines) / len(exec_lines)) * 100.0, 1)

def eval_seed(args, src_label):
    global total_execs, since_gain, plateaus
    total_execs += 1
    ok, et, em, tb, hits = run_single(args)
    gained = len(hits - global_hits)
    global_hits.update(hits)
    if gained > 0 or len(corpus) < 4:
        corpus.append({'args': copy.deepcopy(args), 'source': src_label, 'linesCovered': len(hits)})
        if gained > 0:
            since_gain = 0
            interesting.append({'input': sanitize_json(args), 'source': src_label, 'linesCovered': len(hits)})
            timeline.append({'execs': total_execs, 'linePct': pct(), 'corpusSize': len(corpus)})
    else:
        since_gain += 1
        if since_gain == 60:
            plateaus += 1
    if not ok:
        sig = f'{et}:{em[:80]}'
        if sig not in seen_failures and len(counter_examples) < 8:
            seen_failures.add(sig)
            minimized, steps = shrink_args(args, et, em)
            counter_examples.append({
                'id': f'FUZZ-CE-{len(counter_examples)+1:02d}',
                'originalInput': sanitize_json(args),
                'minimizedInput': sanitize_json(minimized),
                'shrinkSteps': steps,
                'errorType': et,
                'errorMessage': em,
                'stackTrace': tb,
                'lineHitCount': len(hits),
                'discoveredAtMs': round((time.perf_counter() - start) * 1000),
                'source': src_label,
            })

for item in config['initialSeeds']:
    if (time.perf_counter() - start) > budget_s or total_execs >= max_execs:
        break
    eval_seed(item['args'], item['source'])

while (time.perf_counter() - start) < budget_s and total_execs < max_execs:
    parent = rng.choice(corpus)['args'] if corpus else [0]
    mut = copy.deepcopy(parent)
    if mut:
        idx = rng.randrange(len(mut))
        mut[idx] = mutate_val(mut[idx], d, 0)
    eval_seed(mut, 'mutator')

dur_ms = max(1, round((time.perf_counter() - start) * 1000))
covered = sorted(global_hits & exec_lines)
uncovered = sorted(exec_lines - global_hits)
if not timeline or timeline[-1]['execs'] != total_execs:
    timeline.append({'execs': total_execs, 'linePct': pct(), 'corpusSize': len(corpus)})

print('__JEDI_FUZZ_REPORT__:' + json.dumps({
    'durationMs': dur_ms,
    'totalExecutions': total_execs,
    'execsPerSecond': round((total_execs / dur_ms) * 1000),
    'corpusFinalSize': len(corpus),
    'peakLineCoveragePct': pct(),
    'coveredLines': covered,
    'uncoveredLines': uncovered,
    'plateausDetected': plateaus,
    'counterExamples': counter_examples,
    'interestingSeeds': interesting[:32],
    'coverageTimeline': timeline[:40],
}))
`;
}

async function runCCompiledFuzzer(params: {
  request: FuzzCampaignRequest;
  astSlice: AstSliceResult;
  dict: ReturnType<typeof buildConstraintDictionary>;
  seed: number;
  budgetMs: number;
  maxExecutions: number;
  store: JediStore | null;
}): Promise<FuzzCampaignReport> {
  const { request, astSlice, dict, seed, budgetMs, maxExecutions, store } = params;
  const runDir = path.join(os.tmpdir(), 'jedi-cfuzz', crypto.randomUUID());
  await fs.mkdir(runDir, { recursive: true });
  const start = Date.now();
  const fnName = astSlice.targetFunction || request.targetFunction;

  const emptyReport = (note?: string): FuzzCampaignReport => ({
    targetFunction: request.targetFunction,
    language: 'c',
    seed,
    durationMs: Date.now() - start,
    totalExecutions: 0,
    execsPerSecond: 0,
    corpusInitialSize: 0,
    corpusFinalSize: 0,
    newSeedsPersisted: 0,
    constraintSeedsGenerated: 0,
    peakLineCoveragePct: 0,
    coveredLines: [],
    uncoveredLines: [],
    plateausDetected: 0,
    llmSeedsInjected: 0,
    counterExamples: [],
    coverageTimeline: note ? [] : [],
  });

  if (!astSlice.found || !/^[a-zA-Z_][a-zA-Z0-9_]*$/.test(fnName)) {
    await fs.rm(runDir, { recursive: true, force: true }).catch(() => undefined);
    return emptyReport();
  }

  const isCpp = isCppSourceCode(request.sourceCode);

  // Classify C/C++ parameters for native harness synthesis
  type CParamKind = 'int' | 'uint' | 'float' | 'cstr' | 'cppstr' | 'bytes' | 'ptr';
  const paramSpecs = astSlice.parameters.map((p) => {
    const t = p.typeHint.toLowerCase();
    let kind: CParamKind = 'int';
    if (isCpp && (t.includes('std::string') || /\bstring\b/.test(t)) && !t.includes('*')) {
      kind = 'cppstr';
    } else if (/\bchar\s*\*|\bconst\s+char\s*\*/.test(t) || (t.includes('char') && t.includes('*'))) {
      kind = 'cstr';
    } else if (/(?:uint8_t|byte|void)\s*\*|\bconst\s+(?:uint8_t|void)\s*\*/.test(t)) {
      kind = 'bytes';
    } else if (t.includes('*')) {
      kind = 'ptr';
    } else if (/\b(float|double)\b/.test(t)) {
      kind = 'float';
    } else if (/\b(size_t|unsigned|uint\d+_t)\b/.test(t)) {
      kind = 'uint';
    }
    return { name: p.name, typeHint: p.typeHint, kind };
  });

  // Avoid `main` collision if target defines main()
  const sanitizedC = request.sourceCode.replace(
    /\b(int|void)\s+main\s*\(/g,
    '$1 jedi_orig_main(',
  );

  // Build C/C++ fuzz driver using fork() + waitpid() so ASan/SIGSEGV/UBSan crashes in child don't abort parent
  const numPool = Array.from(
    new Set([
      0, 1, -1, 2, -2, 8, 16, 64, 255, 256, 1024, 65535, -32768, 2147483647, -2147483648,
      ...dict.numbers.filter((n) => Number.isInteger(n) && n >= -2147483648 && n <= 2147483647),
    ]),
  ).slice(0, 32);

  const strPool = Array.from(
    new Set([
      '', 'A', 'test', '0', '-1', '%s%s%s%n', '../../etc/passwd', "' OR 1=1--",
      'A'.repeat(64), 'A'.repeat(256), 'A'.repeat(1024),
      ...dict.strings.filter((s) => !s.includes('\0')).slice(0, 12),
    ]),
  );

  const paramSetupLines: string[] = [];
  const callArgs: string[] = [];
  paramSpecs.forEach((ps, idx) => {
    if (ps.kind === 'cppstr') {
      paramSetupLines.push(
        `char _sbuf_${idx}[2048];`,
        `const char *base_${idx} = STR_POOL[(iter + ${idx}) % STR_POOL_LEN];`,
        `size_t blen_${idx} = strlen(base_${idx});`,
        `if (iter >= STR_POOL_LEN) {`,
        `  size_t mlen = (rng_next(&rng) % 1500) + 1;`,
        `  for (size_t k = 0; k < mlen; k++) _sbuf_${idx}[k] = (char)('A' + (rng_next(&rng) % 26));`,
        `  _sbuf_${idx}[mlen] = '\\0';`,
        `} else {`,
        `  memcpy(_sbuf_${idx}, base_${idx}, blen_${idx} < 2047 ? blen_${idx} + 1 : 2047);`,
        `  _sbuf_${idx}[2047] = '\\0';`,
        `}`,
        `std::string _cppstr_${idx}(_sbuf_${idx});`,
      );
      callArgs.push(`_cppstr_${idx}`);
    } else if (ps.kind === 'cstr') {
      paramSetupLines.push(
        `char _sbuf_${idx}[2048];`,
        `int _is_null_${idx} = (iter == 1 || (iter > 12 && (rng_next(&rng) % 29 == 0)));`,
        `if (!_is_null_${idx}) {`,
        `  const char *base = STR_POOL[(iter + ${idx}) % STR_POOL_LEN];`,
        `  size_t blen = strlen(base);`,
        `  if (iter >= STR_POOL_LEN) {`,
        `    size_t mlen = (rng_next(&rng) % 1500) + 1;`,
        `    for (size_t k = 0; k < mlen; k++) _sbuf_${idx}[k] = (char)('A' + (rng_next(&rng) % 26));`,
        `    _sbuf_${idx}[mlen] = '\\0';`,
        `  } else {`,
        `    memcpy(_sbuf_${idx}, base, blen < 2047 ? blen + 1 : 2047);`,
        `    _sbuf_${idx}[2047] = '\\0';`,
        `  }`,
        `}`,
      );
      callArgs.push(`_is_null_${idx} ? NULL : _sbuf_${idx}`);
    } else if (ps.kind === 'bytes' || ps.kind === 'ptr') {
      paramSetupLines.push(
        `uint8_t _bbuf_${idx}[2048];`,
        `int _bnull_${idx} = (iter == 2 || (iter > 14 && (rng_next(&rng) % 31 == 0)));`,
        `memset(_bbuf_${idx}, (int)(rng_next(&rng) & 0xff), sizeof(_bbuf_${idx}));`,
        `if (iter > 0 && iter < STR_POOL_LEN) { memcpy(_bbuf_${idx}, STR_POOL[iter % STR_POOL_LEN], strlen(STR_POOL[iter % STR_POOL_LEN])); }`,
      );
      callArgs.push(`_bnull_${idx} ? NULL : (${ps.typeHint.includes('*') ? ps.typeHint : 'void *'})_bbuf_${idx}`);
    } else if (ps.kind === 'float') {
      const baseType = ps.typeHint.replace(/\bconst\b|&/g, '').trim() || 'double';
      paramSetupLines.push(
        `${baseType} _fval_${idx} = (${baseType})NUM_POOL[(iter + ${idx}) % NUM_POOL_LEN] / 3.0;`,
      );
      callArgs.push(`_fval_${idx}`);
    } else {
      const baseType = ps.typeHint.replace(/\bconst\b|&/g, '').trim() || 'long long';
      paramSetupLines.push(
        `${baseType} _ival_${idx} = (${baseType})((iter < NUM_POOL_LEN) ? NUM_POOL[(iter + ${idx}) % NUM_POOL_LEN] : (long long)(int32_t)rng_next(&rng));`,
      );
      callArgs.push(`_ival_${idx}`);
    }
  });

  const targetFilename = isCpp ? 'target_fuzz.cpp' : 'target_fuzz.c';
  const driverFilename = isCpp ? '_jedi_c_fuzz.cpp' : '_jedi_c_fuzz.c';
  const maxCExecs = Math.min(maxExecutions, 120);
  const cDriver = `#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <sys/wait.h>
#include <unistd.h>
${isCpp ? '#include <string>\n' : ''}
#include "${targetFilename}"

static uint32_t rng_next(uint32_t *state) {
  uint32_t x = *state;
  x ^= x << 13;
  x ^= x >> 17;
  x ^= x << 5;
  *state = x;
  return x;
}

static const long long NUM_POOL[] = { ${numPool.join(', ')} };
static const int NUM_POOL_LEN = ${numPool.length};
static const char *STR_POOL[] = { ${strPool.map((s) => JSON.stringify(s)).join(', ')} };
static const int STR_POOL_LEN = ${strPool.length};

static void run_iteration(int iter, uint32_t seed_val) {
  uint32_t rng = seed_val ^ (uint32_t)(iter * 2654435761u);
  ${paramSetupLines.join('\n  ')}
  alarm(1);
  ${fnName}(${callArgs.join(', ')});
  alarm(0);
}

int main(void) {
  int total_execs = 0;
  int crashes = 0;
  int max_iters = ${maxCExecs};
  uint32_t base_seed = ${Math.trunc(seed) >>> 0}u;

  for (int iter = 0; iter < max_iters; iter++) {
    total_execs++;
    fflush(NULL);
    pid_t pid = fork();
    if (pid == 0) {
      freopen("/dev/null", "w", stdout);
      run_iteration(iter, base_seed);
      exit(0);
    } else if (pid > 0) {
      int status = 0;
      waitpid(pid, &status, 0);
      int sig = WIFSIGNALED(status) ? WTERMSIG(status) : 0;
      int is_timeout = (sig == SIGALRM);
      int crashed = WIFSIGNALED(status) && !is_timeout;
      if (is_timeout) {
        printf("__JEDI_C_TIMEOUT__:%d\\n", iter);
        fflush(stdout);
      } else if (crashed && crashes < 8) {
        crashes++;
        int code = WIFEXITED(status) ? WEXITSTATUS(status) : 0;
        printf("__JEDI_C_CE__:%d:%d:%d\\n", iter, sig, code);
        fflush(stdout);
      }
    }
  }
  printf("__JEDI_C_DONE__:%d:%d\\n", total_execs, crashes);
  return 0;
}
`;

  try {
    const targetCPath = resolveSafePath(runDir, targetFilename);
    const driverCPath = resolveSafePath(runDir, driverFilename);
    await fs.writeFile(targetCPath, sanitizedC, 'utf8');
    await fs.writeFile(driverCPath, cDriver, 'utf8');

    const env = {
      ...buildSanitizedEnv(runDir, undefined, request.options, null),
      ASAN_OPTIONS: 'abort_on_error=1:detect_leaks=0:symbolize=0',
      UBSAN_OPTIONS: 'halt_on_error=1:abort_on_error=1:print_stacktrace=0',
    };
    let compiled = false;
    const compiler = isCpp ? 'g++' : 'gcc';
    const stdFlags = isCpp ? ['-std=c++17'] : [];
    for (const san of [
      ['-fsanitize=address,undefined'],
      ['-fsanitize=undefined'],
      [],
    ]) {
      try {
        await execFileAsync(
          compiler,
          [...stdFlags, '-O1', '-g', '-fprofile-arcs', '-ftest-coverage', ...san, driverFilename, '-o', '_jedi_c_fuzz_bin', '-lm'],
          { cwd: runDir, env, timeout: 8000, maxBuffer: 2 * 1024 * 1024 },
        );
        compiled = true;
        break;
      } catch {
        // retry with lighter sanitizer flags
      }
    }

    if (!compiled) {
      return emptyReport();
    }

    let outText = '';
    try {
      const runRes = await execFileAsync('./_jedi_c_fuzz_bin', [], {
        cwd: runDir,
        env,
        timeout: Math.max(3000, budgetMs + 4000),
        maxBuffer: 2 * 1024 * 1024,
      });
      outText = `${runRes.stdout}\n${runRes.stderr}`;
    } catch (err: unknown) {
      const e = err as { stdout?: string; stderr?: string };
      outText = `${e.stdout || ''}\n${e.stderr || ''}`;
    }

    // Also collect gcov coverage for target_fuzz.c / target_fuzz.cpp
    const coveredLines: number[] = [];
    const uncoveredLines: number[] = [];
    let peakPct = 0;
    try {
      const fuzzFiles = await fs.readdir(runDir);
      const gcdaOrGcno =
        fuzzFiles.find((f) => f.endsWith('.gcda')) ||
        fuzzFiles.find((f) => f.endsWith('.gcno')) ||
        driverFilename;
      await execFileAsync('gcov', [gcdaOrGcno], { cwd: runDir, env, timeout: 3000 });
      const gcovRaw = await fs.readFile(path.join(runDir, `${targetFilename}.gcov`), 'utf8').catch(() => '');
      if (gcovRaw) {
        let totalExec = 0;
        for (const line of gcovRaw.split(/\r?\n/)) {
          const m = line.match(/^\s*([^:]+):\s*(\d+):/);
          if (!m) continue;
          const cnt = m[1].trim();
          const ln = parseInt(m[2], 10);
          if (ln <= 0 || cnt === '-') continue;
          totalExec++;
          if (cnt === '#####' || cnt === '=====') uncoveredLines.push(ln);
          else coveredLines.push(ln);
        }
        if (totalExec > 0) peakPct = Math.round((coveredLines.length / totalExec) * 1000) / 10;
      }
    } catch {
      // gcov optional
    }

    const doneMatch = outText.match(/__JEDI_C_DONE__:(\d+):(\d+)/);
    const totalExecutions = doneMatch ? parseInt(doneMatch[1], 10) : maxCExecs;
    const ceMatches = Array.from(outText.matchAll(/__JEDI_C_CE__:(\d+):(\d+):(\d+)/g));

    const counterExamples: FuzzCounterExample[] = ceMatches.slice(0, 6).map((m, idx) => {
      const iter = parseInt(m[1], 10);
      const sig = parseInt(m[2], 10);
      const code = parseInt(m[3], 10);
      const deterministicPoolOnly = iter < Math.min(numPool.length, strPool.length);
      const reproInput = deterministicPoolOnly
        ? paramSpecs.map((ps, pIdx) => {
            if (ps.kind === 'cstr' || ps.kind === 'bytes' || ps.kind === 'ptr') {
              if (iter === 1 && ps.kind === 'cstr') return null;
              if (iter === 2 && (ps.kind === 'bytes' || ps.kind === 'ptr')) return null;
              return strPool[(iter + pIdx) % strPool.length] ?? null;
            }
            return numPool[(iter + pIdx) % numPool.length] ?? iter;
          })
        : { seed: Math.trunc(seed) >>> 0, iter, note: 'Entrée PRNG non minimisée — rejouer avec cette paire (seed, iter).' };
      const serialized = JSON.stringify(reproInput);
      const seedHash = crypto.createHash('sha256').update(`${Math.trunc(seed) >>> 0}:${iter}:${serialized}`).digest('hex').slice(0, 16);
      const errLabel =
        sig === 11
          ? 'SIGSEGV (Segmentation Fault)'
          : sig === 6
            ? 'SIGABRT / ASan / UBSan'
            : sig === 8
              ? 'SIGFPE (Division par zéro)'
              : `Crash natif (signal=${sig}, exit=${code})`;

      if (store) {
        store.putCasObject(serialized, 'counter_example');
        store.saveCorpusSeed({
          projectName: request.projectName,
          targetFunction: request.targetFunction,
          language: 'c',
          source: 'c_asan_fuzzer',
          linesCovered: coveredLines.length,
          input: reproInput,
        });
      }

      return {
        id: `FUZZ-C-${String(idx + 1).padStart(2, '0')}`,
        originalInput: reproInput,
        minimizedInput: reproInput,
        shrinkSteps: 0,
        errorType: errLabel,
        errorMessage: `${errLabel} déclenché à l'itération C #${iter} sur ${fnName} (seed=${Math.trunc(seed) >>> 0}, non minimisé)`,
        lineHitCount: coveredLines.length,
        discoveredAtMs: Math.max(1, Date.now() - start),
        source: 'c_asan_fuzzer',
        seedHash,
      };
    });

    const durMs = Math.max(1, Date.now() - start);
    return {
      targetFunction: request.targetFunction,
      language: 'c',
      seed,
      durationMs: durMs,
      totalExecutions,
      execsPerSecond: Math.round((totalExecutions / durMs) * 1000),
      corpusInitialSize: numPool.length + strPool.length,
      corpusFinalSize: numPool.length + strPool.length + counterExamples.length,
      newSeedsPersisted: counterExamples.length,
      constraintSeedsGenerated: dict.numbers.length,
      peakLineCoveragePct: peakPct,
      coveredLines,
      uncoveredLines,
      plateausDetected: 0,
      llmSeedsInjected: 0,
      counterExamples,
      coverageTimeline: [{ execs: totalExecutions, linePct: peakPct, corpusSize: numPool.length }],
    };
  } finally {
    await fs.rm(runDir, { recursive: true, force: true }).catch(() => undefined);
  }
}

export async function runCoverageGuidedFuzzing(
  request: FuzzCampaignRequest,
): Promise<FuzzCampaignReport> {
  const seed = request.seed ?? request.options?.randomSeed ?? 42;
  const budgetMs = request.budgetMs ?? 2200;
  const maxExecutions = request.maxExecutions ?? 400;
  const store = request.store === undefined ? getJediStore() : request.store;

  const astSlice =
    request.astSlice ??
    (await sliceProgramAst({
      language: request.language,
      sourceCode: request.sourceCode,
      targetFunction: request.targetFunction,
    }));

  if (request.language === 'c') {
    const dict = buildConstraintDictionary(astSlice);
    return runCCompiledFuzzer({
      request,
      astSlice,
      dict,
      seed,
      budgetMs,
      maxExecutions,
      store,
    });
  }

  if (request.language !== 'typescript' && request.language !== 'javascript' && request.language !== 'python') {
    return {
      targetFunction: request.targetFunction,
      language: request.language,
      seed,
      durationMs: 0,
      totalExecutions: 0,
      execsPerSecond: 0,
      corpusInitialSize: 0,
      corpusFinalSize: 0,
      newSeedsPersisted: 0,
      constraintSeedsGenerated: 0,
      peakLineCoveragePct: 0,
      coveredLines: [],
      uncoveredLines: [],
      plateausDetected: 0,
      llmSeedsInjected: 0,
      counterExamples: [],
      coverageTimeline: [],
    };
  }

  const dict = buildConstraintDictionary(astSlice);
  const generatedSeeds = synthesizeInitialSeeds(astSlice, dict);
  const constraintSeedsGenerated = generatedSeeds.filter((s) => s.source === 'constraint_solver').length;

  // Load persisted continuous fuzzing seeds from SQLite/CAS corpus
  const persistedSeeds = store
    ? store.loadCorpusSeeds(request.projectName, request.targetFunction, request.language, 32)
    : [];

  const initialSeeds: Array<{ source: 'dictionary' | 'constraint_solver' | 'cas_corpus' | 'llm_seed'; args: unknown[] }> = [
    ...persistedSeeds
      .filter((s) => Array.isArray(s.input))
      .map((s) => ({ source: 'cas_corpus' as const, args: s.input as unknown[] })),
    ...(request.extraSeeds ?? [])
      .filter((s) => Array.isArray(s))
      .map((s) => ({ source: 'llm_seed' as const, args: s as unknown[] })),
    ...generatedSeeds,
  ];

  const sandboxId = crypto.randomUUID();
  const runDir = path.join(os.tmpdir(), 'jedi-fuzz-sandboxes', sandboxId);
  await fs.mkdir(runDir, { recursive: true });

  const env = buildSanitizedEnv(
    runDir,
    request.language === 'python' ? undefined : '--max-old-space-size=256',
    request.options,
    null,
  );

  try {
    const targetFilename =
      request.language === 'python'
        ? 'target_module.py'
        : request.language === 'typescript'
          ? 'target.ts'
          : 'target.mjs';

    const targetPath = resolveSafePath(runDir, targetFilename);
    await fs.writeFile(targetPath, request.sourceCode, 'utf8');
    await fs.chmod(targetPath, 0o444);

    await fs.writeFile(
      resolveSafePath(runDir, 'fuzz_config.json'),
      JSON.stringify({
        targetFilename,
        targetFunction: astSlice.targetFunction || request.targetFunction,
        seed,
        budgetMs,
        maxExecutions,
        dict,
        initialSeeds,
      }),
      'utf8',
    );

    let cmd = 'node';
    let args: string[] = [];

    if (request.language === 'python') {
      await fs.writeFile(resolveSafePath(runDir, '_jedi_fuzz_worker.py'), buildPythonGreyboxWorkerScript(), 'utf8');
      cmd = 'python3';
      args = ['_jedi_fuzz_worker.py'];
    } else {
      await fs.writeFile(
        resolveSafePath(runDir, 'package.json'),
        JSON.stringify({ name: 'jedi-fuzz-run', private: true, type: 'module' }),
        'utf8',
      );
      await fs.writeFile(resolveSafePath(runDir, '_jedi_fuzz_worker.mjs'), buildNodeGreyboxWorkerScript(), 'utf8');
      cmd = 'node';
      args = ['_jedi_fuzz_worker.mjs'];
    }

    // Run confined in Linux namespaces + rlimits
    const cpuSec = Math.max(4, Math.ceil((budgetMs + 4000) / 1000));
    const isolateNetwork = request.options?.blockNetwork !== false && isSandboxNetworkIsolationEnabled();
    const canUnshare = await supportsLinuxUnshare();
    const useUnshare = canUnshare;
    let execCmd = '/bin/sh';
    let execArgs = [
      '-c',
      `ulimit -t ${cpuSec} 2>/dev/null || true; ulimit -f 32768 2>/dev/null || true; ulimit -n 128 2>/dev/null || true; exec "$@"`,
      'jedi-fuzz',
      cmd,
      ...args,
    ];

    if (useUnshare) {
      execArgs = [...buildUnshareArgs({ isolateNetwork }), execCmd, ...execArgs];
      execCmd = 'unshare';
    }

    let stdout = '';
    try {
      const res = await execFileAsync(execCmd, execArgs, {
        cwd: runDir,
        env,
        timeout: budgetMs + 6000,
        maxBuffer: 4 * 1024 * 1024,
      });
      stdout = res.stdout;
    } catch (err: unknown) {
      const e = err as { stdout?: string; stderr?: string };
      stdout = e.stdout || '';
      // Retry directly only when unshare was used without network isolation
      // (never bypass a requested network isolation).
      if (!stdout.includes('__JEDI_FUZZ_REPORT__') && useUnshare && !isolateNetwork) {
        const retry = await execFileAsync(cmd, args, {
          cwd: runDir,
          env,
          timeout: budgetMs + 6000,
          maxBuffer: 4 * 1024 * 1024,
        }).catch((re: { stdout?: string }) => ({ stdout: re.stdout || '' }));
        stdout = retry.stdout;
      }
    }

    const reportLine = stdout
      .split(/\r?\n/)
      .find((l) => l.startsWith('__JEDI_FUZZ_REPORT__:'));

    if (!reportLine) {
      return {
        targetFunction: request.targetFunction,
        language: request.language,
        seed,
        durationMs: budgetMs,
        totalExecutions: 0,
        execsPerSecond: 0,
        corpusInitialSize: initialSeeds.length,
        corpusFinalSize: initialSeeds.length,
        newSeedsPersisted: 0,
        constraintSeedsGenerated,
        peakLineCoveragePct: 0,
        coveredLines: [],
        uncoveredLines: [],
        plateausDetected: 0,
        llmSeedsInjected: request.extraSeeds?.length ?? 0,
        counterExamples: [],
        coverageTimeline: [],
      };
    }

    const raw = JSON.parse(reportLine.slice('__JEDI_FUZZ_REPORT__:'.length)) as {
      error?: string;
      durationMs?: number;
      totalExecutions?: number;
      execsPerSecond?: number;
      corpusFinalSize?: number;
      peakLineCoveragePct?: number;
      coveredLines?: number[];
      uncoveredLines?: number[];
      plateausDetected?: number;
      counterExamples?: Array<Omit<FuzzCounterExample, 'seedHash'>>;
      interestingSeeds?: Array<{ input: unknown; source: string; linesCovered: number }>;
      coverageTimeline?: Array<{ execs: number; linePct: number; corpusSize: number }>;
    };

    let newSeedsPersisted = 0;
    if (store && Array.isArray(raw.interestingSeeds)) {
      for (const s of raw.interestingSeeds) {
        const saved = store.saveCorpusSeed({
          projectName: request.projectName,
          targetFunction: request.targetFunction,
          language: request.language,
          source: s.source,
          linesCovered: s.linesCovered,
          input: s.input,
        });
        if (saved.isNew) newSeedsPersisted++;
      }
    }

    const counterExamples: FuzzCounterExample[] = (raw.counterExamples ?? []).map((ce) => {
      const serialized = JSON.stringify(ce.minimizedInput);
      const seedHash = crypto.createHash('sha256').update(serialized).digest('hex').slice(0, 16);
      if (store) {
        store.putCasObject(serialized, 'counter_example');
      }
      return {
        ...ce,
        seedHash,
      };
    });

    return {
      targetFunction: request.targetFunction,
      language: request.language,
      seed,
      durationMs: raw.durationMs ?? 0,
      totalExecutions: raw.totalExecutions ?? 0,
      execsPerSecond: raw.execsPerSecond ?? 0,
      corpusInitialSize: initialSeeds.length,
      corpusFinalSize: raw.corpusFinalSize ?? initialSeeds.length,
      newSeedsPersisted,
      constraintSeedsGenerated,
      peakLineCoveragePct: raw.peakLineCoveragePct ?? 0,
      coveredLines: raw.coveredLines ?? [],
      uncoveredLines: raw.uncoveredLines ?? [],
      plateausDetected: raw.plateausDetected ?? 0,
      llmSeedsInjected: request.extraSeeds?.length ?? 0,
      counterExamples,
      coverageTimeline: raw.coverageTimeline ?? [],
    };
  } finally {
    await fs.rm(runDir, { recursive: true, force: true }).catch(() => undefined);
  }
}
