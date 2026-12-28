import { runSolveConstraints } from './pwnBridge.ts';

export type SymbolicTemplateKind = 'magic_bytes' | 'linear_checksum' | 'angr_find_branch' | 'custom';

export interface SymbolicSeedRequest {
  template: SymbolicTemplateKind;
  binaryPath?: string;
  magicHex?: string;
  targetSum?: number;
  byteLength?: number;
  findAddress?: string;
  avoidAddresses?: string[];
  customScript?: string;
  execute?: boolean;
  timeoutMs?: number;
}

export interface SymbolicSeedResult {
  mode: 'lightweight_targeted';
  template: SymbolicTemplateKind;
  engine: 'z3' | 'angr' | 'custom';
  script: string;
  executed: boolean;
  ok?: boolean;
  seedHex?: string;
  seedAscii?: string;
  stdout?: string;
  stderr?: string;
  limitations: string[];
}

function buildMagicBytesZ3(magicHex: string, totalLen: number): string {
  const cleanHex = magicHex.replace(/^0x/i, '').replace(/[^0-9a-fA-F]/g, '');
  const bytes: number[] = [];
  for (let i = 0; i + 1 < cleanHex.length; i += 2) {
    bytes.push(parseInt(cleanHex.slice(i, i + 2), 16));
  }
  const len = Math.max(bytes.length, Math.min(totalLen, 64));
  return [
    '# [Jedi LÉGER] Synthèse Z3 d’une seed satisfaisant un magic header + octets imprimables.',
    'from z3 import BitVec, Solver, sat',
    `MAGIC = ${JSON.stringify(bytes)}`,
    `LEN = ${len}`,
    'b = [BitVec(f"b{i}", 8) for i in range(LEN)]',
    's = Solver()',
    'for i, val in enumerate(MAGIC):',
    '    s.add(b[i] == val)',
    'for i in range(len(MAGIC), LEN):',
    '    s.add(b[i] >= 0x20, b[i] <= 0x7e)',
    'if s.check() == sat:',
    '    m = s.model()',
    '    data = bytes(m.eval(x).as_long() for x in b)',
    '    print("SEED_HEX=" + data.hex())',
    'else:',
    '    print("UNSAT")',
  ].join('\n') + '\n';
}

function buildLinearChecksumZ3(byteLength: number, targetSum: number): string {
  const len = Math.max(1, Math.min(byteLength, 32));
  return [
    '# [Jedi LÉGER] Synthèse Z3 d’une seed respectant un checksum linéaire simple (somme mod 256).',
    'from z3 import BitVec, Solver, Sum, ZeroExt, sat',
    `LEN = ${len}`,
    `TARGET_SUM = ${Math.trunc(targetSum)}`,
    'b = [BitVec(f"b{i}", 8) for i in range(LEN)]',
    's = Solver()',
    'for x in b:',
    '    s.add(x >= 0x41, x <= 0x5a)',
    's.add(Sum([ZeroExt(16, x) for x in b]) == TARGET_SUM)',
    'if s.check() == sat:',
    '    m = s.model()',
    '    data = bytes(m.eval(x).as_long() for x in b)',
    '    print("SEED_HEX=" + data.hex())',
    'else:',
    '    print("UNSAT")',
  ].join('\n') + '\n';
}

function buildAngrBranchScript(binaryPath: string, findAddr: string, avoidAddrs: string[], byteLength: number): string {
  const findClean = /^0x[0-9a-fA-F]+$/.test(findAddr) ? findAddr : '0x401234';
  const avoidList = avoidAddrs.filter((a) => /^0x[0-9a-fA-F]+$/.test(a));
  const len = Math.max(4, Math.min(byteLength, 64));
  return [
    '# [Jedi LÉGER] Exploration angr bornée d’UNE branche précise pour générer une seed de fuzzing.',
    'import angr, claripy',
    `BIN = ${JSON.stringify(binaryPath)}`,
    `FIND = ${findClean}`,
    `AVOID = [${avoidList.join(', ')}]`,
    `INPUT_LEN = ${len}`,
    'proj = angr.Project(BIN, auto_load_libs=False)',
    'sym = claripy.BVS("seed", INPUT_LEN * 8)',
    'state = proj.factory.entry_state(stdin=sym)',
    'simgr = proj.factory.simgr(state)',
    'simgr.explore(find=FIND, avoid=AVOID, n=1)',
    'if simgr.found:',
    '    data = simgr.found[0].solver.eval(sym, cast_to=bytes)',
    '    print("SEED_HEX=" + data.hex())',
    'else:',
    '    print("NOT_FOUND")',
  ].join('\n') + '\n';
}

/**
 * Lightweight, targeted symbolic/concolic seed helper (Method 5).
 * Designed ONLY to solve narrow branch/header/checksum constraints to feed fuzzers,
 * NOT for full-binary symbolic exploration (which suffers from path explosion).
 */
export async function runLightweightSymbolicSeedHelper(
  req: SymbolicSeedRequest,
): Promise<SymbolicSeedResult> {
  const limitations = [
    'Implémentation LÉGÈRE et ciblée : prévue pour débloquer une branche/header/checksum précis et générer une seed de fuzzing, PAS pour explorer un binaire entier (risque d’explosion combinatoire).',
  ];

  let engine: 'z3' | 'angr' | 'custom' = 'z3';
  let script = '';

  if (req.template === 'magic_bytes') {
    engine = 'z3';
    script = buildMagicBytesZ3(req.magicHex || 'CAFEBABE', req.byteLength ?? 8);
  } else if (req.template === 'linear_checksum') {
    engine = 'z3';
    script = buildLinearChecksumZ3(req.byteLength ?? 8, req.targetSum ?? 600);
  } else if (req.template === 'angr_find_branch') {
    engine = 'angr';
    script = buildAngrBranchScript(
      req.binaryPath || './target.bin',
      req.findAddress || '0x401234',
      req.avoidAddresses ?? [],
      req.byteLength ?? 16,
    );
    limitations.push('Timeout court imposé par défaut pour éviter le blocage CPU/RAM d’angr.');
  } else {
    engine = 'custom';
    script = req.customScript || '# Fournir customScript (z3 ou angr)\nprint("NO_SCRIPT")\n';
  }

  if (!req.execute) {
    return {
      mode: 'lightweight_targeted',
      template: req.template,
      engine,
      script,
      executed: false,
      limitations,
    };
  }

  const timeoutMs = Math.max(1000, Math.min(req.timeoutMs ?? 15_000, 30_000));
  const res = await runSolveConstraints({
    script,
    kind: engine,
    timeoutMs,
  });

  const hexMatch = res.stdout.match(/SEED_HEX=([0-9a-fA-F]+)/);
  const seedHex = hexMatch ? hexMatch[1] : undefined;
  let seedAscii: string | undefined;
  if (seedHex) {
    const buf = Buffer.from(seedHex, 'hex');
    const txt = buf.toString('utf8');
    seedAscii = /^[\x20-\x7e\t\r\n]*$/.test(txt) ? txt : undefined;
  }
  if (!res.ok) {
    limitations.push('Exécution échouée ou outil Z3/angr absent sur cet hôte (disponible dans worker/Dockerfile.dynamic).');
  }

  return {
    mode: 'lightweight_targeted',
    template: req.template,
    engine,
    script,
    executed: true,
    ok: res.ok,
    seedHex,
    seedAscii,
    stdout: res.stdout.slice(0, 4000),
    stderr: res.stderr.slice(0, 2000),
    limitations,
  };
}
