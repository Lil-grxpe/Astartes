#!/usr/bin/env node
import 'dotenv/config';
import fs from 'node:fs';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { sliceProgramAst } from '../server/astSlicer.ts';
import { inspectAndSliceElfBinary } from '../server/binaryAnalyzer.ts';
import { fuzzElfBinary, triageBinaryFile } from '../server/binaryFuzzTriage.ts';
import { runCoverageGuidedFuzzing } from '../server/fuzzEngine.ts';
import { runMutationTestingInSandbox } from '../server/mutationTester.ts';
import { runFullAuditPipeline } from '../server/orchestrator.ts';
import { verifyPatchInSandbox } from '../server/sandboxRunner.ts';
import { provisionSandboxTools, runConfinedSandboxCommands } from '../server/sandboxToolchain.ts';
import {
  buildPwnToolMatrix,
  listGadgets,
  runBinaryLocal,
  runPwntoolsScript,
  runSolveConstraints,
  triageBinaryPwn,
} from '../server/pwnBridge.ts';
import { findCrashOffset } from '../server/crashTriage.ts';
import { runGhidraAnalysis } from '../server/ghidraRunner.ts';
import { analyzeKernelArtifact, runQemuSystemLocal } from '../server/kernelRunner.ts';
import { inspectHeapEnvironment } from '../server/heapInspector.ts';
import {
  detectCoverageFuzzers,
  generateFuzzHarness,
  runAflFuzzCampaign,
  runLibFuzzerCampaign,
} from '../server/aflFuzzRunner.ts';
import { analyzeXrefAttackSurface } from '../server/xrefSurfaceAnalyzer.ts';
import { diffBinaries } from '../server/binaryDiffer.ts';
import { runDifferentialTest } from '../server/differentialTester.ts';
import { runLightweightSymbolicSeedHelper, type SymbolicTemplateKind } from '../server/symbolicSeedHelper.ts';
import { inspectProtectionSurface } from '../server/protectionInspector.ts';
import { getReKnowledgeBase } from '../server/reKnowledgeBase.ts';
import {
  Blackboard,
  type BlackboardEdgeInput,
  type BlackboardNodeInput,
} from '../server/blackboard.ts';
import {
  BUILTIN_EVAL_CASES,
  evaluateTrajectoriesAgainstSuite,
  exportVerifiedTrajectoriesJsonl,
  extractTrajectoriesFromRuns,
  loadEvalSuiteFromDirectory,
} from '../server/reTrajectoryEval.ts';
import { replayExploitRemote } from '../server/remoteTarget.ts';
import { runExploitChainProof } from '../server/solveOrchestrator.ts';
import { probeWebRoutesInSandbox } from '../server/webApiSandbox.ts';
import { emulateLinuxElfInSandbox } from '../src/utils/cpuEmulator.ts';
import { getJediStore } from '../server/storage.ts';
import { researchToolsForTarget } from '../server/toolResearcher.ts';
import type { AuditProfile, SupportedLanguage } from '../src/types/audit.ts';
import { detectLanguageFromCode, formatBugReportMarkdown } from '../src/utils/auditLogic.ts';
import { formatJUnitXmlReport, formatReproducerScript, formatSarifReport } from '../src/utils/exportFormats.ts';

const execFileAsync = promisify(execFile);

function parseFlags(argv: string[]): { positional: string[]; flags: Record<string, string | boolean> } {
  const positional: string[] = [];
  const flags: Record<string, string | boolean> = {};
  for (let i = 0; i < argv.length; i++) {
    const tok = argv[i];
    if (tok.startsWith('--')) {
      const key = tok.slice(2);
      const next = argv[i + 1];
      if (next && !next.startsWith('--')) {
        flags[key] = next;
        i++;
      } else {
        flags[key] = true;
      }
    } else {
      positional.push(tok);
    }
  }
  return { positional, flags };
}

function inferLang(filePath: string, source: string, explicit?: string): SupportedLanguage {
  if (explicit === 'typescript' || explicit === 'javascript' || explicit === 'python' || explicit === 'c') {
    return explicit;
  }
  const ext = path.extname(filePath).toLowerCase();
  if (ext === '.ts' || ext === '.tsx') return 'typescript';
  if (ext === '.js' || ext === '.mjs' || ext === '.cjs') return 'javascript';
  if (ext === '.py') return 'python';
  if (ext === '.c' || ext === '.h') return 'c';
  return detectLanguageFromCode(source);
}

function printHelp(): void {
  console.log(`Jedi — Plateforme Linux d'épreuve chirurgicale, fuzzing guidé et vérification logicielle

USAGE:
  npm run cli -- <commande> [options]

COMMANDES:
  health                                  Vérifie les runtimes Linux, unshare, GCC, Python, SQLite WAL
  slice <fichier> --fn <fonction>         Extrait le slice AST (backward/forward) et les prédicats de branche
  research-tools <fichier> --fn <symbole> Recherche web d'outils adaptés au format + install Phase 1
       [--binary] [--subagent-provider google] [--subagent-model gemini-4-hydrogen] [--install]
  sandbox-exec <fichier> --cmd <outil>    Exécute une commande confinée sous CLONE_NEWNET (cible RO 0444)
       [--binary] [--args "..."] [--stdin "..."] [--session id] [--timeout ms] [--ro-syslibs]
  triage <binaire>                        Triage statique multi-arch ELF (protections, RWX, imports, outils)
  fuzz-bin <binaire> [--mode stdin|argv]  Fuzzing binaire ELF local + déduplication crashes + backtrace gdb
       [--budget 4000] [--max-execs 200] [--seed 42] [--backtrace]
  fuzz <fichier> --fn <fonction>          Fuzzing greybox guidé par couverture + shrinking + corpus CAS
       [--budget 2000] [--max-execs 400] [--seed 42] [--project Nom] [--json]
  audit <fichier> --fn <fonction>         Pipeline multi-agents complet + loopback HTTP/TCP + SQLite WAL
       [--binary] [--arch carte.json] [--profile targeted|pbt_fuzz|deep_coverage] [--notes "..."]
       [--provider google] [--model gemini-4-neon] [--subagent-provider google] [--subagent-model gemini-4-hydrogen]
       [--offline] [--sarif out.sarif.json] [--junit out.xml] [--md out.md] [--repro repro.sh]
  mutate <fichier> --tests <test> --fn <f> Mutation Testing isolé (objectif >= 85%)
  verify-patch <orig> --patch <fix> --tests <test> --fn <f>
                                          Vérification APR triple barrière (contre-exemple + régression + fuzz différentiel)
  pwn-triage <binaire>                    Triage pwn (checksec, ldd, seccomp, glibc, hooks, indices exploit)
  run-bin <binaire> [--mode stdin|argv]   Exécution locale sandboxée (stdin/hex/b64/argv/env/timeout)
  crash <binaire> [--cyclic]              Triage crash gdb + offset cyclique De Bruijn (registres, faute, stack)
       [--mode stdin|argv] [--input "..."] [--input-file f] [--len 512] [--timeout ms]
  gadgets <binaire> [--filter "pop rdi"]  Énumère les gadgets ROP (ROPgadget/ropper/scan intégré)
  debug <script.py> [--binary b]          Lance un script pwntools (local|gdb|remote) via le sandbox Python
       [--mode local|gdb|remote] [--host h] [--port p]
  solve <script.py> [--kind z3|angr|custom] Résout des contraintes symboliques dans le sandbox Python
  ghidra <binaire> [--fn f] [--rename "addr=nom"]  Ghidra Headless enrichi avec cache projet persistant
  remote <host:port|ssh://...> [--file payload|--payload "..."] [--expect "regex"]  Rejeu distant TCP/SSH
  solve-chain <binaire>                   Preuve de chaîne d'exploitation (triage → gdb → gadgets → scripts → preuve)
       [--mode stdin|argv] [--input "..."] [--remote host:port] [--expect ...] [--run-script] [--z3]
  kernel <fichier .ko|vmlinux|bzImage>    Analyse module/noyau + boot QEMU-system optionnel (--boot --image/--initrd)
  heap <binaire> [--libc path]            Inspecte l'allocateur glibc/musl (tcache, safe-linking, hooks, FSOP)
  afl-fuzz <binaire> [--duration 15]      [M1] Fuzzing guidé par couverture AFL++ (--qemu, --file-arg, --triage, --detect)
  harness --fn <nom> [--mode libfuzzer|afl_persistent]
                                          [M1] Génère un harness C/C++ prêt à compiler (libFuzzer ou __AFL_LOOP)
  libfuzzer <fichier.c> [--duration 10]   [M1] Compile et lance un harness libFuzzer (clang -fsanitize=fuzzer,address,undefined)
  xrefs <binaire> [--no-ghidra]           [M2] Surface d'attaque xrefs & atteignabilité source→sink (Ghidra ou objdump)
  diff-bin <v1> <v2> [--no-ghidra]        [M3] Binary diffing patch/versions majeures (Ghidra ou objdump normalisé)
  diff-test <implA> <implB> [--max 80]    [M4] Test différentiel entre deux implémentations d'un même format/protocole
  sym-seed --template <t> [--execute]     [M5 LÉGER] Aide symbolique ciblée Z3/angr (magic_bytes|linear_checksum|angr_find_branch)
  protect-info <binaire>                  [M6 LÉGER] Détection statique lecture seule (packers/VM, anti-debug, licence, crypto faible)
  re-kb [query] [--import file.md|--import-dir dir|--import-url url|--import-urls manifest.txt]
                                          [--import-skills dir | --import-skills repo/skills]
                                          [--export-skills dir [--bundle-dir dir]]
                                          [--subdomains a,b,c] [--all] [--match regex] [--list]
                                          [--source-prefix prefix] [--prune]
                                          [--catalog] [--subdomain s]
                                          [--cache-dir dir] [--strict] [--tags a,b] [--cat c]
                                          Interroge ou enrichit la base RAG locale SQLite FTS5 RE
                                          (--import-skills : dépôt agentskills.io, sélection dynamique par sous-domaine ;
                                          --catalog : liste les skills indexés, --subdomain/--tags : filtres exacts)
  re-eval [--export out.jsonl] [--suite-dir dir] [--all]
                                          Exporte les trajectoires pocVerified (JSONL) et évalue contre FuzzingBrain/OSS-Fuzz
  emulate-elf <binaire> [--stdin s]       Émulation Linux syscall-level x86/x86-64 (sans noyau) + journal
  web-probe <fichier> [--timeout ms]      Sondes web avancées (SQLi/SSTI/SSRF/JWT/CORS/race/traversal)
  runs [--limit 15]                       Liste les campagnes persistées dans SQLite WAL
  corpus                                  Affiche les statistiques du corpus de fuzzing continu (CAS)
  blackboard [--project id] [--node f.json|json] [--edge f.json] [--query texte] [--neighbors id [--depth n]] [--export out.json] [--import in.json] [--summary] [--remove]
                                           Graphe d'état partagé entre agents (nœuds/arêtes typés + provenance) persisté dans SQLite
`);
}

async function checkBin(name: string): Promise<boolean> {
  try {
    await execFileAsync('which', [name], { timeout: 2000 });
    return true;
  } catch {
    return false;
  }
}

async function main(): Promise<void> {
  const [command, ...rest] = process.argv.slice(2);
  if (!command || command === 'help' || command === '--help' || command === '-h') {
    printHelp();
    return;
  }

  const { positional, flags } = parseFlags(rest);
  const asJson = Boolean(flags.json);

  if (command === 'health') {
    const [nodeOk, pythonOk, gccOk, gcovOk, unshareOk] = await Promise.all([
      checkBin('node'),
      checkBin('python3'),
      checkBin('gcc'),
      checkBin('gcov'),
      checkBin('unshare'),
    ]);
    const stats = getJediStore().getStorageStats();
    const pwnMatrix = await buildPwnToolMatrix();
    const out = {
      platform: `${process.platform}/${process.arch}`,
      nodeVersion: process.version,
      runtimes: {
        node: nodeOk,
        python3: pythonOk,
        gcc: gccOk,
        gcov: gcovOk,
        unshare: unshareOk,
        pwnTools: pwnMatrix.tools,
        readyForPwn: pwnMatrix.readyForPwn,
      },
      storage: stats,
    };
    console.log(JSON.stringify(out, null, 2));
    return;
  }

  if (command === 'runs') {
    const limit = typeof flags.limit === 'string' ? Number(flags.limit) || 15 : 15;
    const runs = getJediStore().listAuditRuns(limit);
    if (asJson) {
      console.log(JSON.stringify(runs, null, 2));
      return;
    }
    if (runs.length === 0) {
      console.log('Aucune campagne enregistrée dans SQLite.');
      return;
    }
    for (const r of runs) {
      const cov = r.coverage ? `${r.coverage.linePct.toFixed(1)}%` : 'N/A';
      const mut = r.mutationReport ? `${r.mutationReport.mutationScorePct.toFixed(1)}%` : 'N/A';
      console.log(
        `${r.id.slice(0, 8)} | ${r.createdAt} | ${r.projectName}::${r.targetFunction} (${r.language}) | Bugs: ${r.bugReports.length} | Cov: ${cov} | Mut: ${mut}`,
      );
    }
    return;
  }

  if (command === 'corpus') {
    const store = getJediStore();
    const out = { stats: store.getStorageStats(), targets: store.listAllCorpusStats() };
    console.log(JSON.stringify(out, null, 2));
    return;
  }

  if (command === 'blackboard') {
    const readJsonArg = (value: string, label: string): unknown => {
      const trimmed = value.trim();
      if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
        try {
          return JSON.parse(trimmed);
        } catch (err) {
          throw new Error(
            `${label} : JSON inline invalide (${err instanceof Error ? err.message : String(err)})`,
          );
        }
      }
      const filePath = path.resolve(value);
      if (!fs.existsSync(filePath)) throw new Error(`${label} : fichier introuvable : ${filePath}`);
      try {
        return JSON.parse(fs.readFileSync(filePath, 'utf8'));
      } catch (err) {
        throw new Error(
          `${label} : JSON invalide dans ${filePath} (${err instanceof Error ? err.message : String(err)})`,
        );
      }
    };
    const printResult = (value: unknown): void => {
      console.log(JSON.stringify(value, null, 2));
    };

    const board = new Blackboard();
    try {
      const projectId = typeof flags.project === 'string' ? flags.project : undefined;
      const requireProject = (): string => {
        if (!projectId) throw new Error('--project <id> requis pour cette opération');
        return projectId;
      };
      let acted = false;

      if (typeof flags.node === 'string') {
        const raw = readJsonArg(flags.node, '--node');
        const inputs = (Array.isArray(raw) ? raw : [raw]) as BlackboardNodeInput[];
        const nodes = inputs.map((input) => board.upsertNode(input));
        printResult(nodes.length === 1 ? nodes[0] : nodes);
        acted = true;
      }
      if (typeof flags.edge === 'string') {
        const raw = readJsonArg(flags.edge, '--edge');
        const inputs = (Array.isArray(raw) ? raw : [raw]) as BlackboardEdgeInput[];
        const edges = inputs.map((input) => board.addEdge(input));
        printResult(edges.length === 1 ? edges[0] : edges);
        acted = true;
      }
      if (typeof flags.query === 'string') {
        printResult(board.listNodes({ projectId: requireProject(), query: flags.query }));
        acted = true;
      }
      if (typeof flags.neighbors === 'string') {
        const depth = typeof flags.depth === 'string' ? Number(flags.depth) : undefined;
        printResult(board.neighbors(flags.neighbors, { depth }));
        acted = true;
      }
      if (typeof flags.export === 'string') {
        const exported = board.exportProject(requireProject());
        const outPath = path.resolve(flags.export);
        fs.writeFileSync(outPath, `${JSON.stringify(exported, null, 2)}\n`, 'utf8');
        printResult({ exported: outPath, nodes: exported.nodes.length, edges: exported.edges.length });
        acted = true;
      }
      if (typeof flags.import === 'string') {
        const raw = readJsonArg(flags.import, '--import');
        printResult(
          board.importProject(raw, { projectId, replace: Boolean(flags.replace) }),
        );
        acted = true;
      }
      if (flags.summary) {
        printResult(board.summarizeProject(requireProject()));
        acted = true;
      }
      if (flags.remove) {
        printResult(board.removeProject(requireProject()));
        acted = true;
      }
      if (!acted) {
        console.error(
          'Usage: npm run cli -- blackboard [--node f.json|json] [--edge f.json] [--query texte --project id] [--neighbors id [--depth n]] [--export out.json --project id] [--import in.json [--replace] [--project id]] [--summary --project id] [--remove --project id]',
        );
        process.exitCode = 1;
      }
      return;
    } finally {
      board.close();
    }
  }

  if (command === 'slice') {
    const filePath = positional[0];
    const fnName = String(flags.fn ?? '');
    if (!filePath || !fnName) {
      console.error('Usage: npm run cli -- slice <fichier> --fn <fonction>');
      process.exitCode = 1;
      return;
    }
    const sourceCode = fs.readFileSync(path.resolve(filePath), 'utf8');
    const language = inferLang(filePath, sourceCode, typeof flags.lang === 'string' ? flags.lang : undefined);
    const slice = await sliceProgramAst({ language, sourceCode, targetFunction: fnName });
    if (asJson) {
      console.log(JSON.stringify(slice, null, 2));
      return;
    }
    console.log(`[AST Slicer] ${slice.engine}`);
    console.log(`Signature       : ${slice.signature} (L${slice.startLine}-L${slice.endLine})`);
    console.log(`Complexité      : ${slice.cyclomaticComplexity}`);
    console.log(`Backward slice  : ${slice.backwardSliceSymbols.join(', ') || '(aucun)'}`);
    console.log(`Forward callers : ${slice.forwardSliceCallers.join(', ') || '(aucun)'}`);
    console.log(`Prédicats (${slice.branchPredicates.length}) :`);
    for (const p of slice.branchPredicates) {
      console.log(`  L${p.line} [${p.kind}] ${p.expression}  (lits: ${JSON.stringify(p.extractedLiterals)})`);
    }
    return;
  }

  if (command === 'fuzz') {
    const filePath = positional[0];
    const fnName = String(flags.fn ?? '');
    if (!filePath || !fnName) {
      console.error('Usage: npm run cli -- fuzz <fichier> --fn <fonction> [--budget 2000] [--seed 42]');
      process.exitCode = 1;
      return;
    }
    const sourceCode = fs.readFileSync(path.resolve(filePath), 'utf8');
    const language = inferLang(filePath, sourceCode, typeof flags.lang === 'string' ? flags.lang : undefined);
    const report = await runCoverageGuidedFuzzing({
      projectName: typeof flags.project === 'string' ? flags.project : path.basename(filePath),
      language,
      sourceCode,
      targetFunction: fnName,
      budgetMs: typeof flags.budget === 'string' ? Number(flags.budget) || 2000 : 2000,
      maxExecutions: typeof flags['max-execs'] === 'string' ? Number(flags['max-execs']) || 400 : 400,
      seed: typeof flags.seed === 'string' ? Number(flags.seed) || 42 : 42,
    });
    if (asJson) {
      console.log(JSON.stringify(report, null, 2));
      return;
    }
    console.log(`[Jedi Greybox Fuzzer] ${report.targetFunction} (${report.language})`);
    console.log(
      `Exécutions : ${report.totalExecutions} (${report.execsPerSecond} exec/s) · Durée : ${report.durationMs} ms`,
    );
    console.log(
      `Couverture : ${report.peakLineCoveragePct.toFixed(1)}% · Corpus : ${report.corpusInitialSize} -> ${report.corpusFinalSize} (+${report.newSeedsPersisted} CAS)`,
    );
    console.log(`Contre-exemples minimisés : ${report.counterExamples.length}`);
    for (const ce of report.counterExamples) {
      console.log(
        `  - ${ce.id} [${ce.errorType}] ${ce.errorMessage} | shrink=${ce.shrinkSteps} étapes | input=${JSON.stringify(ce.minimizedInput)}`,
      );
    }
    if (report.counterExamples.length > 0) process.exitCode = 2;
    return;
  }

  if (command === 'research-tools') {
    const filePath = positional[0];
    const fnName = String(flags.fn ?? 'target');
    if (!filePath) {
      console.error('Usage: npm run cli -- research-tools <fichier> --fn <symbole> [--binary] [--install]');
      process.exitCode = 1;
      return;
    }
    const resolved = path.resolve(filePath);
    const isBinary = Boolean(flags.binary);
    const sourceCode = isBinary ? '' : fs.readFileSync(resolved, 'utf8');
    const language: SupportedLanguage = isBinary
      ? 'binary'
      : inferLang(filePath, sourceCode, typeof flags.lang === 'string' ? flags.lang : undefined);

    const binaryInspection = isBinary
      ? await inspectAndSliceElfBinary({
          binaryPath: resolved,
          fileName: path.basename(resolved),
          targetSymbols: [fnName],
        })
      : undefined;

    const report = await researchToolsForTarget({
      providerId: typeof flags['subagent-provider'] === 'string' ? flags['subagent-provider'] : 'google',
      modelId: typeof flags['subagent-model'] === 'string' ? flags['subagent-model'] : 'gemini-4-hydrogen',
      language,
      targetFunction: fnName,
      suspicionNotes: typeof flags.notes === 'string' ? flags.notes : '',
      binaryInspection,
      offlineOnly: Boolean(flags.offline),
    });

    if (flags.install) {
      const toolsDir = path.join(getJediStore().baseDir, 'sandbox-tools', `cli-${Date.now()}`);
      report.recommendedTools = await provisionSandboxTools({
        toolsDir,
        recommendations: report.recommendedTools,
        allowNetworkInstall: !flags.offline,
      });
    }

    console.log(JSON.stringify(report, null, 2));
    return;
  }

  if (command === 'sandbox-exec') {
    const filePath = positional[0];
    const cmd = String(flags.cmd ?? '');
    if (!filePath || !cmd) {
      console.error('Usage: npm run cli -- sandbox-exec <fichier> --cmd <outil> [--binary] [--args "..."]');
      process.exitCode = 1;
      return;
    }
    const resolved = path.resolve(filePath);
    const isBinary = Boolean(flags.binary);
    const sourceCode = isBinary ? '' : fs.readFileSync(resolved, 'utf8');
    const language: SupportedLanguage = isBinary
      ? 'binary'
      : inferLang(filePath, sourceCode, typeof flags.lang === 'string' ? flags.lang : undefined);
    const rawArgs = typeof flags.args === 'string' ? flags.args.split(/\s+/).filter(Boolean) : [];
    const stdinVal = typeof flags.stdin === 'string' ? flags.stdin : undefined;
    const sessionId = typeof flags.session === 'string' ? flags.session : undefined;
    const timeoutMs = typeof flags.timeout === 'string' ? Number(flags.timeout) : undefined;
    const traces = await runConfinedSandboxCommands({
      language,
      sourceCode: isBinary ? undefined : sourceCode,
      binaryPath: isBinary ? resolved : undefined,
      binaryFileName: path.basename(resolved),
      commands: [{ cmd, args: rawArgs, stdin: stdinVal }],
      triggeredBy: 'user',
      sessionId,
      timeoutMs: Number.isFinite(timeoutMs) ? timeoutMs : undefined,
      allowReadOnlySystemPaths: Boolean(flags['ro-syslibs']),
    });
    console.log(JSON.stringify(traces[0], null, 2));
    if (traces[0]?.exitCode !== 0) process.exitCode = 1;
    return;
  }

  if (command === 'triage') {
    const filePath = positional[0];
    if (!filePath) {
      console.error('Usage: npm run cli -- triage <binaire>');
      process.exitCode = 1;
      return;
    }
    const report = await triageBinaryFile(filePath);
    console.log(JSON.stringify(report, null, 2));
    return;
  }

  if (command === 'fuzz-bin') {
    const filePath = positional[0];
    if (!filePath) {
      console.error('Usage: npm run cli -- fuzz-bin <binaire> [--mode stdin|argv] [--budget 4000] [--max-execs 200] [--seed 42] [--backtrace]');
      process.exitCode = 1;
      return;
    }
    const mode = flags.mode === 'argv' ? 'argv' : 'stdin';
    const budgetMs = typeof flags.budget === 'string' ? Number(flags.budget) : 4000;
    const maxExecutions = typeof flags['max-execs'] === 'string' ? Number(flags['max-execs']) : 200;
    const seed = typeof flags.seed === 'string' ? Number(flags.seed) : 42;
    const report = await fuzzElfBinary({
      binaryPath: filePath,
      mode,
      budgetMs: Number.isFinite(budgetMs) ? budgetMs : 4000,
      maxExecutions: Number.isFinite(maxExecutions) ? maxExecutions : 200,
      seed: Number.isFinite(seed) ? seed : 42,
      captureBacktrace: Boolean(flags.backtrace),
    });
    console.log(JSON.stringify(report, null, 2));
    return;
  }

  if (command === 'pwn-triage') {
    const filePath = positional[0];
    if (!filePath) {
      console.error('Usage: npm run cli -- pwn-triage <binaire>');
      process.exitCode = 1;
      return;
    }
    const report = await triageBinaryPwn(filePath);
    console.log(JSON.stringify(report, null, 2));
    return;
  }

  if (command === 'run-bin' || command === 'run-binary') {
    const filePath = positional[0];
    if (!filePath) {
      console.error('Usage: npm run cli -- run-bin <binaire> [--stdin "..."] [--hex ...] [--b64 ...] [--argv "a b"] [--env JSON] [--mode stdin|argv] [--timeout ms]');
      process.exitCode = 1;
      return;
    }
    let env: Record<string, string> | undefined;
    if (typeof flags.env === 'string' && flags.env.trim()) {
      try {
        const parsed = JSON.parse(flags.env);
        if (parsed && typeof parsed === 'object') {
          env = Object.fromEntries(Object.entries(parsed).map(([k, v]) => [k, String(v)]));
        }
      } catch {
        console.error('--env doit être un objet JSON valide.');
        process.exitCode = 1;
        return;
      }
    }
    const res = await runBinaryLocal({
      binaryPath: filePath,
      mode: flags.mode === 'argv' ? 'argv' : flags.mode === 'stdin' ? 'stdin' : undefined,
      stdin: typeof flags.stdin === 'string' ? flags.stdin : undefined,
      stdinHex: typeof flags.hex === 'string' ? flags.hex : undefined,
      stdinBase64: typeof flags.b64 === 'string' ? flags.b64 : undefined,
      argv: typeof flags.argv === 'string' ? flags.argv.split(/\s+/).filter(Boolean) : [],
      env,
      timeoutMs: typeof flags.timeout === 'string' ? Number(flags.timeout) : undefined,
    });
    console.log(JSON.stringify(res, null, 2));
    if (res.exitCode !== 0) process.exitCode = 1;
    return;
  }

  if (command === 'crash' || command === 'cyclic') {
    const filePath = positional[0];
    if (!filePath) {
      console.error('Usage: npm run cli -- crash <binaire> [--mode stdin|argv] [--input "..."] [--input-file f] [--len 512] [--timeout ms]');
      process.exitCode = 1;
      return;
    }
    let input: string | undefined;
    if (typeof flags['input-file'] === 'string') {
      input = fs.readFileSync(path.resolve(flags['input-file']), 'utf8');
    } else if (typeof flags.input === 'string') {
      input = flags.input;
    }
    const result = await findCrashOffset({
      binaryPath: filePath,
      mode: flags.mode === 'argv' ? 'argv' : 'stdin',
      input,
      cyclicLength: typeof flags.len === 'string' ? Number(flags.len) : typeof flags.cyclic === 'string' ? Number(flags.cyclic) : undefined,
      timeoutMs: typeof flags.timeout === 'string' ? Number(flags.timeout) : undefined,
    });
    console.log(JSON.stringify(result, null, 2));
    if (result.verdict === 'gdb_unavailable' || result.verdict === 'no_crash') process.exitCode = 1;
    return;
  }

  if (command === 'gadgets') {
    const filePath = positional[0];
    if (!filePath) {
      console.error('Usage: npm run cli -- gadgets <binaire> [--filter "pop rdi"] [--max 60]');
      process.exitCode = 1;
      return;
    }
    const res = await listGadgets({
      binaryPath: filePath,
      filter: typeof flags.filter === 'string' ? flags.filter : undefined,
      maxGadgets: typeof flags.max === 'string' ? Number(flags.max) : undefined,
    });
    console.log(JSON.stringify(res, null, 2));
    return;
  }

  if (command === 'debug') {
    const scriptPath = positional[0];
    if (!scriptPath) {
      console.error('Usage: npm run cli -- debug <script.py> [--binary b] [--mode local|gdb|remote] [--host h --port p] [--timeout ms]');
      process.exitCode = 1;
      return;
    }
    const script = typeof flags.code === 'string' ? flags.code : fs.readFileSync(path.resolve(scriptPath), 'utf8');
    const res = await runPwntoolsScript({
      script,
      binaryPath: typeof flags.binary === 'string' ? path.resolve(flags.binary) : undefined,
      mode: flags.mode === 'gdb' ? 'gdb' : flags.mode === 'remote' ? 'remote' : 'local',
      remoteHost: typeof flags.host === 'string' ? flags.host : undefined,
      remotePort: typeof flags.port === 'string' ? Number(flags.port) : undefined,
      timeoutMs: typeof flags.timeout === 'string' ? Number(flags.timeout) : undefined,
      isolateNetwork: flags['allow-network'] ? false : undefined,
    });
    console.log(JSON.stringify(res, null, 2));
    if (!res.ok) process.exitCode = 1;
    return;
  }

  if (command === 'solve') {
    const scriptPath = positional[0];
    if (!scriptPath) {
      console.error('Usage: npm run cli -- solve <script.py> [--kind z3|angr|custom] [--timeout ms]');
      process.exitCode = 1;
      return;
    }
    const script = typeof flags.code === 'string' ? flags.code : fs.readFileSync(path.resolve(scriptPath), 'utf8');
    const res = await runSolveConstraints({
      script,
      kind: flags.kind === 'angr' ? 'angr' : flags.kind === 'custom' ? 'custom' : 'z3',
      timeoutMs: typeof flags.timeout === 'string' ? Number(flags.timeout) : undefined,
    });
    console.log(JSON.stringify(res, null, 2));
    if (!res.ok) process.exitCode = 1;
    return;
  }

  if (command === 'ghidra') {
    const filePath = positional[0];
    if (!filePath) {
      console.error('Usage: npm run cli -- ghidra <binaire> [--fn fonction] [--rename "0x401000=main"] [--timeout ms] [--cache dir]');
      process.exitCode = 1;
      return;
    }
    const res = await runGhidraAnalysis({
      binaryPath: filePath,
      targetFunction: typeof flags.fn === 'string' ? flags.fn : undefined,
      renameSpec: typeof flags.rename === 'string' ? flags.rename : undefined,
      timeoutMs: typeof flags.timeout === 'string' ? Number(flags.timeout) : undefined,
      cacheDir: typeof flags.cache === 'string' ? path.resolve(flags.cache) : undefined,
    });
    console.log(JSON.stringify(res, null, 2));
    if (!res.available) process.exitCode = 1;
    return;
  }

  if (command === 'remote') {
    const remote = positional[0];
    if (!remote) {
      console.error('Usage: npm run cli -- remote <host:port|ssh://user@host:port> [--file payload] [--payload "..."] [--hex ...] [--b64 ...] [--expect regex] [--timeout ms]');
      process.exitCode = 1;
      return;
    }
    const payload =
      typeof flags.file === 'string'
        ? fs.readFileSync(path.resolve(flags.file))
        : typeof flags.payload === 'string'
          ? flags.payload
          : undefined;
    const res = await replayExploitRemote({
      remote,
      payload,
      payloadHex: typeof flags.hex === 'string' ? flags.hex : undefined,
      payloadBase64: typeof flags.b64 === 'string' ? flags.b64 : undefined,
      expect: typeof flags.expect === 'string' ? flags.expect : undefined,
      timeoutMs: typeof flags.timeout === 'string' ? Number(flags.timeout) : undefined,
      sshUser: typeof flags['ssh-user'] === 'string' ? flags['ssh-user'] : undefined,
      sshKeyPath: typeof flags['ssh-key'] === 'string' ? path.resolve(flags['ssh-key']) : undefined,
      sshCommand: typeof flags['ssh-cmd'] === 'string' ? flags['ssh-cmd'] : undefined,
    });
    console.log(JSON.stringify(res, null, 2));
    if (!res.connected) process.exitCode = 1;
    return;
  }

  if (command === 'solve-chain') {
    const filePath = positional[0];
    if (!filePath) {
      console.error('Usage: npm run cli -- solve-chain <binaire> [--mode stdin|argv] [--input "..."] [--remote host:port] [--expect ...] [--run-script] [--z3]');
      process.exitCode = 1;
      return;
    }
    let input: string | undefined;
    if (typeof flags['input-file'] === 'string') input = fs.readFileSync(path.resolve(flags['input-file']), 'utf8');
    else if (typeof flags.input === 'string') input = flags.input;
    const report = await runExploitChainProof({
      binaryPath: filePath,
      mode: flags.mode === 'argv' ? 'argv' : 'stdin',
      input,
      cyclicLength: typeof flags.len === 'string' ? Number(flags.len) : undefined,
      remote: typeof flags.remote === 'string' ? flags.remote : undefined,
      expect: typeof flags.expect === 'string' ? flags.expect : undefined,
      timeoutMs: typeof flags.timeout === 'string' ? Number(flags.timeout) : undefined,
      maxGadgets: typeof flags['max-gadgets'] === 'string' ? Number(flags['max-gadgets']) : undefined,
      executePwntools: Boolean(flags['run-script']),
      executeZ3: Boolean(flags.z3),
      sshUser: typeof flags['ssh-user'] === 'string' ? flags['ssh-user'] : undefined,
      sshKeyPath: typeof flags['ssh-key'] === 'string' ? path.resolve(flags['ssh-key']) : undefined,
      sshCommand: typeof flags['ssh-cmd'] === 'string' ? flags['ssh-cmd'] : undefined,
    });
    console.log(JSON.stringify(report, null, 2));
    if (report.verdict === 'gdb_unavailable' || report.verdict === 'no_crash') process.exitCode = 1;
    return;
  }

  if (command === 'kernel') {
    const filePath = positional[0];
    if (!filePath) {
      console.error('Usage: npm run cli -- kernel <fichier .ko|vmlinux|bzImage> [--boot] [--image <disque>] [--initrd <img>] [--append "console=ttyS0"]');
      process.exitCode = 1;
      return;
    }
    const report = await analyzeKernelArtifact(filePath);
    const boot = flags.boot
      ? await runQemuSystemLocal({
          kernelPath: typeof flags.kernel === 'string' ? flags.kernel : filePath,
          imagePath: typeof flags.image === 'string' ? flags.image : undefined,
          initrdPath: typeof flags.initrd === 'string' ? flags.initrd : undefined,
          append: typeof flags.append === 'string' ? flags.append : undefined,
          timeoutMs: typeof flags.timeout === 'string' ? Number(flags.timeout) : undefined,
        })
      : undefined;
    console.log(JSON.stringify(boot ? { ...report, boot } : report, null, 2));
    if (boot && !boot.available) process.exitCode = 1;
    return;
  }

  if (command === 'heap') {
    const filePath = positional[0];
    if (!filePath) {
      console.error('Usage: npm run cli -- heap <binaire> [--libc path]');
      process.exitCode = 1;
      return;
    }
    const report = await inspectHeapEnvironment({
      binaryPath: filePath,
      libcPath: typeof flags.libc === 'string' ? path.resolve(flags.libc) : undefined,
    });
    console.log(JSON.stringify(report, null, 2));
    return;
  }

  if (command === 'emulate-elf') {
    const filePath = positional[0];
    if (!filePath) {
      console.error('Usage: npm run cli -- emulate-elf <binaire> [--stdin "..."] [--hex ...] [--argv "a b"] [--max-steps n]');
      process.exitCode = 1;
      return;
    }
    const bytes = fs.readFileSync(path.resolve(filePath));
    const stdinVal =
      typeof flags.hex === 'string'
        ? new Uint8Array(Buffer.from(flags.hex.replace(/^0x|\\x|\s/g, ''), 'hex'))
        : String(flags.stdin ?? '');
    const res = emulateLinuxElfInSandbox(new Uint8Array(bytes), {
      argv: [path.basename(filePath), ...(typeof flags.argv === 'string' ? flags.argv.split(/\s+/).filter(Boolean) : [])],
      stdin: stdinVal,
      maxSteps: typeof flags['max-steps'] === 'string' ? Number(flags['max-steps']) : undefined,
    });
    console.log(JSON.stringify(res, null, 2));
    if (res.stopReason === 'unsupported_elf' || res.exitCode !== 0) process.exitCode = 1;
    return;
  }

  if (command === 'web-probe') {
    const filePath = positional[0];
    if (!filePath) {
      console.error('Usage: npm run cli -- web-probe <fichier> [--timeout ms]');
      process.exitCode = 1;
      return;
    }
    const resolved = path.resolve(filePath);
    const sourceCode = fs.readFileSync(resolved, 'utf8');
    const language = inferLang(filePath, sourceCode, typeof flags.lang === 'string' ? flags.lang : undefined);
    const report = await probeWebRoutesInSandbox({
      language,
      sourceCode,
      fileName: path.basename(resolved),
      timeoutMs: typeof flags.timeout === 'string' ? Number(flags.timeout) : undefined,
    });
    console.log(JSON.stringify(report ?? { error: 'Aucune route web détectée ou langage non bootable.' }, null, 2));
    if (!report) process.exitCode = 1;
    return;
  }

  if (command === 'audit') {
    const filePath = positional[0];
    const fnName = String(flags.fn ?? '');
    if (!filePath || !fnName) {
      console.error('Usage: npm run cli -- audit <fichier> --fn <fonction> [--binary] [--arch graph.json] [--offline]');
      process.exitCode = 1;
      return;
    }
    const resolved = path.resolve(filePath);
    const isBinary = Boolean(flags.binary);
    const sourceCode = isBinary ? '' : fs.readFileSync(resolved, 'utf8');
    const language: SupportedLanguage = isBinary
      ? 'binary'
      : inferLang(filePath, sourceCode, typeof flags.lang === 'string' ? flags.lang : undefined);
    const architectureRaw =
      typeof flags.arch === 'string' ? fs.readFileSync(path.resolve(flags.arch), 'utf8') : '';
    const profileRaw = typeof flags.profile === 'string' ? flags.profile : 'pbt_fuzz';
    const profile: AuditProfile =
      profileRaw === 'targeted' || profileRaw === 'deep_coverage' ? profileRaw : 'pbt_fuzz';

    const providerId = typeof flags.provider === 'string' ? flags.provider : 'google';
    const modelId = typeof flags.model === 'string' ? flags.model : 'gemini-4-neon';
    const subagentProviderId =
      typeof flags['subagent-provider'] === 'string' ? flags['subagent-provider'] : providerId;
    const subagentModelId =
      typeof flags['subagent-model'] === 'string' ? flags['subagent-model'] : 'gemini-4-hydrogen';

    const result = await runFullAuditPipeline({
      projectName: typeof flags.project === 'string' ? flags.project : path.basename(filePath),
      language,
      profile,
      providerId,
      modelId,
      subagentProviderId,
      subagentModelId,
      sourceCode,
      binaryPath: isBinary ? resolved : undefined,
      binaryFileName: isBinary ? path.basename(resolved) : undefined,
      architectureRaw,
      targetFunction: fnName,
      suspicionNotes: typeof flags.notes === 'string' ? flags.notes : '',
      offlineOnly: Boolean(flags.offline),
      sandboxOptions: {
        blockNetwork: true,
        enableLoopbackMock: true,
        randomSeed: typeof flags.seed === 'string' ? Number(flags.seed) || 42 : 42,
        deterministicClockIso: typeof flags.clock === 'string' ? flags.clock : undefined,
        enableSanitizers: true,
      },
      onProgress: (ev) => {
        if (!asJson) {
          console.error(`[${ev.stage}] ${ev.message}${ev.detail ? ` — ${ev.detail}` : ''}`);
        }
      },
    });

    if (typeof flags.sarif === 'string') {
      fs.writeFileSync(path.resolve(flags.sarif), formatSarifReport(result), 'utf8');
    }
    if (typeof flags.junit === 'string') {
      fs.writeFileSync(path.resolve(flags.junit), formatJUnitXmlReport(result), 'utf8');
    }
    if (typeof flags.md === 'string') {
      fs.writeFileSync(path.resolve(flags.md), formatBugReportMarkdown(result), 'utf8');
    }
    if (typeof flags.repro === 'string' && result.bugReports.length > 0) {
      const reproPath = path.resolve(flags.repro);
      fs.writeFileSync(reproPath, formatReproducerScript(result, result.bugReports[0]), { mode: 0o755 });
    }

    if (asJson) {
      console.log(JSON.stringify(result, null, 2));
    } else {
      console.log(`\n=== Rapport Jedi (${result.id.slice(0, 8)}) ===`);
      console.log(result.executiveSummary);
      const ctx = result.llmContextStats
        ? ` | Contexte LLM : ${result.llmContextStats.sliceSentBytes}/${result.llmContextStats.fullArtifactBytes} o (-${result.llmContextStats.reductionPct}%)`
        : '';
      console.log(
        `Couverture : ${result.coverage ? `${result.coverage.linePct.toFixed(1)}%` : 'N/A'} | Fuzzer : ${result.fuzzReport?.totalExecutions ?? 0} execs | Bugs : ${result.bugReports.length} | Loopback Mock : ${result.isolation?.loopbackEnabled ? 'OK' : 'N/A'}${ctx} | SQLite WAL : OK`,
      );
    }

    if (result.bugReports.length > 0) process.exitCode = 2;
    return;
  }

  if (command === 'mutate') {
    const filePath = positional[0];
    const testsPath = String(flags.tests ?? '');
    const fnName = String(flags.fn ?? '');
    if (!filePath || !testsPath) {
      console.error('Usage: npm run cli -- mutate <fichier> --tests <testfile> --fn <fonction>');
      process.exitCode = 1;
      return;
    }
    const sourceCode = fs.readFileSync(path.resolve(filePath), 'utf8');
    const testCode = fs.readFileSync(path.resolve(testsPath), 'utf8');
    const language = inferLang(filePath, sourceCode, typeof flags.lang === 'string' ? flags.lang : undefined);
    const report = await runMutationTestingInSandbox({
      language,
      sourceCode,
      testCode,
      targetFunction: fnName,
      scenarios: [],
      maxMutants: typeof flags.max === 'string' ? Number(flags.max) || 8 : 8,
    });
    console.log(JSON.stringify(report, null, 2));
    if (report.mutationScorePct < 85) process.exitCode = 2;
    return;
  }

  if (command === 'verify-patch') {
    const origPath = positional[0];
    const patchPath = String(flags.patch ?? '');
    const testsPath = String(flags.tests ?? '');
    const fnName = String(flags.fn ?? '');
    if (!origPath || !patchPath || !testsPath) {
      console.error('Usage: npm run cli -- verify-patch <orig> --patch <patched> --tests <testfile> --fn <fonction>');
      process.exitCode = 1;
      return;
    }
    const originalSourceCode = fs.readFileSync(path.resolve(origPath), 'utf8');
    const patchedSourceCode = fs.readFileSync(path.resolve(patchPath), 'utf8');
    const testCode = fs.readFileSync(path.resolve(testsPath), 'utf8');
    const language = inferLang(origPath, originalSourceCode, typeof flags.lang === 'string' ? flags.lang : undefined);
    const verification = await verifyPatchInSandbox({
      bugId: 'CLI-APR',
      language,
      originalSourceCode,
      patchedSourceCode,
      targetFunction: fnName || undefined,
      testCode,
      scenarios: [],
    });
    console.log(JSON.stringify(verification, null, 2));
    if (!verification.verified) process.exitCode = 2;
    return;
  }

  if (command === 'afl-fuzz') {
    if (flags.detect) {
      console.log(JSON.stringify(await detectCoverageFuzzers(), null, 2));
      return;
    }
    const binPath = positional[0];
    if (!binPath) {
      console.error('Usage: npm run cli -- afl-fuzz <binaire> [--duration 15] [--qemu] [--file-arg] [--triage] | --detect');
      process.exitCode = 1;
      return;
    }
    const report = await runAflFuzzCampaign({
      binaryPath: binPath,
      durationSec: typeof flags.duration === 'string' ? Number(flags.duration) || 15 : 15,
      qemuMode: Boolean(flags.qemu),
      fileInputArg: Boolean(flags['file-arg']),
      triageCrashes: Boolean(flags.triage),
    });
    console.log(JSON.stringify(report, null, 2));
    if (!report.available) process.exitCode = 2;
    return;
  }

  if (command === 'harness') {
    const fnName = String(flags.fn ?? 'parse_input');
    const mode = flags.mode === 'afl_persistent' ? 'afl_persistent' : 'libfuzzer';
    const lang = flags.lang === 'cpp' ? 'cpp' : 'c';
    const out = generateFuzzHarness({
      targetFunction: fnName,
      mode,
      language: lang,
      includeHeader: typeof flags.header === 'string' ? flags.header : undefined,
    });
    console.log(JSON.stringify(out, null, 2));
    return;
  }

  if (command === 'libfuzzer') {
    const srcPath = positional[0];
    if (!srcPath) {
      console.error('Usage: npm run cli -- libfuzzer <fichier.c|cpp> [--duration 10] [--max-len 4096]');
      process.exitCode = 1;
      return;
    }
    const content = fs.readFileSync(path.resolve(srcPath), 'utf8');
    const report = await runLibFuzzerCampaign({
      sourceFiles: [{ fileName: path.basename(srcPath), content }],
      durationSec: typeof flags.duration === 'string' ? Number(flags.duration) || 10 : 10,
      maxLen: typeof flags['max-len'] === 'string' ? Number(flags['max-len']) || 4096 : 4096,
      language: /\.(cc|cpp|cxx)$/i.test(srcPath) ? 'cpp' : 'c',
    });
    console.log(JSON.stringify(report, null, 2));
    if (!report.available) process.exitCode = 2;
    return;
  }

  if (command === 'xrefs') {
    const binPath = positional[0];
    if (!binPath) {
      console.error('Usage: npm run cli -- xrefs <binaire> [--no-ghidra] [--depth 6] [--max-paths 50]');
      process.exitCode = 1;
      return;
    }
    const report = await analyzeXrefAttackSurface({
      binaryPath: binPath,
      useGhidra: !flags['no-ghidra'],
      maxDepth: typeof flags.depth === 'string' ? Number(flags.depth) || 6 : 6,
      maxPaths: typeof flags['max-paths'] === 'string' ? Number(flags['max-paths']) || 50 : 50,
    });
    console.log(JSON.stringify(report, null, 2));
    return;
  }

  if (command === 'diff-bin') {
    const binA = positional[0];
    const binB = positional[1];
    if (!binA || !binB) {
      console.error('Usage: npm run cli -- diff-bin <binaire_v1> <binaire_v2> [--no-ghidra]');
      process.exitCode = 1;
      return;
    }
    const report = await diffBinaries({
      binaryPathA: binA,
      binaryPathB: binB,
      useGhidra: !flags['no-ghidra'],
    });
    console.log(JSON.stringify(report, null, 2));
    return;
  }

  if (command === 'diff-test') {
    const binA = positional[0];
    const binB = positional[1];
    if (!binA || !binB) {
      console.error('Usage: npm run cli -- diff-test <implA> <implB> [--mode stdin|argv] [--max 80] [--no-stdout]');
      process.exitCode = 1;
      return;
    }
    const report = await runDifferentialTest({
      binaryPathA: binA,
      binaryPathB: binB,
      mode: flags.mode === 'argv' ? 'argv' : 'stdin',
      maxExecutions: typeof flags.max === 'string' ? Number(flags.max) || 80 : 80,
      compareStdout: !flags['no-stdout'],
    });
    console.log(JSON.stringify(report, null, 2));
    if (report.uniqueFindings.some((f) => f.severity === 'critique')) process.exitCode = 2;
    return;
  }

  if (command === 'sym-seed') {
    const rawTpl = String(flags.template ?? 'magic_bytes');
    const template: SymbolicTemplateKind =
      rawTpl === 'linear_checksum' || rawTpl === 'angr_find_branch' || rawTpl === 'custom'
        ? rawTpl
        : 'magic_bytes';
    const report = await runLightweightSymbolicSeedHelper({
      template,
      binaryPath: typeof flags.binary === 'string' ? flags.binary : positional[0],
      magicHex: typeof flags.magic === 'string' ? flags.magic : undefined,
      targetSum: typeof flags.sum === 'string' ? Number(flags.sum) : undefined,
      byteLength: typeof flags.len === 'string' ? Number(flags.len) || 8 : 8,
      findAddress: typeof flags.find === 'string' ? flags.find : undefined,
      execute: Boolean(flags.execute),
      timeoutMs: typeof flags.timeout === 'string' ? Number(flags.timeout) || 15_000 : 15_000,
    });
    console.log(JSON.stringify(report, null, 2));
    return;
  }

  if (command === 'protect-info') {
    const binPath = positional[0];
    if (!binPath) {
      console.error('Usage: npm run cli -- protect-info <binaire>');
      process.exitCode = 1;
      return;
    }
    const report = await inspectProtectionSurface(binPath);
    console.log(JSON.stringify(report, null, 2));
    return;
  }

  if (command === 're-kb') {
    const kb = getReKnowledgeBase();
    const tags = typeof flags.tags === 'string' ? flags.tags.split(',').map((t) => t.trim()).filter(Boolean) : undefined;
    const category = typeof flags.cat === 'string' ? flags.cat : 'writeup';
    const cacheDir = typeof flags['cache-dir'] === 'string' ? flags['cache-dir'] : undefined;
    if (typeof flags['import-url'] === 'string') {
      const res = await kb.importUrl(flags['import-url'], {
        category,
        tags,
        cacheDir,
        allowLocal: Boolean(flags['allow-local-url']),
      });
      console.log(JSON.stringify({ ...res, totalEntries: kb.count() }, null, 2));
      return;
    }
    if (typeof flags['import-urls'] === 'string') {
      const res = await kb.importUrlManifest(flags['import-urls'], {
        category: typeof flags.cat === 'string' ? flags.cat : undefined,
        tags,
        cacheDir,
        allowLocal: Boolean(flags['allow-local-url']),
      });
      const summary = flags.verbose
        ? res
        : {
            manifest: res.manifest,
            totalSources: res.totalSources,
            importedSources: res.importedSources,
            failedSources: res.failedSources,
            entries: res.entries,
            failures: res.failures,
          };
      console.log(JSON.stringify({ ...summary, totalEntries: kb.count() }, null, 2));
      if (flags.strict && res.failedSources > 0) {
        process.exitCode = 1;
      }
      return;
    }
    const subdomains =
      typeof flags.subdomains === 'string'
        ? flags.subdomains
            .split(',')
            .map((s) => s.trim())
            .filter(Boolean)
        : undefined;
    if (typeof flags['export-skills'] === 'string') {
      const res = kb.exportCyberSkillBundles(flags['export-skills'], {
        subdomains,
        all: Boolean(flags.all),
        outDir:
          typeof flags['bundle-dir'] === 'string'
            ? flags['bundle-dir']
            : path.join(process.cwd(), '.jedi-store', 'skill-bundles'),
        sourcePrefix: typeof flags['source-prefix'] === 'string' ? flags['source-prefix'] : undefined,
      });
      console.log(JSON.stringify(res, null, 2));
      return;
    }
    if (typeof flags['import-skills'] === 'string') {
      const res = kb.importCyberSkills(flags['import-skills'], {
        subdomains,
        all: Boolean(flags.all),
        match: typeof flags.match === 'string' ? flags.match : undefined,
        sourcePrefix: typeof flags['source-prefix'] === 'string' ? flags['source-prefix'] : undefined,
        category: typeof flags.cat === 'string' ? flags.cat : 'cyber-skill',
        listOnly: Boolean(flags.list),
        prune: Boolean(flags.prune),
      });
      console.log(JSON.stringify({ ...res, totalEntries: kb.count() }, null, 2));
      return;
    }
    if (typeof flags['import-dir'] === 'string') {
      const res = kb.importCorpusDirectory(flags['import-dir'], { category, tags });
      console.log(JSON.stringify({ ...res, totalEntries: kb.count() }, null, 2));
      return;
    }
    if (typeof flags.import === 'string') {
      const imported = kb.importMarkdownFile(flags.import, { category, tags });
      console.log(JSON.stringify({ imported, totalEntries: kb.count() }, null, 2));
      return;
    }
    if (flags.catalog) {
      const catalog = kb.listCyberSkills({
        subdomain: typeof flags.subdomain === 'string' ? flags.subdomain : undefined,
        query: typeof flags.query === 'string' ? flags.query : undefined,
        limit: typeof flags.limit === 'string' ? Number(flags.limit) || 300 : 300,
      });
      console.log(JSON.stringify(catalog, null, 2));
      return;
    }
    const query = positional.join(' ').trim();
    const subdomain = typeof flags.subdomain === 'string' ? flags.subdomain.trim().toLowerCase() : undefined;
    const searchTags = subdomain ? Array.from(new Set([...(tags ?? []), subdomain])) : tags;
    const hits = kb.search({
      query,
      category: typeof flags.cat === 'string' ? flags.cat : undefined,
      tags: searchTags,
      limit: typeof flags.limit === 'string' ? Number(flags.limit) || 5 : 5,
    });
    console.log(JSON.stringify({ totalEntries: kb.count(), hits }, null, 2));
    return;
  }

  if (command === 're-eval') {
    const store = getJediStore();
    const onlyVerifiedPoc = !flags.all;
    if (typeof flags.export === 'string') {
      const res = exportVerifiedTrajectoriesJsonl({ store, outFile: flags.export, onlyVerifiedPoc });
      console.log(JSON.stringify({ exported: res.count, outFile: res.outFile }, null, 2));
      return;
    }
    const runs = store.listAuditRuns(200);
    const trajectories = extractTrajectoriesFromRuns(runs, { onlyVerifiedPoc });
    const loaded = typeof flags['suite-dir'] === 'string' ? loadEvalSuiteFromDirectory(flags['suite-dir']) : [];
    const summary = evaluateTrajectoriesAgainstSuite(trajectories, loaded.length > 0 ? loaded : BUILTIN_EVAL_CASES);
    console.log(JSON.stringify({ trajectoriesCount: trajectories.length, ...summary }, null, 2));
    return;
  }

  console.error(`Commande inconnue : ${command}`);
  printHelp();
  process.exitCode = 1;
}

main().catch((err) => {
  console.error('[Jedi CLI Error]', err instanceof Error ? err.message : err);
  process.exitCode = 1;
});
