import { execFile, spawn } from 'node:child_process';
import crypto from 'node:crypto';
import { constants as fsConstants } from 'node:fs';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);
const __dirname = path.dirname(fileURLToPath(import.meta.url));

function safeJoin(baseDir, relName) {
  const cleanName = path.basename(relName || 'target.bin').replace(/[^a-zA-Z0-9._-]/g, '_') || 'target.bin';
  const resolved = path.resolve(baseDir, cleanName);
  if (resolved !== baseDir && !resolved.startsWith(baseDir + path.sep)) {
    throw new Error(`Chemin hors périmètre refusé : ${relName}`);
  }
  return resolved;
}

const DEFAULT_TOOL_MAX_BUFFER = 4 * 1024 * 1024;

function runExecFile(cmd, args, opts = {}) {
  const { extraEnv, maxBuffer = DEFAULT_TOOL_MAX_BUFFER, timeout = 15_000, ...rest } = opts;
  return execFileAsync(cmd, args, {
    ...rest,
    timeout,
    maxBuffer,
    env: workerChildEnv(extraEnv),
  });
}

async function probeBinary(cmd, args = ['--version']) {
  try {
    const res = await runExecFile(cmd, args, { timeout: 3500, maxBuffer: 1024 * 1024 });
    return { ok: true, version: (res.stdout || res.stderr || '').split(/\r?\n/)[0]?.trim() || 'ok' };
  } catch {
    return { ok: false, version: '' };
  }
}

export async function detectCapabilities() {
  const caps = [];
  const versions = {};

  const checks = [
    ['rust', 'rustc', ['--version']],
    ['go', 'go', ['version']],
    ['java', 'javac', ['-version']],
    ['php', 'php', ['-v']],
    ['qemu_aarch64', 'qemu-aarch64', ['-version']],
    ['qemu_arm', 'qemu-arm', ['-version']],
    ['qemu_riscv64', 'qemu-riscv64', ['-version']],
    ['wine', 'wine', ['--version']],
  ];

  await Promise.all(
    checks.map(async ([cap, cmd, args]) => {
      const r = await probeBinary(cmd, args);
      if (r.ok) {
        caps.push(cap);
        versions[cap] = r.version;
      }
    }),
  );

  // Extended QEMU-user & QEMU-system probes (MIPS/PPC/s390x/kernel)
  const extraQemu = [
    ['qemu_mips', ['qemu-mips', 'qemu-mipsel']],
    ['qemu_ppc', ['qemu-ppc', 'qemu-ppc64']],
    ['qemu_s390x', ['qemu-s390x']],
    ['qemu_system', ['qemu-system-x86_64', 'qemu-system-aarch64']],
  ];
  await Promise.all(
    extraQemu.map(async ([cap, bins]) => {
      for (const bin of bins) {
        const r = await probeBinary(bin, ['-version']);
        if (r.ok) {
          caps.push(cap);
          versions[cap] = `${bin}: ${r.version}`;
          break;
        }
      }
    }),
  );

  // Pwn toolchain (pwntools, ROPgadget, z3, gdb, checksec, seccomp-tools)
  const pwnBins = [
    ['gdb', 'gdb', ['--version']],
    ['ROPgadget', 'ROPgadget', ['--version']],
    ['checksec', 'checksec', ['--version']],
    ['seccomp-tools', 'seccomp-tools', ['--version']],
  ];
  const pwnPy = [
    ['pwntools', 'import pwn; print(getattr(pwn, "__version__", "installed"))'],
    ['z3', 'import z3; print(z3.get_version_string())'],
    ['angr', 'import angr; print(getattr(angr, "__version__", "installed"))'],
  ];
  const pwnAvail = {};
  await Promise.all([
    ...pwnBins.map(async ([name, cmd, args]) => {
      const r = await probeBinary(cmd, args);
      if (r.ok) {
        pwnAvail[name] = true;
        versions[name] = r.version;
      }
    }),
    ...pwnPy.map(async ([name, code]) => {
      const r = await probeBinary('python3', ['-c', code]);
      if (r.ok) {
        pwnAvail[name] = true;
        versions[name] = r.version;
      }
    }),
  ]);
  if (pwnAvail.pwntools && pwnAvail.ROPgadget && pwnAvail.z3 && pwnAvail.gdb) {
    caps.push('pwn_tools');
    versions.pwn_tools = `pwntools=${versions.pwntools}; ROPgadget=${versions.ROPgadget}; z3=${versions.z3}; gdb=${versions.gdb}`;
  }
  const aflProbe = await probeBinary('afl-fuzz', ['-h']);
  if (aflProbe.ok || /afl-fuzz/i.test(aflProbe.version || '')) {
    caps.push('aflpp');
    versions.aflpp = aflProbe.version || 'afl-fuzz';
  }

  // Check Ghidra headless
  const ghidraBin = process.env.GHIDRA_HEADLESS_BIN || path.join(process.env.GHIDRA_HOME || '/opt/ghidra', 'support', 'analyzeHeadless');
  try {
    await fs.access(ghidraBin);
    caps.push('ghidra');
    versions.ghidra = ghidraBin;
  } catch {
    const whichGhidra = await probeBinary('analyzeHeadless', ['-help']);
    if (whichGhidra.ok) {
      caps.push('ghidra');
      versions.ghidra = 'analyzeHeadless';
    }
  }

  // Check Playwright availability
  try {
    await import('playwright');
    caps.push('playwright');
    versions.playwright = 'chromium-headless';
  } catch {
    // Playwright not installed in this Node environment
  }

  // Check Android / JVM inspection binaries (apktool is required by runAndroidApkJob)
  const apktool = await probeBinary('apktool', ['--version']);
  if (apktool.ok) {
    caps.push('android_jvm');
    versions.android_jvm = apktool.version;
  }

  // Check Firecrawl reachability
  const fcUrl = (process.env.FIRECRAWL_API_URL || '').trim();
  if (fcUrl) {
    try {
      const res = await fetch(`${fcUrl.replace(/\/$/, '')}/`, { signal: AbortSignal.timeout(2000) });
      if (res.ok || res.status < 500) {
        caps.push('firecrawl');
        versions.firecrawl = fcUrl;
      }
    } catch {
      // firecrawl unreachable
    }
  }

  // Check persistent non-root user-space tool installation (jedi-heavy-worker ONLY)
  if (process.env.JEDI_ALLOW_WORKER_TOOL_INSTALL === '1') {
    const toolsDir = getToolsDir();
    try {
      await fs.access(toolsDir, fsConstants.W_OK);
      const mgrChecks = [
        ['pip', 'python3', ['-m', 'pip', '--version']],
        ['npm', 'npm', ['--version']],
        ['cargo', 'cargo', ['--version']],
        ['go', 'go', ['version']],
      ];
      const availableMgrs = [];
      await Promise.all(
        mgrChecks.map(async ([mgr, cmd, args]) => {
          const r = await probeBinary(cmd, args);
          if (r.ok) availableMgrs.push(mgr);
        }),
      );
      if (availableMgrs.length > 0) {
        caps.push('tool_install');
        versions.tool_install = `${availableMgrs.sort().join(',')} @ ${toolsDir}`;
      }
    } catch {
      // Tools directory is absent or read-only (e.g. jedi-pwn-worker)
    }
  }

  return { capabilities: caps, versions };
}

const MAX_ARTIFACT_BYTES = 128 * 1024 * 1024;

function exitCodeFromResult(res, fallbackOnError = 1) {
  if (!res) return fallbackOnError;
  if (typeof res.code === 'number') return res.code;
  if (res instanceof Error) return fallbackOnError;
  return 0;
}

async function downloadArtifactToSandbox(controlUrl, token, artifactId, destPath) {
  if (!artifactId) {
    throw new Error('Aucun artifactId binaire disponible pour téléchargement par le Worker.');
  }
  const url = `${controlUrl.replace(/\/$/, '')}/api/workers/artifacts/${encodeURIComponent(artifactId)}`;
  const res = await fetch(url, {
    headers: { Authorization: `Bearer ${token}` },
    signal: AbortSignal.timeout(30_000),
  });
  if (!res.ok) {
    throw new Error(`Téléchargement artefact HTTP ${res.status}`);
  }
  const declaredLen = Number(res.headers.get('content-length') || 0);
  if (declaredLen > MAX_ARTIFACT_BYTES) {
    await res.body?.cancel().catch(() => undefined);
    throw new Error(`Artefact trop volumineux (${declaredLen} o > ${MAX_ARTIFACT_BYTES} o).`);
  }
  const chunks = [];
  let total = 0;
  if (res.body) {
    for await (const chunk of res.body) {
      total += chunk.byteLength;
      if (total > MAX_ARTIFACT_BYTES) {
        throw new Error(`Artefact dépasse la limite de ${MAX_ARTIFACT_BYTES} octets.`);
      }
      chunks.push(Buffer.from(chunk));
    }
  } else {
    const ab = await res.arrayBuffer();
    if (ab.byteLength > MAX_ARTIFACT_BYTES) {
      throw new Error(`Artefact dépasse la limite de ${MAX_ARTIFACT_BYTES} octets.`);
    }
    total = ab.byteLength;
    chunks.push(Buffer.from(ab));
  }
  const buf = Buffer.concat(chunks, total);
  await fs.writeFile(destPath, buf);
  await fs.chmod(destPath, 0o555);
  return buf.length;
}

async function runToolchainJob(jobDir, job, payload) {
  const start = Date.now();
  const lang = String(payload.detectedLanguage || job.language || '').toLowerCase();
  const sourceCode = String(payload.sourceCode || '');
  const testCode = String(payload.testCode || '');
  const executedTools = [];

  if (lang === 'rust') {
    const srcPath = safeJoin(jobDir, 'target.rs');
    const combined = `${sourceCode}\n\n${testCode.includes('#[test]') ? testCode : ''}`;
    await fs.writeFile(srcPath, combined, 'utf8');
    await fs.chmod(srcPath, 0o444);
    const outBin = safeJoin(jobDir, 'rust_runner');

    const compileArgs = combined.includes('#[test]')
      ? ['--test', srcPath, '-o', outBin]
      : [srcPath, '-o', outBin];
    executedTools.push('rustc');

    let compileOut = '';
    try {
      const cRes = await execFileAsync('rustc', compileArgs, { cwd: jobDir, env: workerChildEnv(), timeout: 25_000, maxBuffer: 4 * 1024 * 1024 });
      compileOut = `${cRes.stdout}\n${cRes.stderr}`.trim();
    } catch (err) {
      const e = err;
      return {
        summary: 'Échec de compilation Rust sur Système 2.',
        exitCode: typeof e.code === 'number' ? e.code : 1,
        durationMs: Date.now() - start,
        executedTools,
        testResults: [
          {
            id: 'S2-RUST-COMPILE',
            title: `Compilation Rust (${job.targetFunction})`,
            category: 'malformed',
            status: 'failed',
            durationMs: Date.now() - start,
            stdout: '',
            stderr: String(e.stderr || e.message || ''),
            errorMessage: String(e.stderr || e.message || '').split('\n')[0],
          },
        ],
        stdout: String(e.stdout || ''),
        stderr: String(e.stderr || e.message || ''),
      };
    }

    const runRes = await execFileAsync(outBin, [], { cwd: jobDir, env: workerChildEnv(), timeout: 15_000, maxBuffer: 4 * 1024 * 1024 }).catch((err) => err);
    const exitCode = exitCodeFromResult(runRes, 1);
    const out = `${compileOut}\n${runRes.stdout || ''}`.trim();
    const errOut = String(runRes.stderr || '');
    return {
      summary: exitCode === 0 ? 'Exécution Rust native réussie sur Système 2.' : 'Échec exécution Rust sur Système 2.',
      exitCode,
      durationMs: Date.now() - start,
      executedTools,
      testResults: [
        {
          id: 'S2-RUST-01',
          title: `Exécution Rust native (${job.targetFunction})`,
          category: 'nominal',
          status: exitCode === 0 ? 'passed' : 'failed',
          durationMs: Date.now() - start,
          stdout: out,
          stderr: errOut,
          errorMessage: exitCode === 0 ? undefined : errOut.split('\n')[0] || 'Rust test failed',
        },
      ],
      stdout: out,
      stderr: errOut,
    };
  }

  if (lang === 'go') {
    await fs.writeFile(safeJoin(jobDir, 'go.mod'), 'module jedi_target\n\ngo 1.22\n', 'utf8');
    const srcPath = safeJoin(jobDir, 'target.go');
    await fs.writeFile(srcPath, sourceCode, 'utf8');
    await fs.chmod(srcPath, 0o444);
    executedTools.push('go');

    const hasTestFn = /func\s+Test[A-Z]/.test(testCode);
    if (hasTestFn) {
      await fs.writeFile(safeJoin(jobDir, 'target_test.go'), testCode, 'utf8');
    }
    const args = hasTestFn ? ['test', '-v', './...'] : ['vet', './...'];
    const res = await execFileAsync('go', args, { cwd: jobDir, env: workerChildEnv(), timeout: 25_000, maxBuffer: 4 * 1024 * 1024 }).catch((e) => e);
    const exitCode = exitCodeFromResult(res, 1);
    return {
      summary: `Analyse/Test Go (${args[0]}) terminé (code ${exitCode}).`,
      exitCode,
      durationMs: Date.now() - start,
      executedTools,
      testResults: [
        {
          id: 'S2-GO-01',
          title: `Toolchain Go ${args[0]} (${job.targetFunction})`,
          category: 'nominal',
          status: exitCode === 0 ? 'passed' : 'failed',
          durationMs: Date.now() - start,
          stdout: String(res.stdout || ''),
          stderr: String(res.stderr || ''),
          errorMessage: exitCode === 0 ? undefined : String(res.stderr || res.stdout || '').split('\n')[0],
        },
      ],
      stdout: String(res.stdout || ''),
      stderr: String(res.stderr || ''),
    };
  }

  if (lang === 'java') {
    const classMatch = sourceCode.match(/public\s+class\s+([A-Za-z0-9_]+)/);
    const className = classMatch ? classMatch[1] : 'Target';
    const srcPath = safeJoin(jobDir, `${className}.java`);
    await fs.writeFile(srcPath, sourceCode, 'utf8');
    executedTools.push('javac', 'java');

    const comp = await execFileAsync('javac', [srcPath], { cwd: jobDir, env: workerChildEnv(), timeout: 20_000, maxBuffer: 4 * 1024 * 1024 }).catch((e) => e);
    const exitCode = exitCodeFromResult(comp, 1);
    let runOut = String(comp.stdout || '');
    let runErr = String(comp.stderr || '');
    let finalExit = exitCode;
    if (exitCode === 0 && /public\s+static\s+void\s+main\s*\(/.test(sourceCode)) {
      const exec = await execFileAsync('java', ['-cp', jobDir, className], { cwd: jobDir, env: workerChildEnv(), timeout: 15_000, maxBuffer: 4 * 1024 * 1024 }).catch((e) => e);
      finalExit = exitCodeFromResult(exec, 1);
      runOut += `\n${exec.stdout || ''}`;
      runErr += `\n${exec.stderr || ''}`;
    }
    return {
      summary: `Compilation/Exécution Java (${className}) terminée (code ${finalExit}).`,
      exitCode: finalExit,
      durationMs: Date.now() - start,
      executedTools,
      testResults: [
        {
          id: 'S2-JAVA-01',
          title: `Compilation & exécution Java (${className})`,
          category: 'nominal',
          status: finalExit === 0 ? 'passed' : 'failed',
          durationMs: Date.now() - start,
          stdout: runOut.trim(),
          stderr: runErr.trim(),
          errorMessage: finalExit === 0 ? undefined : runErr.trim().split('\n')[0],
        },
      ],
      stdout: runOut.trim(),
      stderr: runErr.trim(),
    };
  }

  if (lang === 'php') {
    const srcPath = safeJoin(jobDir, 'target.php');
    await fs.writeFile(srcPath, sourceCode, 'utf8');
    await fs.chmod(srcPath, 0o444);
    executedTools.push('php');
    const lint = await execFileAsync('php', ['-l', srcPath], { cwd: jobDir, env: workerChildEnv(), timeout: 10_000, maxBuffer: 2 * 1024 * 1024 }).catch((e) => e);
    const exitCode = exitCodeFromResult(lint, 1);
    return {
      summary: `Vérification syntaxique/exécution PHP (code ${exitCode}).`,
      exitCode,
      durationMs: Date.now() - start,
      executedTools,
      testResults: [
        {
          id: 'S2-PHP-01',
          title: `Analyse PHP CLI (${job.targetFunction})`,
          category: 'nominal',
          status: exitCode === 0 ? 'passed' : 'failed',
          durationMs: Date.now() - start,
          stdout: String(lint.stdout || ''),
          stderr: String(lint.stderr || ''),
          errorMessage: exitCode === 0 ? undefined : String(lint.stderr || lint.stdout || '').split('\n')[0],
        },
      ],
      stdout: String(lint.stdout || ''),
      stderr: String(lint.stderr || ''),
    };
  }

  return {
    summary: `Langage ${lang} non pris en charge par ce handler toolchain_test.`,
    exitCode: 1,
    durationMs: Date.now() - start,
    executedTools,
    stdout: '',
    stderr: `Unsupported language ${lang}`,
    limitations: [`Toolchain ${lang} non supportée dans cette version du Worker.`],
  };
}

async function runGhidraJob(jobDir, job, payload, controlUrl, token) {
  const start = Date.now();
  const baseName = path.basename(String(payload.fileName || 'target.bin')).replace(/[^a-zA-Z0-9._-]/g, '_') || 'target.bin';
  const binPath = safeJoin(jobDir, baseName);
  await downloadArtifactToSandbox(controlUrl, token, payload.artifactId, binPath);

  const binBytes = await fs.readFile(binPath);
  const scriptDir = path.join(__dirname, 'ghidra');
  const scriptBytes = await fs.readFile(path.join(scriptDir, 'DecompileAll.java')).catch(() => Buffer.alloc(0));
  // Cache key covers binary bytes + decompiler script so stale projects are invalidated on upgrade.
  const cacheKey = crypto.createHash('sha256').update(binBytes).update(scriptBytes).digest('hex').slice(0, 24);
  const cacheRoot = process.env.JEDI_GHIDRA_CACHE_DIR || path.join(os.tmpdir(), 'jedi-ghidra-cache');
  const projDir = path.join(cacheRoot, cacheKey);
  const projName = `Jedi_${cacheKey}`;
  const gprPath = path.join(projDir, `${projName}.gpr`);
  const importedName = 'jedi_target.bin';
  const inputPath = path.join(projDir, importedName);
  await fs.mkdir(projDir, { recursive: true });

  let ghidraCacheHit = false;
  try {
    await fs.access(gprPath);
    ghidraCacheHit = true;
  } catch {
    ghidraCacheHit = false;
  }
  if (!ghidraCacheHit) {
    await fs.writeFile(inputPath, binBytes);
  }

  const ghidraBin = process.env.GHIDRA_HEADLESS_BIN || path.join(process.env.GHIDRA_HOME || '/opt/ghidra', 'support', 'analyzeHeadless');
  const outJsonPath = safeJoin(jobDir, 'decompiled.json');
  const renameSpec = String(payload.renameSpec || payload.renames || '').trim().slice(0, 1000);
  const timeoutMs = Math.max(30_000, Math.min(600_000, Number(process.env.JEDI_GHIDRA_TIMEOUT_MS) || 180_000));

  const ghidraArgs = ghidraCacheHit
    ? [
        projDir,
        projName,
        '-process',
        importedName,
        '-noanalysis',
        '-scriptPath',
        scriptDir,
        '-postScript',
        'DecompileAll.java',
        outJsonPath,
        job.targetFunction || '',
        renameSpec,
      ]
    : [
        projDir,
        projName,
        '-import',
        inputPath,
        '-scriptPath',
        scriptDir,
        '-postScript',
        'DecompileAll.java',
        outJsonPath,
        job.targetFunction || '',
        renameSpec,
      ];

  const res = await execFileAsync(ghidraBin, ghidraArgs, {
    cwd: jobDir,
    env: workerChildEnv(),
    timeout: timeoutMs,
    maxBuffer: 8 * 1024 * 1024,
  }).catch((e) => e);

  let decompiledFunctions = [];
  let ghidraStrings = [];
  let ghidraGlobals = [];
  let renamesApplied = [];
  let pseudoC = '';
  try {
    const raw = await fs.readFile(outJsonPath, 'utf8');
    const parsed = JSON.parse(raw);
    decompiledFunctions = Array.isArray(parsed.functions) ? parsed.functions : [];
    ghidraStrings = Array.isArray(parsed.strings) ? parsed.strings : [];
    ghidraGlobals = Array.isArray(parsed.globals) ? parsed.globals : [];
    renamesApplied = Array.isArray(parsed.renamesApplied) ? parsed.renamesApplied : [];
    pseudoC = decompiledFunctions
      .map((f) => `// ${f.name} @ ${f.address}\n// ${f.signature}\n${f.pseudoC}`)
      .join('\n\n');
  } catch {
    // JSON absent if headless failed
  }

  const exitCode = exitCodeFromResult(res, 1);
  return {
    summary:
      decompiledFunctions.length > 0
        ? `Ghidra Headless (${ghidraCacheHit ? 'cache' : 'analyse'}) : ${decompiledFunctions.length} fonction(s), ${ghidraStrings.length} chaîne(s), ${ghidraGlobals.length} globale(s).`
        : 'Ghidra Headless terminé sans fonction décompilée.',
    exitCode,
    durationMs: Date.now() - start,
    executedTools: ['Ghidra analyzeHeadless', 'DecompileAll.java'],
    pseudoC,
    decompiledFunctions,
    ghidraStrings,
    ghidraGlobals,
    ghidraCacheHit,
    renamesApplied,
    stdout: String(res.stdout || '').slice(-4000),
    stderr: String(res.stderr || '').slice(-2000),
  };
}

const TOOL_INSTALL_MANAGERS = ['pip', 'npm', 'cargo', 'go'];
const TOOL_INSTALL_MAX_PACKAGES = 15;
const TOOL_INSTALL_MAX_SPEC_LEN = 160;
const TOOL_INSTALL_PATTERNS = {
  pip: /^[a-zA-Z0-9][a-zA-Z0-9._\[\]-]*(?:(?:==|>=|<=|~=|!=|>|<)[a-zA-Z0-9._+-]+(?:,(?:==|>=|<=|~=|!=|>|<)[a-zA-Z0-9._+-]+)*)?$/,
  npm: /^(?:@[a-z0-9._-]+\/)?[a-z0-9._-]+(?:@[a-zA-Z0-9._+-]+)?$/,
  cargo: /^[a-zA-Z0-9][a-zA-Z0-9_-]*(?:@[0-9][a-zA-Z0-9._+-]*)?$/,
  go: /^[a-zA-Z0-9][a-zA-Z0-9._~\/-]*(?:@[a-zA-Z0-9._+-]+)?$/,
};
const TOOL_INSTALL_FORBIDDEN_SUBS = ['..', '://', 'git+', 'file:', 'ssh:', 'http:', 'https:'];

function getToolsDir() {
  return path.resolve((process.env.JEDI_TOOLS_DIR || '/home/jedi/tools').trim() || '/home/jedi/tools');
}

function toolsEnvPaths(toolsDir) {
  return {
    binDir: path.join(toolsDir, 'bin'),
    pyDir: path.join(toolsDir, 'python'),
    pyBinDir: path.join(toolsDir, 'python', 'bin'),
    npmDir: path.join(toolsDir, 'npm'),
    npmBinDir: path.join(toolsDir, 'npm', 'bin'),
    cargoDir: path.join(toolsDir, 'cargo'),
    cargoBinDir: path.join(toolsDir, 'cargo', 'bin'),
    goDir: path.join(toolsDir, 'go'),
  };
}

export function validateToolInstallRequest(payload) {
  const manager = typeof payload?.manager === 'string' ? payload.manager.trim().toLowerCase() : '';
  if (!TOOL_INSTALL_MANAGERS.includes(manager)) {
    throw new Error(
      `Gestionnaire refusé ("${manager || 'vide'}"). Seuls ${TOOL_INSTALL_MANAGERS.join(', ')} sont autorisés en espace utilisateur dans jedi-heavy-worker (les paquets système root comme apt restent figés dans l'image Docker).`,
    );
  }
  const rawPackages = payload?.packages;
  if (!Array.isArray(rawPackages) || rawPackages.length === 0) {
    throw new Error('Indiquez entre 1 et 15 paquets à installer dans "packages".');
  }
  if (rawPackages.length > TOOL_INSTALL_MAX_PACKAGES) {
    throw new Error(`Trop de paquets demandés (${rawPackages.length}, maximum ${TOOL_INSTALL_MAX_PACKAGES}).`);
  }
  const pattern = TOOL_INSTALL_PATTERNS[manager];
  const packages = [];
  const seen = new Set();
  for (const item of rawPackages) {
    if (typeof item !== 'string') {
      throw new Error('Chaque nom de paquet doit être une chaîne de caractères.');
    }
    const spec = item.trim();
    if (!spec) throw new Error('Nom de paquet vide refusé.');
    if (spec.length > TOOL_INSTALL_MAX_SPEC_LEN) {
      throw new Error(`Spécification de paquet trop longue (max ${TOOL_INSTALL_MAX_SPEC_LEN} caractères).`);
    }
    if (spec.startsWith('-')) {
      throw new Error(`Option/drapeau refusé dans le nom de paquet : "${spec}".`);
    }
    if (/[\s;|&$`\\'"(){}\r\n\0]/.test(spec)) {
      throw new Error(`Caractères interdits dans le nom de paquet : "${spec}".`);
    }
    const lower = spec.toLowerCase();
    if (TOOL_INSTALL_FORBIDDEN_SUBS.some((sub) => lower.includes(sub))) {
      throw new Error(`Source de paquet non autorisée (URL/chemin/git interdit) : "${spec}".`);
    }
    if (!pattern.test(spec)) {
      throw new Error(`Nom de paquet invalide pour ${manager} : "${spec}".`);
    }
    if (!seen.has(spec)) {
      seen.add(spec);
      packages.push(spec);
    }
  }
  return { manager, packages };
}

/** Environnement des processus cibles : jamais les secrets du worker. */
function workerChildEnv(extra = {}) {
  const env = { ...process.env, ...extra };
  for (const key of [
    'JEDI_WORKER_TOKEN',
    'JEDI_API_TOKEN',
    'JEDI_WORKER_TOKEN_HASH',
    'JEDI_WORKER_SECRET',
  ]) {
    delete env[key];
  }
  if (process.env.JEDI_TOOLS_DIR) {
    const t = toolsEnvPaths(getToolsDir());
    const prefixPath = [t.binDir, t.pyBinDir, t.npmBinDir, t.cargoBinDir].join(path.delimiter);
    env.PATH = env.PATH ? `${prefixPath}${path.delimiter}${env.PATH}` : prefixPath;
    env.PYTHONPATH = env.PYTHONPATH ? `${t.pyDir}${path.delimiter}${env.PYTHONPATH}` : t.pyDir;
    env.PIP_TARGET = t.pyDir;
    env.NPM_CONFIG_PREFIX = t.npmDir;
    env.CARGO_HOME = t.cargoDir;
    env.GOPATH = t.goDir;
    env.GOBIN = t.binDir;
  }
  return env;
}

async function runToolInstallJob(payload) {
  if (process.env.JEDI_ALLOW_WORKER_TOOL_INSTALL !== '1') {
    throw new Error(
      'Installation d’outils désactivée sur ce worker (JEDI_ALLOW_WORKER_TOOL_INSTALL != 1). Utilisez jedi-heavy-worker.',
    );
  }
  const { manager, packages } = validateToolInstallRequest(payload);
  const toolsDir = getToolsDir();
  await fs.access(toolsDir, fsConstants.W_OK);
  const t = toolsEnvPaths(toolsDir);
  await Promise.all([
    fs.mkdir(t.binDir, { recursive: true }),
    fs.mkdir(t.pyBinDir, { recursive: true }),
    fs.mkdir(t.npmBinDir, { recursive: true }),
    fs.mkdir(t.cargoBinDir, { recursive: true }),
    fs.mkdir(t.goDir, { recursive: true }),
  ]);

  let cmd = '';
  let args = [];
  if (manager === 'pip') {
    cmd = 'python3';
    args = [
      '-m',
      'pip',
      'install',
      '--no-cache-dir',
      '--no-warn-script-location',
      '--break-system-packages',
      '--target',
      t.pyDir,
      '--',
      ...packages,
    ];
  } else if (manager === 'npm') {
    cmd = 'npm';
    args = ['install', '--global', '--prefix', t.npmDir, '--no-audit', '--no-fund', '--', ...packages];
  } else if (manager === 'cargo') {
    cmd = 'cargo';
    args = ['install', '--root', t.cargoDir, '--', ...packages];
  } else if (manager === 'go') {
    cmd = 'go';
    // Every package spec is validated against TOOL_INSTALL_PATTERNS.go and cannot start with '-'.
    args = ['install', ...packages];
  }

  let stdout = '';
  let stderr = '';
  let exitCode = 0;
  try {
    const res = await runExecFile(cmd, args, {
      cwd: toolsDir,
      timeout: 180_000,
      maxBuffer: DEFAULT_TOOL_MAX_BUFFER,
      extraEnv: {
        PIP_TARGET: t.pyDir,
        NPM_CONFIG_PREFIX: t.npmDir,
        CARGO_HOME: t.cargoDir,
        GOPATH: t.goDir,
        GOBIN: t.binDir,
      },
    });
    stdout = String(res.stdout || '').slice(-6000);
    stderr = String(res.stderr || '').slice(-3000);
  } catch (err) {
    exitCode = exitCodeFromResult(err, 1);
    stdout = String(err?.stdout || '').slice(-6000);
    stderr = String(err?.stderr || err?.message || '').slice(-3000);
    return {
      summary: `Échec installation ${manager} (${packages.join(', ')}) — code ${exitCode}.`,
      manager,
      packages,
      toolsDir,
      exitCode,
      stdout,
      stderr,
    };
  }

  // Persist lightweight installation manifest inside the persistent volume
  const manifestPath = path.join(toolsDir, 'installed.json');
  let manifest = [];
  try {
    const parsed = JSON.parse(await fs.readFile(manifestPath, 'utf8'));
    if (Array.isArray(parsed)) manifest = parsed;
  } catch {
    manifest = [];
  }
  const now = new Date().toISOString();
  for (const pkg of packages) {
    const key = `${manager}:${pkg}`;
    manifest = manifest.filter((entry) => `${entry?.manager}:${entry?.package}` !== key);
    manifest.push({ manager, package: pkg, installedAt: now });
  }
  const tmpManifest = `${manifestPath}.tmp`;
  await fs.writeFile(tmpManifest, JSON.stringify(manifest.slice(-200), null, 2), 'utf8');
  await fs.rename(tmpManifest, manifestPath);

  return {
    summary: `Installé via ${manager} dans ${toolsDir} : ${packages.join(', ')}.`,
    manager,
    packages,
    toolsDir,
    exitCode: 0,
    stdout,
    stderr,
    persisted: true,
    manifestCount: Math.min(200, manifest.length),
  };
}

function sanitizeSessionId(raw) {
  return String(raw || '').replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 64);
}

async function resolveWorkDir(jobDir, payload, options = {}) {
  const sid = sanitizeSessionId(payload && payload.sessionId);
  if (!sid || options.persistent === false) return { workDir: jobDir, sessionId: null };
  const dir = path.join(os.tmpdir(), 'jedi-worker-sessions', sid);
  await fs.mkdir(dir, { recursive: true });
  return { workDir: dir, sessionId: sid };
}

function workerCyclicPattern(length = 512) {
  // Same order-4 De Bruijn sequence over a-z as server/crashTriage.ts (unique 4-grams).
  const alphabet = 'abcdefghijklmnopqrstuvwxyz';
  const needed = Math.max(1, Math.min(Math.floor(length), 100000));
  const order = 4;
  const a = new Array(order * alphabet.length + order + 1).fill(0);
  const out = [];
  const db = (t, p) => {
    if (out.length >= needed) return;
    if (t > order) {
      if (order % p === 0) {
        for (let j = 1; j <= p && out.length < needed; j++) out.push(alphabet[a[j]]);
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

function findWorkerCyclicOffset(hexAddr, pattern) {
  try {
    const val = BigInt(hexAddr);
    if (val <= 0n) return null;
    const bytes = [];
    for (const width of [4, 8]) {
      const buf = Buffer.alloc(width);
      for (let i = 0; i < width; i++) buf[i] = Number((val >> BigInt(i * 8)) & 0xffn);
      if (buf.every((b) => b >= 0x61 && b <= 0x7a)) {
        const idx = pattern.indexOf(buf.toString('latin1'));
        if (idx >= 0) return idx;
      }
    }
  } catch {
    // ignore unparsable register values
  }
  return null;
}

function pickQemuBinary(fileOut) {
  const lower = String(fileOut || '').toLowerCase();
  if (lower.includes('aarch64') || lower.includes('arm64')) return 'qemu-aarch64';
  if (lower.includes('riscv')) return 'qemu-riscv64';
  if (lower.includes('s390')) return 'qemu-s390x';
  if (lower.includes('mips64')) {
    const le = lower.includes('little endian') || lower.includes('mipsel');
    return le ? 'qemu-mips64el' : 'qemu-mips64';
  }
  if (lower.includes('mips')) {
    const le = lower.includes('little endian') || lower.includes('mipsel');
    return le ? 'qemu-mipsel' : 'qemu-mips';
  }
  if (lower.includes('powerpc') || /\bppc/.test(lower)) {
    if (lower.includes('64')) return lower.includes('little endian') ? 'qemu-ppc64le' : 'qemu-ppc64';
    return 'qemu-ppc';
  }
  if (lower.includes('intel 80386') || lower.includes('x86-64')) return null; // natif possible
  if (lower.includes('arm')) return 'qemu-arm';
  return 'qemu-arm';
}

async function runQemuJob(jobDir, job, payload, controlUrl, token) {
  const start = Date.now();
  const { workDir, sessionId } = await resolveWorkDir(jobDir, payload);
  const binPath = safeJoin(workDir, payload.fileName || 'target.elf');
  if (payload.artifactId) {
    await downloadArtifactToSandbox(controlUrl, token, payload.artifactId, binPath);
  } else {
    await fs.access(binPath).catch(() => {
      throw new Error('Aucun artifactId ni fichier déjà présent dans la session Worker.');
    });
  }

  const fileOut = await runExecFile('file', ['-b', binPath], { timeout: 3000, maxBuffer: 1024 * 1024 })
    .then((r) => r.stdout.trim())
    .catch(() => '');
  const qemuCmd = pickQemuBinary(fileOut);
  const runCmd = qemuCmd || binPath;

  const argvPrefix = Array.isArray(payload.argvPrefix)
    ? payload.argvPrefix.slice(0, 16).map((a) => String(a).slice(0, 1024))
    : [];
  const argv = Array.isArray(payload.argv)
    ? payload.argv.slice(0, 32).map((a) => String(a).slice(0, 4096))
    : [];
  const stdinBuf = typeof payload.stdinBase64 === 'string' && payload.stdinBase64.length > 0
    ? Buffer.from(payload.stdinBase64, 'base64')
    : typeof payload.stdin === 'string'
      ? Buffer.from(payload.stdin, 'utf8')
      : undefined;
  const timeoutMs = Math.max(1000, Math.min(60_000, Number(payload.timeoutMs || process.env.JEDI_QEMU_TIMEOUT_MS) || 15_000));

  const env = { PATH: process.env.PATH || '/usr/bin:/bin', LANG: 'C', HOME: workDir };
  if (payload.env && typeof payload.env === 'object') {
    for (const [k, v] of Object.entries(payload.env).slice(0, 24)) {
      if (/^[A-Za-z_][A-Za-z0-9_]{0,63}$/.test(k) && k !== 'PATH' && k !== 'LD_AUDIT') {
        env[k] = String(v).slice(0, 2048);
      }
    }
  }

  const qemuArgs = [];
  if (qemuCmd && typeof payload.qemuLdPrefix === 'string' && payload.qemuLdPrefix.startsWith('/')) {
    qemuArgs.push('-L', payload.qemuLdPrefix.slice(0, 512));
  }
  let gdbstubPort = null;
  let spawnCmd = runCmd;
  let spawnArgs = qemuCmd ? [...qemuArgs, binPath, ...argvPrefix, ...argv] : [...argvPrefix, ...argv];
  if (payload.gdbserver) {
    gdbstubPort = Math.max(1, Math.min(65535, Number(payload.gdbstubPort) || 1234));
    if (qemuCmd) {
      // QEMU gdbstub bound to loopback only (never expose the stub on the bridge network).
      spawnArgs = [...qemuArgs, '-gdb', `tcp:127.0.0.1:${gdbstubPort}`, binPath, ...argvPrefix, ...argv];
    } else {
      // Native target: real gdbserver listening on loopback, inferior gets stdin/env/argv.
      spawnCmd = 'gdbserver';
      spawnArgs = [`127.0.0.1:${gdbstubPort}`, binPath, ...argvPrefix, ...argv];
    }
  }

  const res = await new Promise((resolve) => {
    const child = spawn(spawnCmd, spawnArgs, {
      cwd: workDir,
      detached: true,
      stdio: ['pipe', 'pipe', 'pipe'],
      env,
    });
    let stdout = '';
    let stderr = '';
    let killed = false;
    const timer = setTimeout(() => {
      killed = true;
      try {
        if (child.pid) process.kill(-child.pid, 'SIGKILL');
        else child.kill('SIGKILL');
      } catch {
        try { child.kill('SIGKILL'); } catch { /* already exited */ }
      }
    }, timeoutMs);
    child.stdout.on('data', (c) => {
      if (stdout.length < 64_000) stdout += c.toString('utf8');
    });
    child.stderr.on('data', (c) => {
      if (stderr.length < 32_000) stderr += c.toString('utf8');
    });
    child.on('error', (err) => {
      clearTimeout(timer);
      resolve({ code: 127, signal: null, stdout, stderr: err.message, killed });
    });
    child.on('close', (code, signal) => {
      clearTimeout(timer);
      resolve({ code, signal, stdout, stderr, killed });
    });
    child.stdin.on('error', () => undefined);
    if (stdinBuf && stdinBuf.length > 0) {
      child.stdin.write(stdinBuf);
    }
    child.stdin.end();
  });

  const exitCode = typeof res.code === 'number' ? res.code : null;
  const crashed = Boolean(res.signal) && ['SIGSEGV', 'SIGABRT', 'SIGBUS', 'SIGFPE', 'SIGILL'].includes(res.signal);
  const gdbFailed = Boolean(gdbstubPort) && !res.killed && /error|ENOENT|no such file|not found/i.test(res.stderr || '');
  const pass = gdbstubPort
    ? res.killed && !gdbFailed
    : exitCode === 0 && !res.killed && !res.signal;
  return {
    summary: gdbstubPort
      ? gdbFailed
        ? `Échec du serveur gdb ${qemuCmd ? 'QEMU-user' : 'native (gdbserver)'} sur 127.0.0.1:${gdbstubPort} (${String(res.stderr || '').split('\n')[0].slice(0, 120)}).`
        : `Serveur gdb ${qemuCmd ? 'QEMU-user' : 'native (gdbserver)'} actif sur 127.0.0.1:${gdbstubPort} pendant ${timeoutMs} ms (stub ouvert, session limitée au timeout).`
      : res.killed
        ? `Exécution ${qemuCmd || 'native'} expirée (${timeoutMs} ms).`
        : res.signal
          ? `Exécution ${qemuCmd || 'native'} arrêtée par signal ${res.signal}.`
          : `Exécution ${qemuCmd || 'native'} terminée (code ${exitCode}).`,
    exitCode,
    durationMs: Date.now() - start,
    executedTools: [qemuCmd || 'native', 'file', ...(gdbstubPort ? ['gdbserver'] : [])],
    testResults: [
      {
        id: 'S2-QEMU-01',
        title: `Émulation dynamique ${qemuCmd || 'native'} (${payload.fileName || 'ELF'})${gdbstubPort ? ' + stub gdb' : ''}`,
        category: crashed ? 'security' : 'nominal',
        status: pass ? 'passed' : 'failed',
        durationMs: Date.now() - start,
        stdout: `${fileOut}\n${res.stdout || ''}`.trim().slice(0, 3000),
        stderr: String(res.stderr || '').slice(0, 2000),
        errorMessage: pass
          ? undefined
          : res.killed
            ? `Timeout (${timeoutMs} ms)`
            : res.signal
              ? `Signal reçu : ${res.signal}`
              : exitCode === 0
                ? undefined
                : `Processus QEMU arrêté avec code ${exitCode}`,
      },
    ],
    stdout: String(res.stdout || '').slice(0, 4000),
    stderr: String(res.stderr || '').slice(0, 2000),
    sessionId: sessionId || undefined,
    gdbstubPort: gdbstubPort || undefined,
  };
}

async function runPwnAnalysisJob(jobDir, job, payload, controlUrl, token) {
  const start = Date.now();
  const binPath = safeJoin(jobDir, payload.fileName || 'target.elf');
  await downloadArtifactToSandbox(controlUrl, token, payload.artifactId, binPath);
  const executedTools = [];
  const notes = [];
  const run = async (cmd, args, timeout = 10_000) => {
    try {
      const r = await execFileAsync(cmd, args, { timeout, maxBuffer: 4 * 1024 * 1024, env: workerChildEnv() });
      return { ok: true, out: String(r.stdout || ''), err: String(r.stderr || '') };
    } catch (e) {
      return { ok: false, out: String((e && e.stdout) || ''), err: String((e && e.stderr) || (e && e.message) || '') };
    }
  };

  const fileOut = await run('file', ['-b', binPath]);
  executedTools.push('file');
  const checksec = await run('checksec', [`--file=${binPath}`], 7000);
  if (checksec.out || checksec.err) executedTools.push('checksec');
  const seccomp = await run('seccomp-tools', ['dump', binPath], 12_000);
  if (seccomp.ok || /Seccomp|ALLOW|ERRNO|TRACE/.test(seccomp.out + seccomp.err)) executedTools.push('seccomp-tools');
  const gadgets = await run('ROPgadget', ['--binary', binPath, '--depth', '6', '--nojop', '--nosys'], 15_000);
  if (gadgets.out || gadgets.err) executedTools.push('ROPgadget');
  const stringsRes = await run('strings', ['-a', binPath], 7000);
  if (stringsRes.out) executedTools.push('strings');
  const text = stringsRes.out.slice(0, 1_500_000);
  const glibcRefs = [...text.matchAll(/GLIBC_2\.(\d+)/g)].map((m) => Number(m[1]));
  const maxGlbc = glibcRefs.length ? `2.${Math.max(...glibcRefs)}` : null;
  const hooks = ['__free_hook', '__malloc_hook', '__realloc_hook'].filter((h) => text.includes(h));
  const interesting = text
    .split(/\r?\n/)
    .filter((l) => /(system|\/bin\/sh|commit_creds|win|flag|secret|password|admin)/i.test(l) && l.length < 160)
    .slice(0, 12);

  // Crash triage with gdb + cyclic De Bruijn pattern
  const cyclic = workerCyclicPattern(512);
  const inputPath = safeJoin(jobDir, 'cyclic_input.bin');
  await fs.writeFile(inputPath, cyclic, 'utf8');
  const runMode = payload.crashMode === 'argv' ? 'argv' : 'stdin';
  const gdbArgs = [
    '-q', '-batch', '-nx',
    '-ex', 'set pagination off',
    '-ex', 'set confirm off',
    ...(runMode === 'stdin' ? ['-ex', `run < ${inputPath}`] : ['-ex', `run ${cyclic}`]),
    '-ex', 'info registers',
    '-ex', 'x/16gx $rsp',
    '-ex', 'x/i $pc',
    '-ex', 'bt 8',
    '--args', binPath,
  ];
  const gdb = await run('gdb', gdbArgs, 15_000);
  const usedGdb = gdb.out || gdb.err;
  if (usedGdb) executedTools.push('gdb');
  const regs = {};
  for (const line of gdb.out.split(/\r?\n/)) {
    const m = line.trim().match(/^([a-z][a-z0-9]{1,4})\s+(0x[0-9a-f]+)/i);
    if (m && ['rip', 'rsp', 'rbp', 'rax', 'rbx', 'rcx', 'rdx', 'rdi', 'rsi'].includes(m[1].toLowerCase())) {
      regs[m[1].toLowerCase()] = m[2].toLowerCase();
    }
  }
  const registerCyclicOffsets = {};
  for (const [name, value] of Object.entries(regs)) {
    const off = findWorkerCyclicOffset(value, cyclic);
    if (off !== null) registerCyclicOffsets[name] = off;
  }
  // A `ret` on a non-canonical cyclic address faults while RIP still points to
  // the `ret` instruction; the controlled target then sits at [rsp].
  const stackWords = [];
  for (const line of gdb.out.split(/\r?\n/)) {
    const mem = line.match(/^0x[0-9a-f]+(?:\s*<[^>]*>)?:\s*(.+)$/i);
    if (!mem) continue;
    for (const m of mem[1].matchAll(/0x[0-9a-f]{8,16}/gi)) stackWords.push(m[0]);
  }
  let ripOffset = regs.rip ? findWorkerCyclicOffset(regs.rip, cyclic) : null;
  let offsetSource = ripOffset !== null ? 'rip' : null;
  if (ripOffset === null) {
    for (const word of stackWords) {
      const off = findWorkerCyclicOffset(word, cyclic);
      if (off !== null) {
        ripOffset = off;
        offsetSource = 'stack-top';
        break;
      }
    }
  }
  const faultMatch = gdb.out.match(/Program received signal (SIG[A-Z0-9]+)/) || gdb.err.match(/Program received signal (SIG[A-Z0-9]+)/);
  const signal = faultMatch ? faultMatch[1] : null;
  const hasCrash = Boolean(signal);
  const gadgetLines = gadgets.out.split(/\r?\n/).filter((l) => /^0x[0-9a-f]+\s*:/.test(l)).slice(0, 25);

  const summary = hasCrash
    ? `Crash ${signal} sous gdb${ripOffset !== null ? ` — offset RIP cyclique = ${ripOffset}${offsetSource === 'stack-top' ? ' (pile [rsp])' : ''}` : ''}${Object.keys(registerCyclicOffsets).length ? ` ; registres cycliques=${JSON.stringify(registerCyclicOffsets)}` : ''}${hooks.length ? ` ; hooks=${hooks.join(',')}` : ''}${maxGlbc ? ` ; GLIBC max=${maxGlbc}` : ''}.`
    : `Analyse pwn terminée (checksec/ROPgadget/gdb)${usedGdb ? ' : pas de crash détecté avec l’entrée cyclique' : ' : gdb indisponible'}.`;
  const stdoutPayload = JSON.stringify({
    file: fileOut.out.trim(),
    checksec: (checksec.out || checksec.err).trim().slice(0, 2500),
    seccomp: (seccomp.out || seccomp.err).trim().slice(0, 1500),
    glibcMaxRef: maxGlbc,
    hooks,
    interestingStrings: interesting,
    registers: regs,
    registerCyclicOffsets,
    signal,
    ripOffset,
    ripOffsetSource: offsetSource,
    stackWords: stackWords.slice(0, 16),
    gadgets: gadgetLines,
    notes,
  }, null, 2);

  return {
    summary,
    exitCode: 0,
    durationMs: Date.now() - start,
    executedTools,
    testResults: [
      {
        id: 'S2-PWN-01',
        title: `Triage pwn & crash cyclique (${payload.fileName || 'ELF'})`,
        category: 'security',
        status: hasCrash ? 'failed' : 'passed',
        durationMs: Date.now() - start,
        stdout: stdoutPayload.slice(0, 3500),
        stderr: (gdb.err || checksec.err || '').slice(0, 1500),
        errorMessage: hasCrash
          ? `Crash ${signal}${ripOffset !== null ? ` avec contrôle RIP à l’offset ${ripOffset}` : ''} (registres: rip=${regs.rip || '?'}).`
          : undefined,
      },
    ],
    stdout: stdoutPayload.slice(0, 4000),
    stderr: (gdb.err || '').slice(0, 2000),
  };
}

async function runHeapAnalysisJob(jobDir, job, payload, controlUrl, token) {
  const start = Date.now();
  const binPath = safeJoin(jobDir, payload.fileName || 'target.elf');
  await downloadArtifactToSandbox(controlUrl, token, payload.artifactId, binPath);
  let libcPath = null;
  if (payload.libcArtifactId) {
    libcPath = safeJoin(jobDir, 'libc.so.6');
    await downloadArtifactToSandbox(controlUrl, token, payload.libcArtifactId, libcPath);
  }
  const run = async (cmd, args, timeout = 10_000) => {
    try {
      const r = await runExecFile(cmd, args, { timeout, maxBuffer: 4 * 1024 * 1024 });
      return { ok: true, out: String(r.stdout || ''), err: String(r.stderr || '') };
    } catch (e) {
      return { ok: false, out: String((e && e.stdout) || ''), err: String((e && e.stderr) || (e && e.message) || '') };
    }
  };
  const executedTools = ['file', 'strings'];
  const binStr = await run('strings', ['-a', binPath]);
  const libcStr = libcPath ? await run('strings', ['-a', libcPath]) : { out: '' };
  const combined = `${libcStr.out}\n${binStr.out}`.slice(0, 3_000_000);
  const refs = [...combined.matchAll(/GLIBC_2\.(\d+)/g)].map((m) => Number(m[1]));
  const maxMinor = refs.length ? Math.max(...refs) : null;
  const banner = combined.match(/GNU C Library[^\n\0]{0,100}?(\d+)\.(\d+)/);
  const major = banner ? Number(banner[1]) : maxMinor !== null ? 2 : null;
  const minor = banner ? Number(banner[2]) : maxMinor;
  const musl = /musl libc|ld-musl/i.test(combined);
  const allocator = musl ? 'musl' : major !== null ? 'glibc' : 'unknown';
  const atLeast = (maj, mn) => major !== null && minor !== null && (major > maj || (major === maj && minor >= mn));
  const hasTcache = allocator === 'glibc' ? atLeast(2, 26) : false;
  const safeLinking = allocator === 'glibc' ? atLeast(2, 32) : false;
  const hasHooks = ['__free_hook', '__malloc_hook', '__realloc_hook'].filter((h) => combined.includes(h));
  const hooksPresent = allocator === 'glibc' ? !atLeast(2, 34) && (hasHooks.length > 0 || atLeast(2, 26)) : false;
  const ioTargets = ['_IO_list_all', '_IO_str_jumps', '_IO_wfile_jumps', 'setcontext'].filter((h) => combined.includes(h));
  const techniques = [];
  if (hasTcache) {
    techniques.push({ name: 'tcache poisoning', applicable: !safeLinking, reason: safeLinking ? 'Safe-linking actif (>=2.32)' : 'Pas de safe-linking' });
    techniques.push({ name: 'tcache dup', applicable: true, reason: atLeast(2, 29) ? 'Clé tcache présente (>=2.29)' : 'Sans clé tcache' });
  }
  if (hooksPresent) techniques.push({ name: 'hook overwrite', applicable: true, reason: `Hooks: ${hasHooks.join(', ') || 'présents <2.34'}` });
  if (ioTargets.length) techniques.push({ name: 'FSOP', applicable: true, reason: ioTargets.join(', ') });
  const version = major !== null && minor !== null ? `${major}.${minor}` : 'inconnue';
  const summary = `Heap/${allocator} ${version} : tcache=${hasTcache}, safe-linking=${safeLinking}, hooks=${hooksPresent}, FSOP=${ioTargets.length > 0}.`;
  const payloadOut = JSON.stringify({ allocator, version, hasTcache, safeLinking, hooksPresent, hookSymbols: hasHooks, ioTargets, techniques }, null, 2);
  return {
    summary,
    exitCode: 0,
    durationMs: Date.now() - start,
    executedTools,
    testResults: [
      {
        id: 'S2-HEAP-01',
        title: `Analyse heap/allocateur (${payload.fileName || 'binaire'})`,
        category: 'security',
        status: 'passed',
        durationMs: Date.now() - start,
        stdout: payloadOut,
        stderr: '',
      },
    ],
    stdout: payloadOut.slice(0, 4000),
    stderr: '',
  };
}

async function runKernelAnalysisJob(jobDir, job, payload, controlUrl, token) {
  const start = Date.now();
  const artifactPath = safeJoin(jobDir, payload.fileName || 'kernel.bin');
  await downloadArtifactToSandbox(controlUrl, token, payload.artifactId, artifactPath);
  const run = async (cmd, args, timeout = 15_000) => {
    try {
      const r = await runExecFile(cmd, args, { timeout, maxBuffer: 8 * 1024 * 1024 });
      return { ok: true, out: String(r.stdout || ''), err: String(r.stderr || '') };
    } catch (e) {
      return { ok: false, out: String((e && e.stdout) || ''), err: String((e && e.stderr) || (e && e.message) || '') };
    }
  };
  const executedTools = ['file'];
  const fileOut = await run('file', ['-b', artifactPath]);
  const isBzImage = /bzImage|Linux kernel x86 boot executable/i.test(fileOut.out) || (!fileOut.out.includes('ELF') && payload.boot === true);
  let modinfo = '';
  let symbols = '';
  if (/ELF/.test(fileOut.out)) {
    const mi = await run('modinfo', [artifactPath]);
    if (mi.out) {
      modinfo = mi.out.slice(0, 2000);
      executedTools.push('modinfo');
    }
    const st = await run('strings', ['-a', artifactPath]);
    symbols = st.out
      .split(/\r?\n/)
      .filter((l) => /(commit_creds|prepare_kernel_cred|modprobe_path|copy_from_user|call_usermodehelper|__this_module|vermagic=|license=)/.test(l))
      .slice(0, 40)
      .join('\n');
    executedTools.push('strings');
  }

  let bootOut = '';
  let booted = false;
  let bootNote = '';
  const qemuSystem = (await probeBinary('qemu-system-x86_64', ['--version'])).ok
    ? 'qemu-system-x86_64'
    : (await probeBinary('qemu-system-aarch64', ['--version'])).ok
      ? 'qemu-system-aarch64'
      : null;
  if (payload.boot !== false && (payload.boot === true || isBzImage) && qemuSystem) {
    const qargs = [
      '-m', String(Math.max(64, Math.min(1024, Number(payload.memoryMb) || 256))),
      '-display', 'none',
      '-serial', 'mon:stdio',
      '-monitor', 'none',
      '-no-reboot',
      '-nic', 'none',
      '-kernel', artifactPath,
      '-append', typeof payload.append === 'string' && payload.append.trim() ? payload.append.slice(0, 512) : 'console=ttyS0 panic=-1',
    ];
    const boot = await new Promise((resolve) => {
      const child = spawn(qemuSystem, qargs, {
        cwd: jobDir,
        stdio: ['ignore', 'pipe', 'pipe'],
        env: { PATH: process.env.PATH || '/usr/bin:/bin', LANG: 'C', HOME: jobDir },
      });
      let out = '';
      const timer = setTimeout(() => {
        try { child.kill('SIGKILL'); } catch { /* ignore */ }
      }, Math.max(2000, Math.min(15_000, Number(payload.timeoutMs) || 8000)));
      child.stdout.on('data', (c) => { if (out.length < 32_000) out += c.toString('utf8'); });
      child.stderr.on('data', (c) => { if (out.length < 32_000) out += c.toString('utf8'); });
      child.on('error', (e) => { clearTimeout(timer); resolve(`${out}\n${e.message}`); });
      child.on('close', () => { clearTimeout(timer); resolve(out); });
    });
    bootOut = boot.slice(-3000);
    booted = /Linux version \d+\.\d+/.test(bootOut);
    executedTools.push(qemuSystem);
    bootNote = booted ? 'Bannière noyau Linux détectée sur la console série QEMU-system.' : 'Aucune bannière noyau détectée (timeout ou image non bootable sans rootfs).';
  } else if (isBzImage && !qemuSystem) {
    bootNote = 'qemu-system absent du worker : analyse statique seule.';
  }

  const parsed = {
    file: fileOut.out.trim(),
    modinfo,
    kernelSymbols: symbols ? symbols.split('\n').slice(0, 30) : [],
    booted,
    bootNote,
    bootTail: bootOut.slice(-1200),
  };
  const ok = Boolean(modinfo || symbols || booted);
  return {
    summary: `Analyse noyau ${payload.fileName || 'artefact'} : ${modinfo ? 'modinfo ok' : 'modinfo n/a'}, ${symbols ? 'symboles noyau repérés' : 'aucun symbole clé'}${bootNote ? ` ; ${bootNote}` : ''}.`,
    exitCode: 0,
    durationMs: Date.now() - start,
    executedTools,
    testResults: [
      {
        id: 'S2-KERNEL-01',
        title: `Analyse artefact noyau (${payload.fileName || 'kernel'})`,
        category: 'security',
        status: ok ? 'passed' : 'failed',
        durationMs: Date.now() - start,
        stdout: JSON.stringify(parsed, null, 2).slice(0, 3500),
        stderr: '',
        errorMessage: ok ? undefined : 'Signature noyau non reconnue (ni .modinfo, ni symboles clés, ni bannière de boot).',
      },
    ],
    stdout: JSON.stringify(parsed, null, 2).slice(0, 4000),
    stderr: '',
  };
}

async function runWinePeJob(jobDir, payload, controlUrl, token) {
  const start = Date.now();
  const pePath = safeJoin(jobDir, payload.fileName || 'target.exe');
  await downloadArtifactToSandbox(controlUrl, token, payload.artifactId, pePath);
  const winePrefix = path.join(jobDir, 'wineprefix');
  await fs.mkdir(winePrefix, { recursive: true });

  const res = await execFileAsync('wine', [pePath], {
    cwd: jobDir,
    env: workerChildEnv({ WINEPREFIX: winePrefix, WINEDEBUG: '-all' }),
    timeout: 12_000,
    maxBuffer: 4 * 1024 * 1024,
  }).catch((e) => e);

  const exitCode = exitCodeFromResult(res, 1);
  return {
    summary: `Exécution Windows PE sous Wine terminée (code ${exitCode}).`,
    exitCode,
    durationMs: Date.now() - start,
    executedTools: ['wine'],
    testResults: [
      {
        id: 'S2-WINE-01',
        title: `Exécution PE sous Wine (${payload.fileName || 'target.exe'})`,
        category: 'nominal',
        status: exitCode === 0 ? 'passed' : 'failed',
        durationMs: Date.now() - start,
        stdout: String(res.stdout || '').slice(0, 3000),
        stderr: String(res.stderr || '').slice(0, 2000),
        errorMessage: exitCode === 0 ? undefined : `Wine exit code ${exitCode}`,
      },
    ],
    stdout: String(res.stdout || '').slice(0, 4000),
    stderr: String(res.stderr || '').slice(0, 2000),
  };
}

async function runAndroidApkJob(jobDir, payload, controlUrl, token) {
  const start = Date.now();
  const apkPath = safeJoin(jobDir, payload.fileName || 'target.apk');
  await downloadArtifactToSandbox(controlUrl, token, payload.artifactId, apkPath);

  const decodedDir = path.join(jobDir, 'apk_decoded');
  const apktoolRes = await execFileAsync('apktool', ['d', '-f', '-o', decodedDir, apkPath], {
    cwd: jobDir,
    env: workerChildEnv(),
    timeout: 30_000,
    maxBuffer: 4 * 1024 * 1024,
  }).catch((e) => e);

  let manifest = '';
  try {
    manifest = await fs.readFile(path.join(decodedDir, 'AndroidManifest.xml'), 'utf8');
  } catch {
    manifest = '';
  }

  const exitCode = exitCodeFromResult(apktoolRes, 1);
  return {
    summary: manifest
      ? 'APK décodé par apktool avec AndroidManifest.xml extrait.'
      : `Inspection APK/JAR terminée (code ${exitCode}).`,
    exitCode,
    durationMs: Date.now() - start,
    executedTools: ['apktool'],
    stdout: `${apktoolRes.stdout || ''}\n${manifest.slice(0, 2500)}`.trim(),
    stderr: String(apktoolRes.stderr || '').slice(0, 2000),
  };
}

async function runPlaywrightJob(payload) {
  const start = Date.now();
  const targetUrl = String(payload.stagingUrl || '').trim();
  if (!targetUrl) {
    throw new Error('stagingUrl manquant pour le crawl Playwright.');
  }
  let parsedTarget;
  try {
    parsedTarget = new URL(targetUrl);
  } catch {
    throw new Error('stagingUrl invalide pour Playwright.');
  }
  if (parsedTarget.protocol !== 'http:' && parsedTarget.protocol !== 'https:') {
    throw new Error('stagingUrl doit utiliser http:// ou https://.');
  }
  const targetHost = parsedTarget.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (
    targetHost === 'metadata.google.internal' ||
    /^169\.254\./.test(targetHost) ||
    /^fe[89ab][0-9a-f]?:/i.test(targetHost) ||
    /^::ffff:(169\.254\.|a9fe:)/i.test(targetHost)
  ) {
    throw new Error('Adresse metadata/link-local bloquée pour le crawl Playwright.');
  }

  const { chromium } = await import('playwright');
  const browser = await chromium.launch({ headless: true, args: ['--no-sandbox'] });
  const webFindings = [];
  const screenshotsMeta = [];
  let fid = 1;

  try {
    let scopedAuthHeaders = {};
    if (payload.authHeaderValue) {
      const rawAuth = String(payload.authHeaderValue).trim();
      const headerMatch = rawAuth.match(/^(cookie|x-[a-z0-9-]+):\s*(.+)$/i);
      scopedAuthHeaders = headerMatch
        ? { [headerMatch[1]]: headerMatch[2].trim() }
        : { Authorization: rawAuth };
    }
    const context = await browser.newContext();
    await context.route('**/*', async (route) => {
      const req = route.request();
      let reqUrl;
      try {
        reqUrl = new URL(req.url());
      } catch {
        await route.abort();
        return;
      }
      const reqHost = reqUrl.hostname.toLowerCase().replace(/^\[|\]$/g, '');
      const isMeta =
        reqHost === 'metadata.google.internal' ||
        /^169\.254\./.test(reqHost) ||
        /^fe[89ab][0-9a-f]?:/i.test(reqHost) ||
        /^::ffff:(169\.254\.|a9fe:)/i.test(reqHost);
      if (isMeta || (reqUrl.protocol !== 'http:' && reqUrl.protocol !== 'https:' && reqUrl.protocol !== 'data:' && reqUrl.protocol !== 'blob:')) {
        await route.abort();
        return;
      }
      if (Object.keys(scopedAuthHeaders).length > 0 && reqUrl.origin === parsedTarget.origin) {
        await route.continue({ headers: { ...req.headers(), ...scopedAuthHeaders } });
        return;
      }
      await route.continue();
    });
    const page = await context.newPage();

    const consoleErrors = [];
    const pageErrors = [];
    page.on('console', (msg) => {
      if (msg.type() === 'error') consoleErrors.push(msg.text());
    });
    page.on('pageerror', (err) => {
      pageErrors.push(err.message);
    });

    const resp = await page.goto(targetUrl, { waitUntil: 'domcontentloaded', timeout: 15_000 });
    const status = resp ? resp.status() : 0;
    const title = await page.title().catch(() => '');
    const respHeaders = resp ? resp.headers() : {};
    screenshotsMeta.push({ url: targetUrl, title, status, consoleErrors: consoleErrors.length + pageErrors.length });

    // Defensive security-header checks
    const requiredHeaders = [
      ['content-security-policy', 'Content-Security-Policy absent'],
      ['x-content-type-options', 'X-Content-Type-Options: nosniff absent'],
      ['x-frame-options', 'X-Frame-Options absent (protection clickjacking)'],
      ['referrer-policy', 'Referrer-Policy absent'],
    ];
    if (parsedTarget.protocol === 'https:') {
      requiredHeaders.push(['strict-transport-security', 'Strict-Transport-Security (HSTS) absent sur HTTPS']);
    }
    for (const [hdrKey, desc] of requiredHeaders) {
      if (!respHeaders[hdrKey]) {
        webFindings.push({
          id: `PW-${String(fid++).padStart(2, '0')}`,
          method: 'GET',
          path: parsedTarget.pathname || '/',
          probeKind: 'missing_security_header',
          statusCode: status,
          vulnerable: true,
          detail: desc,
        });
      }
    }

    // Defensive cookie flag checks
    const cookies = await context.cookies().catch(() => []);
    for (const ck of cookies.slice(0, 12)) {
      const missingFlags = [];
      if (!ck.httpOnly) missingFlags.push('HttpOnly');
      if (parsedTarget.protocol === 'https:' && !ck.secure) missingFlags.push('Secure');
      if (!ck.sameSite || ck.sameSite === 'None') missingFlags.push('SameSite');
      if (missingFlags.length > 0) {
        webFindings.push({
          id: `PW-${String(fid++).padStart(2, '0')}`,
          method: 'GET',
          path: parsedTarget.pathname || '/',
          probeKind: 'cookie_flags',
          statusCode: status,
          vulnerable: true,
          detail: `Cookie "${ck.name}" sans attribut(s) : ${missingFlags.join(', ')}.`,
        });
      }
    }

    if (status >= 500 || pageErrors.length > 0) {
      webFindings.push({
        id: `PW-${String(fid++).padStart(2, '0')}`,
        method: 'GET',
        path: parsedTarget.pathname || '/',
        probeKind: pageErrors.length > 0 ? 'dom_pageerror' : 'http_5xx',
        statusCode: status,
        vulnerable: true,
        detail: pageErrors[0] || `Statut HTTP ${status} détecté par Chromium headless`,
      });
    }

    // Discover & crawl up to maxPages same-origin links for console/5xx health checks
    const maxPages = Math.max(1, Math.min(8, Number(payload.maxPages) || 5));
    const discoveredLinks = await page
      .evaluate(() => Array.from(document.querySelectorAll('a[href]')).map((a) => a.getAttribute('href') || '').slice(0, 40))
      .catch(() => []);
    const visited = new Set([parsedTarget.origin + parsedTarget.pathname]);
    for (const rawHref of discoveredLinks) {
      if (screenshotsMeta.length >= maxPages) break;
      let nextUrl;
      try {
        nextUrl = new URL(rawHref, targetUrl);
      } catch {
        continue;
      }
      if (nextUrl.origin !== parsedTarget.origin) continue;
      if (nextUrl.protocol !== 'http:' && nextUrl.protocol !== 'https:') continue;
      const key = nextUrl.origin + nextUrl.pathname;
      if (visited.has(key)) continue;
      visited.add(key);

      const errBefore = pageErrors.length;
      const cBefore = consoleErrors.length;
      const subResp = await page.goto(nextUrl.toString(), { waitUntil: 'domcontentloaded', timeout: 10_000 }).catch(() => null);
      const subStatus = subResp ? subResp.status() : 0;
      const subTitle = await page.title().catch(() => '');
      const newPageErrs = pageErrors.length - errBefore;
      const newConsoleErrs = consoleErrors.length - cBefore;
      screenshotsMeta.push({ url: nextUrl.toString(), title: subTitle, status: subStatus, consoleErrors: newConsoleErrs + newPageErrs });
      if (subStatus >= 500 || newPageErrs > 0) {
        webFindings.push({
          id: `PW-${String(fid++).padStart(2, '0')}`,
          method: 'GET',
          path: nextUrl.pathname || '/',
          probeKind: newPageErrs > 0 ? 'dom_pageerror' : 'http_5xx',
          statusCode: subStatus,
          vulnerable: true,
          detail: newPageErrs > 0 ? pageErrors[pageErrors.length - 1] : `Statut HTTP ${subStatus} sur route interne`,
        });
      }
    }

    // Safe reflected marker check on root query param
    const probeUrl = new URL(targetUrl);
    const marker = 'JEDI_XSS_PROBE_9182';
    probeUrl.searchParams.set('q', `<img src=x onerror="${marker}">`);
    const xssResp = await page.goto(probeUrl.toString(), { waitUntil: 'domcontentloaded', timeout: 12_000 }).catch(() => null);
    const bodyHtml = await page.content().catch(() => '');
    if (bodyHtml.includes(`<img src=x onerror="${marker}">`) || bodyHtml.includes(`<img src="x" onerror="${marker}">`)) {
      webFindings.push({
        id: `PW-${String(fid++).padStart(2, '0')}`,
        method: 'GET',
        path: probeUrl.pathname + probeUrl.search,
        probeKind: 'dom_xss_reflection',
        statusCode: xssResp ? xssResp.status() : 200,
        vulnerable: true,
        detail: 'Charge HTML reflétée sans échappement dans le DOM rendu par Chromium.',
      });
    } else {
      webFindings.push({
        id: `PW-${String(fid++).padStart(2, '0')}`,
        method: 'GET',
        path: parsedTarget.pathname || '/',
        probeKind: 'headless_render_check',
        statusCode: status,
        vulnerable: false,
        detail: `Page(s) rendue(s) : ${screenshotsMeta.length}, ${consoleErrors.length} erreur(s) console.`,
      });
    }

    await context.close();
  } finally {
    await browser.close();
  }

  return {
    summary: `Playwright Chromium : ${screenshotsMeta.length} page(s) explorée(s), ${webFindings.filter((f) => f.vulnerable).length} anomalie(s).`,
    exitCode: 0,
    durationMs: Date.now() - start,
    executedTools: ['Playwright Chromium'],
    webFindings,
    screenshotsMeta,
    stdout: JSON.stringify({ screenshotsMeta, webFindings }, null, 2),
    stderr: '',
  };
}

async function runAflFuzzJob(jobDir, payload, controlUrl, token) {
  const binPath = path.join(jobDir, 'target.elf');
  if (payload.artifactId) {
    await downloadArtifactToSandbox(controlUrl, token, payload.artifactId, binPath);
    await fs.chmod(binPath, 0o555);
  }
  const inDir = path.join(jobDir, 'in');
  const outDir = path.join(jobDir, 'out');
  await fs.mkdir(inDir, { recursive: true });
  await fs.mkdir(outDir, { recursive: true });
  await fs.writeFile(path.join(inDir, 'seed_0'), Buffer.from(payload.seed || 'A\n'));
  const durSec = Math.max(2, Math.min(Number(payload.durationSec) || 10, 300));
  const args = ['-i', inDir, '-o', outDir, '-V', String(durSec), '-m', 'none'];
  if (payload.qemuMode) args.push('-Q');
  args.push('--', binPath);
  if (payload.fileInputArg) args.push('@@');
  const res = await execFileAsync('afl-fuzz', args, {
    cwd: jobDir,
    timeout: (durSec + 20) * 1000,
    maxBuffer: 4 * 1024 * 1024,
    env: workerChildEnv({ AFL_SKIP_CPUFREQ: '1', AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES: '1', AFL_NO_UI: '1', AFL_NO_AFFINITY: '1' }),
  }).catch((e) => e);
  const aflExit = exitCodeFromResult(res, 1);
  const stats = await fs.readFile(path.join(outDir, 'default', 'fuzzer_stats'), 'utf8').catch(() => '');
  const crashes = await fs.readdir(path.join(outDir, 'default', 'crashes')).then((l) => l.filter((f) => f !== 'README.txt')).catch(() => []);
  return {
    exitCode: aflExit,
    durationMs: 0,
    summary: `AFL++ (${durSec}s) : ${crashes.length} crash(s)`,
    stdout: `${stats}\n${res.stdout || ''}`.slice(-8000),
    stderr: String(res.stderr || res.message || '').slice(-2000),
    crashesCount: crashes.length,
  };
}

async function extractObjdumpFunctionsMap(binPath) {
  const res = await runExecFile('objdump', ['-d', '--demangle', binPath], { timeout: 20_000, maxBuffer: 16 * 1024 * 1024 });
  const fns = new Map();
  let cur = '';
  let lines = [];
  const flush = () => { if (cur && lines.length) fns.set(cur, lines.join('\n')); };
  for (const line of res.stdout.split(/\r?\n/)) {
    const m = line.match(/^[0-9a-fA-F]+\s+<([^>]+)>:\s*$/);
    if (m) { flush(); cur = m[1].split('@')[0]; lines = []; continue; }
    if (cur && line.trim()) lines.push(line.replace(/^\s*[0-9a-f]+:\s*(?:[0-9a-f]{2}\s+)+/, '').replace(/#.*$/, '').trim());
  }
  flush();
  return fns;
}

async function runXrefSurfaceJob(jobDir, payload, controlUrl, token) {
  const binPath = path.join(jobDir, 'target.elf');
  await downloadArtifactToSandbox(controlUrl, token, payload.artifactId, binPath);
  const sinkSet = new Set(['gets', 'strcpy', 'strcat', 'sprintf', 'vsprintf', 'memcpy', 'memmove', 'system', 'popen', 'execve', 'execl', 'execvp', 'alloca', 'realloc', 'printf', 'fprintf', 'scanf', 'sscanf']);
  const srcSet = new Set(['read', 'pread', 'fread', 'fgets', 'gets', 'getline', 'recv', 'recvfrom', 'getenv', 'scanf', 'sscanf', 'fscanf']);
  let backend = 'objdump-fallback';
  const callees = new Map();

  // Prefer real Ghidra Headless when installed in the worker image
  try {
    const gh = await runGhidraJob(jobDir, { id: 'xref-gh' }, { artifactId: payload.artifactId }, controlUrl, token);
    if (Array.isArray(gh.decompiledFunctions) && gh.decompiledFunctions.length > 0) {
      backend = 'ghidra';
      for (const fn of gh.decompiledFunctions) {
        const list = (fn.calledFunctions || []).map((c) => String(c).split('@')[0]);
        callees.set(fn.name, list);
      }
    }
  } catch {
    // Fallback to objdump BFS below
  }

  if (callees.size === 0) {
    const res = await runExecFile('objdump', ['-d', '--demangle', binPath], { timeout: 20_000, maxBuffer: 16 * 1024 * 1024 });
    let cur = '';
    for (const line of res.stdout.split(/\r?\n/)) {
      const m = line.match(/^[0-9a-fA-F]+\s+<([^>]+)>:\s*$/);
      if (m) { cur = m[1].split('@')[0]; if (!callees.has(cur)) callees.set(cur, []); continue; }
      if (!cur) continue;
      const cm = line.match(/\b(?:callq?|bl|jal)\s+[0-9a-fA-Fx]+\s+<([^>]+)>/);
      if (cm) { const cal = cm[1].split('@')[0]; if (cal !== cur && !callees.get(cur).includes(cal)) callees.get(cur).push(cal); }
    }
  }

  const paths = [];
  for (const [fn, list] of callees.entries()) {
    const isEntry = fn === 'main' || /^(parse|decode|handle|process|recv)/i.test(fn) || list.some((c) => srcSet.has(c));
    if (!isEntry) continue;
    const q = [{ node: fn, p: [fn] }];
    const vis = new Set([fn]);
    while (q.length > 0 && paths.length < 40) {
      const cur = q.shift();
      if (cur.p.length > 6) continue;
      for (const cal of callees.get(cur.node) || []) {
        if (sinkSet.has(cal)) paths.push({ source: fn, sink: cal, distance: cur.p.length, path: [...cur.p, cal] });
        if (!vis.has(cal) && callees.has(cal)) { vis.add(cal); q.push({ node: cal, p: [...cur.p, cal] }); }
      }
    }
  }
  return {
    exitCode: 0,
    durationMs: 0,
    summary: `Xrefs Worker (${backend}, ${callees.size} fns) : ${paths.length} chemin(s) source→sink`,
    stdout: JSON.stringify({ backend, functionsAnalyzed: callees.size, reachablePaths: paths }, null, 2),
    stderr: '',
  };
}

async function runDiffBinariesJob(jobDir, payload, controlUrl, token) {
  const binA = path.join(jobDir, 'v1.elf');
  const binB = path.join(jobDir, 'v2.elf');
  await Promise.all([
    downloadArtifactToSandbox(controlUrl, token, payload.artifactIdA, binA),
    downloadArtifactToSandbox(controlUrl, token, payload.artifactIdB, binB),
  ]);
  const [mapA, mapB] = await Promise.all([extractObjdumpFunctionsMap(binA), extractObjdumpFunctionsMap(binB)]);
  const cfgSig = (body) => ({
    b: (body.match(/\b(je|jne|jz|jnz|jg|jl|b\.eq|b\.ne|cbz|cbnz|if|switch)\b/gi) || []).length,
    c: (body.match(/\b(callq?|bl|jal)\b/gi) || []).length,
  });
  const riskyRe = /\b(gets|strcpy|strcat|sprintf|memcpy|memmove|system|popen|execve|alloca|realloc)\b/g;
  const added = [];
  const modified = [];
  const matchedB = new Set();
  for (const [fn, bodyA] of mapA.entries()) {
    if (!mapB.has(fn)) continue;
    matchedB.add(fn);
    const bodyB = mapB.get(fn);
    if (bodyA !== bodyB) {
      const riskA = new Set(Array.from(bodyA.matchAll(riskyRe), (m) => m[1]));
      const newRisk = Array.from(new Set(Array.from(bodyB.matchAll(riskyRe), (m) => m[1]))).filter((r) => !riskA.has(r));
      modified.push({ name: fn, newRiskyCalls: newRisk, cfgA: cfgSig(bodyA), cfgB: cfgSig(bodyB) });
    }
  }
  for (const [fn, bodyB] of mapB.entries()) {
    if (!matchedB.has(fn)) {
      added.push({ name: fn, riskyCalls: Array.from(new Set(Array.from(bodyB.matchAll(riskyRe), (m) => m[1]))), cfg: cfgSig(bodyB) });
    }
  }
  return {
    exitCode: 0,
    durationMs: 0,
    summary: `Diff v1/v2 : ${added.length} ajoutée(s), ${modified.length} modifiée(s)`,
    stdout: JSON.stringify({ added: added.slice(0, 30), modified: modified.slice(0, 30) }, null, 2),
    stderr: '',
  };
}

async function runDifferentialTestJob(jobDir, payload, controlUrl, token) {
  const binA = path.join(jobDir, 'impl_a.bin');
  const binB = path.join(jobDir, 'impl_b.bin');
  await Promise.all([
    downloadArtifactToSandbox(controlUrl, token, payload.artifactIdA, binA),
    downloadArtifactToSandbox(controlUrl, token, payload.artifactIdB, binB),
  ]);
  await Promise.all([fs.chmod(binA, 0o555), fs.chmod(binB, 0o555)]);
  const seeds = Array.isArray(payload.seeds) && payload.seeds.length > 0 ? payload.seeds : ['', 'A\n', 'A'.repeat(256), '-1\n', '\x00\xff'];
  const divergences = [];
  for (const s of seeds.slice(0, 40)) {
    const runOne = (p) => new Promise((resolve) => {
      const ch = spawn(p, [], { cwd: jobDir, detached: true, stdio: ['pipe', 'pipe', 'pipe'], env: workerChildEnv() });
      let out = '';
      let errOut = '';
      let settled = false;
      const done = (payload) => {
        if (settled) return;
        settled = true;
        clearTimeout(t);
        resolve(payload);
      };
      const t = setTimeout(() => {
        try {
          if (ch.pid) process.kill(-ch.pid, 'SIGKILL');
          else ch.kill('SIGKILL');
        } catch {
          try { ch.kill('SIGKILL'); } catch { /* ignore */ }
        }
      }, 1000);
      ch.stdout.on('data', (c) => { if (out.length < 4096) out += c.toString('utf8'); });
      ch.stderr.on('data', (c) => { if (errOut.length < 4096) errOut += c.toString('utf8'); });
      ch.on('error', (err) => done({ code: 127, signal: null, out, errOut: err.message }));
      ch.on('close', (code, signal) => done({ code, signal, out, errOut }));
      ch.stdin.on('error', () => undefined);
      ch.stdin.end(Buffer.from(String(s)));
    });
    const [rA, rB] = await Promise.all([runOne(binA), runOne(binB)]);
    if (rA.signal !== rB.signal || rA.code !== rB.code || rA.out !== rB.out || rA.errOut !== rB.errOut) {
      divergences.push({
        inputPreview: String(s).slice(0, 40),
        a: { code: rA.code, signal: rA.signal, stdoutHash: crypto.createHash('sha256').update(rA.out).digest('hex').slice(0, 12) },
        b: { code: rB.code, signal: rB.signal, stdoutHash: crypto.createHash('sha256').update(rB.out).digest('hex').slice(0, 12) },
      });
    }
  }
  return {
    exitCode: divergences.length > 0 ? 1 : 0,
    durationMs: 0,
    summary: `Test différentiel Worker : ${divergences.length} divergence(s)`,
    stdout: JSON.stringify(divergences, null, 2),
    stderr: '',
  };
}

export async function executeWorkerJob(job, executionPayload, options = {}) {
  const controlUrl = options.controlUrl || process.env.JEDI_CONTROL_URL || 'http://127.0.0.1:3000';
  const token = options.token || process.env.JEDI_WORKER_TOKEN || '';
  const jobDir = await fs.mkdtemp(path.join(os.tmpdir(), 'jedi-s2-job-'));

  try {
    switch (job.kind) {
      case 'toolchain_test':
        return await runToolchainJob(jobDir, job, executionPayload);
      case 'ghidra_decompile':
        return await runGhidraJob(jobDir, job, executionPayload, controlUrl, token);
      case 'qemu_exec':
        return await runQemuJob(jobDir, job, executionPayload, controlUrl, token);
      case 'pwn_analysis':
        return await runPwnAnalysisJob(jobDir, job, executionPayload, controlUrl, token);
      case 'heap_analysis':
        return await runHeapAnalysisJob(jobDir, job, executionPayload, controlUrl, token);
      case 'kernel_analysis':
        return await runKernelAnalysisJob(jobDir, job, executionPayload, controlUrl, token);
      case 'wine_pe':
        return await runWinePeJob(jobDir, executionPayload, controlUrl, token);
      case 'android_apk':
        return await runAndroidApkJob(jobDir, executionPayload, controlUrl, token);
      case 'playwright_crawl':
        return await runPlaywrightJob(executionPayload);
      case 'afl_fuzz':
        return await runAflFuzzJob(jobDir, executionPayload, controlUrl, token);
      case 'xref_surface':
        return await runXrefSurfaceJob(jobDir, executionPayload, controlUrl, token);
      case 'diff_binaries':
        return await runDiffBinariesJob(jobDir, executionPayload, controlUrl, token);
      case 'differential_test':
        return await runDifferentialTestJob(jobDir, executionPayload, controlUrl, token);
      case 'tool_install':
        return await runToolInstallJob(executionPayload);
      default:
        throw new Error(`Type de tâche Worker inconnu : ${job.kind}`);
    }
  } finally {
    await fs.rm(jobDir, { recursive: true, force: true }).catch(() => undefined);
  }
}

async function runWorkerDaemon() {
  const controlUrl = (process.env.JEDI_CONTROL_URL || 'http://127.0.0.1:3000').replace(/\/$/, '');
  const token = (process.env.JEDI_WORKER_TOKEN || '').trim();
  if (!token) {
    console.error('[Jedi Worker] JEDI_WORKER_TOKEN est requis pour se connecter au serveur Web.');
    process.exit(1);
  }

  const workerId = process.env.JEDI_WORKER_ID || `worker-${crypto.createHash('sha256').update(os.hostname()).digest('hex').slice(0, 10)}`;
  const workerName = process.env.JEDI_WORKER_NAME || `Jedi-Heavy-Worker (${os.hostname()})`;
  const { capabilities, versions } = await detectCapabilities();
  console.log(`[Jedi Worker] Démarré (${workerName}) · capacités détectées : ${capabilities.join(', ') || 'aucune'}`);

  const headers = {
    'Content-Type': 'application/json',
    Authorization: `Bearer ${token}`,
  };

  const activeJobIds = new Set();
  const concurrency = Math.max(1, Math.min(4, Number(process.env.JEDI_WORKER_CONCURRENCY) || 1));
  const jobTimeoutMs = Math.max(30_000, Number(process.env.JEDI_JOB_TIMEOUT_MS) || 10 * 60_000);
  let stopping = false;

  async function registerHeartbeat() {
    const firstActive = activeJobIds.values().next().value ?? null;
    await fetch(`${controlUrl}/api/workers/register`, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        id: workerId,
        name: workerName,
        hostname: os.hostname(),
        platform: `${process.platform}-${process.arch}`,
        capabilities,
        versions,
        activeJobId: firstActive,
      }),
      signal: AbortSignal.timeout(8000),
    }).catch((e) => console.warn('[Jedi Worker] Heartbeat error:', e.message));
  }

  await registerHeartbeat();
  const heartbeatTimer = setInterval(() => {
    if (!stopping) {
      void registerHeartbeat();
    }
  }, 15_000);

  const onShutdown = (sig) => {
    if (stopping) return;
    stopping = true;
    clearInterval(heartbeatTimer);
    console.log(`[Jedi Worker] Signal ${sig} reçu, arrêt propre...`);
  };
  process.once('SIGTERM', () => onShutdown('SIGTERM'));
  process.once('SIGINT', () => onShutdown('SIGINT'));

  const inFlight = new Set();

  async function postCompletionWithRetry(jobId, body) {
    const url = `${controlUrl}/api/workers/jobs/${encodeURIComponent(jobId)}/complete`;
    for (let attempt = 1; attempt <= 3; attempt++) {
      try {
        const res = await fetch(url, {
          method: 'POST',
          headers,
          body: JSON.stringify(body),
          signal: AbortSignal.timeout(10_000),
        });
        if (res.ok) return true;
        console.warn(`[Jedi Worker] Complete HTTP ${res.status} (tentative ${attempt}/3) pour ${jobId}`);
      } catch (err) {
        console.warn(`[Jedi Worker] Complete erreur (tentative ${attempt}/3) pour ${jobId}:`, err instanceof Error ? err.message : String(err));
      }
      if (attempt < 3) await new Promise((r) => setTimeout(r, attempt * 1000));
    }
    return false;
  }

  async function runOneJob(job, executionPayload) {
    activeJobIds.add(job.id);
    console.log(`[Jedi Worker] Exécution tâche ${job.id} (${job.kind})...`);
    let timer;
    try {
      const result = await Promise.race([
        executeWorkerJob(job, executionPayload || {}, { controlUrl, token }),
        new Promise((_, reject) => {
          timer = setTimeout(() => reject(new Error(`Timeout global dépassé (${Math.round(jobTimeoutMs / 1000)}s).`)), jobTimeoutMs);
        }),
      ]);
      await postCompletionWithRetry(job.id, { workerId, status: 'completed', result });
      console.log(`[Jedi Worker] Tâche ${job.id} terminée : ${result.summary}`);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      await postCompletionWithRetry(job.id, { workerId, status: 'failed', error: msg });
      console.error(`[Jedi Worker] Échec tâche ${job.id}:`, msg);
    } finally {
      if (timer) clearTimeout(timer);
      activeJobIds.delete(job.id);
    }
  }

  let consecutiveErrors = 0;
  while (!stopping) {
    if (inFlight.size >= concurrency) {
      await Promise.race(inFlight);
      continue;
    }
    try {
      const claimRes = await fetch(`${controlUrl}/api/workers/claim`, {
        method: 'POST',
        headers,
        body: JSON.stringify({ workerId, name: workerName, capabilities }),
        signal: AbortSignal.timeout(10_000),
      });
      if (claimRes.ok) {
        consecutiveErrors = 0;
        const data = await claimRes.json();
        if (data.job) {
          const task = runOneJob(data.job, data.executionPayload);
          inFlight.add(task);
          task.finally(() => inFlight.delete(task));
          continue;
        }
      }
    } catch (err) {
      consecutiveErrors += 1;
      console.warn('[Jedi Worker] Poll error:', err instanceof Error ? err.message : String(err));
    }
    if (stopping) break;
    const delayMs = consecutiveErrors > 0 ? Math.min(30_000, 3000 * Math.pow(2, consecutiveErrors - 1)) : 3000;
    await new Promise((r) => setTimeout(r, delayMs));
  }
  clearInterval(heartbeatTimer);
  if (inFlight.size > 0) {
    await Promise.race([
      Promise.allSettled(inFlight),
      new Promise((r) => setTimeout(r, 5000)),
    ]);
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  void runWorkerDaemon();
}
