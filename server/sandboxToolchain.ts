import { execFile, spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import type {
  SandboxCommandTrace,
  SupportedLanguage,
  ToolRecommendation,
} from '../src/types/audit.ts';
import { isCppSourceCode } from '../src/utils/auditLogic.ts';
import { buildSanitizedEnv, ensureDeterministicShim, resolveSafePath, supportsLinuxUnshare } from './sandboxRunner.ts';
import { buildUnshareArgs, isSandboxNetworkIsolationEnabled } from './sandboxNetworkPolicy.ts';

const execFileAsync = promisify(execFile);

const SAFE_PKG_REGEX = /^(?:@[a-z0-9._-]+\/)?[a-zA-Z0-9._-]{1,64}$/;

export function isSafePackageName(pkg: string): boolean {
  if (!SAFE_PKG_REGEX.test(pkg) || pkg.startsWith('-')) return false;
  if (pkg === '.' || pkg === '..') return false;
  const parts = pkg.split('/');
  for (const part of parts) {
    if (!part || part === '.' || part === '..' || part === '@.' || part === '@..') return false;
  }
  return true;
}

async function hasSystemBinary(bin: string): Promise<boolean> {
  if (!/^[a-zA-Z0-9._-]{1,40}$/.test(bin)) return false;
  try {
    await execFileAsync('which', [bin], { timeout: 2000 });
    return true;
  } catch {
    return false;
  }
}

/** Normalise l’écosystème fourni par le LLM (python/pypi → pip, node → npm…). */
export function normalizeToolEcosystem(raw: unknown): 'system' | 'npm' | 'pip' {
  const value = String(raw ?? '').trim().toLowerCase();
  if (['pip', 'pip3', 'pypi', 'python', 'python3', 'py'].includes(value)) return 'pip';
  if (['npm', 'node', 'nodejs', 'yarn', 'pnpm', 'js', 'javascript'].includes(value)) return 'npm';
  return 'system';
}

export type HostPackageManager = 'dnf' | 'apt-get' | 'pacman' | 'zypper';

/** Arguments d'installation non interactive pour le gestionnaire détecté. */
export function systemInstallArgs(manager: HostPackageManager, pkg: string): string[] {
  switch (manager) {
    case 'dnf':
      return ['-n', 'dnf', 'install', '-y', pkg];
    case 'apt-get':
      return ['-n', 'apt-get', 'install', '-y', pkg];
    case 'pacman':
      return ['-n', 'pacman', '-S', '--noconfirm', pkg];
    case 'zypper':
      return ['-n', 'zypper', '--non-interactive', 'install', pkg];
  }
}

async function detectPackageManager(): Promise<HostPackageManager | null> {
  for (const manager of ['dnf', 'apt-get', 'pacman', 'zypper'] as const) {
    if (await hasSystemBinary(manager)) return manager;
  }
  return null;
}

async function hasPasswordlessSudo(): Promise<boolean> {
  try {
    await execFileAsync('sudo', ['-n', 'true'], { timeout: 3000 });
    return true;
  } catch {
    return false;
  }
}

/**
 * Phase 1 (Provisionnement isolé) : vérifie les outils système et installe
 * les paquets npm/pip demandés par le LLM dans un préfixe sandbox dédié (<toolsDir>)
 * sans modifier le système hôte et avec --ignore-scripts pour npm.
 */
export async function provisionSandboxTools(params: {
  toolsDir: string;
  recommendations: ToolRecommendation[];
  allowNetworkInstall?: boolean;
}): Promise<ToolRecommendation[]> {
  await fs.mkdir(params.toolsDir, { recursive: true });
  const results: ToolRecommendation[] = [];

  for (const rec of params.recommendations.slice(0, 5)) {
    const pkg = rec.packageName.trim();
    if (!isSafePackageName(pkg)) {
      results.push({
        ...rec,
        installStatus: 'skipped',
        installDetail: 'Nom de paquet refusé par la politique de sécurité.',
      });
      continue;
    }

    if (rec.ecosystem === 'system') {
      const binary = rec.name.trim() || pkg;
      const ok = await hasSystemBinary(binary);
      if (ok) {
        results.push({
          ...rec,
          installStatus: 'already_available',
          installDetail: `Binaire hôte vérifié (${binary}) prêt à être exposé dans le sandbox`,
        });
        continue;
      }
      if (params.allowNetworkInstall === false) {
        results.push({
          ...rec,
          installStatus: 'skipped',
          installDetail: `Binaire système "${binary}" absent ; installation désactivée dans les réglages.`,
        });
        continue;
      }
      const manager = await detectPackageManager();
      if (!manager) {
        results.push({
          ...rec,
          installStatus: 'skipped',
          installDetail: `Binaire système "${binary}" absent ; aucun gestionnaire de paquets reconnu.`,
        });
        continue;
      }
      if (!(await hasPasswordlessSudo())) {
        results.push({
          ...rec,
          installStatus: 'skipped',
          installDetail: `Binaire système "${binary}" absent ; installation impossible sans sudo non interactif. Installez "${pkg}" manuellement.`,
        });
        continue;
      }
      try {
        await execFileAsync('sudo', systemInstallArgs(manager, pkg), {
          timeout: 120_000,
          maxBuffer: 4 * 1024 * 1024,
        });
        const installed = await hasSystemBinary(binary);
        results.push({
          ...rec,
          installStatus: installed ? 'installed' : 'failed',
          installDetail: installed
            ? `Installé via ${manager} (${pkg})`
            : `${manager} a terminé mais "${binary}" reste introuvable`,
        });
      } catch (err: unknown) {
        const msg = err instanceof Error ? err.message.split('\n')[0] : 'Erreur installation système';
        results.push({
          ...rec,
          installStatus: 'failed',
          installDetail: `Installation système ${manager} impossible : ${msg.slice(0, 160)}`,
        });
      }
      continue;
    }

    if (params.allowNetworkInstall === false) {
      results.push({
        ...rec,
        installStatus: 'skipped',
        installDetail: 'Installation réseau Phase 1 désactivée (mode hors-ligne strict).',
      });
      continue;
    }

    if (rec.ecosystem === 'npm') {
      const npmPrefix = path.join(params.toolsDir, 'npm');
      await fs.mkdir(npmPrefix, { recursive: true });
      try {
        await execFileAsync(
          'npm',
          ['install', '--prefix', npmPrefix, '--no-audit', '--no-fund', '--ignore-scripts', pkg],
          { timeout: 15000, maxBuffer: 1024 * 1024 },
        );
        results.push({
          ...rec,
          installStatus: 'installed',
          installDetail: `Installé en préfixe isolé (${npmPrefix}) avec --ignore-scripts`,
        });
      } catch (err: unknown) {
        const msg = err instanceof Error ? err.message.split('\n')[0] : 'Erreur npm';
        results.push({
          ...rec,
          installStatus: 'failed',
          installDetail: `Installation npm isolée indisponible : ${msg.slice(0, 140)}`,
        });
      }
      continue;
    }

    if (rec.ecosystem === 'pip') {
      const hasPip = await hasSystemBinary('pip3');
      if (!hasPip) {
        results.push({
          ...rec,
          installStatus: 'skipped',
          installDetail: 'pip3 absent de ce conteneur Linux',
        });
        continue;
      }
      const pyDir = path.join(params.toolsDir, 'py');
      await fs.mkdir(pyDir, { recursive: true });
      try {
        await execFileAsync(
          'pip3',
          ['install', '--no-input', '--disable-pip-version-check', '--only-binary=:all:', '--target', pyDir, pkg],
          { timeout: 15000, maxBuffer: 1024 * 1024 },
        );
        results.push({
          ...rec,
          installStatus: 'installed',
          installDetail: `Installé en préfixe Python isolé (${pyDir})`,
        });
      } catch (err: unknown) {
        const msg = err instanceof Error ? err.message.split('\n')[0] : 'Erreur pip3';
        results.push({
          ...rec,
          installStatus: 'failed',
          installDetail: `Installation pip isolée indisponible : ${msg.slice(0, 140)}`,
        });
      }
    }
  }

  return results;
}

const SAFE_RO_SYSTEM_PREFIXES = ['/lib/', '/lib64/', '/usr/lib/', '/usr/include/'];
const SAFE_SESSION_ID_REGEX = /^[a-zA-Z0-9._-]{1,64}$/;

export async function cleanupSandboxSession(sessionId: string): Promise<void> {
  const clean = sessionId.trim();
  if (!SAFE_SESSION_ID_REGEX.test(clean)) return;
  const dir = path.resolve(os.tmpdir(), 'jedi-cmd-sessions', clean);
  if (!dir.startsWith(path.resolve(os.tmpdir(), 'jedi-cmd-sessions') + path.sep)) return;
  await fs.rm(dir, { recursive: true, force: true }).catch(() => undefined);
}

function hasParentTraversalSegment(value: string): boolean {
  return value.split(/[\\/]+/).some((seg) => seg === '..');
}

function assertAllowedHostPath(candidate: string, allowReadOnlySystemPaths: boolean, rawArg: string): void {
  const allowedRo =
    allowReadOnlySystemPaths &&
    SAFE_RO_SYSTEM_PREFIXES.some((prefix) => candidate.startsWith(prefix)) &&
    !hasParentTraversalSegment(candidate);
  if (!allowedRo) {
    throw new Error(`Chemin absolu hôte interdit dans le sandbox: ${rawArg.slice(0, 120)}`);
  }
}

export function sanitizeArgsForSandbox(
  args: string[],
  runDir: string,
  mountedTargetFile?: string,
  allowReadOnlySystemPaths = false,
): string[] {
  const safe: string[] = [];
  for (const raw of args.slice(0, 32)) {
    let arg = String(raw).trim();
    if (mountedTargetFile) {
      arg = arg.replace(/\{\{TARGET\}\}|\{target\}/gi, mountedTargetFile);
    }
    if (!arg || arg.length > 4096) continue;
    if (arg.includes('\0') || hasParentTraversalSegment(arg)) {
      throw new Error(`Argument refusé par le confinement sandbox: ${arg.slice(0, 120)}`);
    }
    if (arg.startsWith('/')) {
      assertAllowedHostPath(arg, allowReadOnlySystemPaths, arg);
      safe.push(arg);
      continue;
    }
    if (arg.startsWith('-')) {
      const eqIdx = arg.indexOf('=');
      if (eqIdx > 0) {
        const val = arg.slice(eqIdx + 1);
        if (val.includes('\0') || hasParentTraversalSegment(val)) {
          throw new Error(`Argument refusé par le confinement sandbox: ${arg.slice(0, 120)}`);
        }
        if (val.startsWith('/')) {
          assertAllowedHostPath(val, allowReadOnlySystemPaths, arg);
        }
      }
      safe.push(arg);
      continue;
    }
    // Validate relative file references stay inside runDir
    resolveSafePath(runDir, arg);
    safe.push(arg);
  }
  return safe;
}

/**
 * Phase 2 (Exécution confinée) : exécute une liste de commandes de diagnostic / test
 * décidées par le LLM ou l'utilisateur dans un sandbox Linux scellé (CLONE_NEWNET,
 * cible montée RO 0444, env sans secrets, ulimit strict, aucun shell).
 * Supporte stdin, env additionnel, chemins système RO (ex. /lib/... pour ldd/readelf/gdb)
 * et workspace persistant optionnel par sessionId.
 */
export async function runConfinedSandboxCommands(params: {
  language: SupportedLanguage;
  sourceCode?: string;
  binaryPath?: string;
  binaryBuffer?: Buffer;
  binaryFileName?: string;
  toolsDir?: string;
  commands: Array<{ cmd: string; args: string[]; stdin?: string | Buffer }>;
  triggeredBy: 'orchestrator' | 'subagent' | 'user';
  timeoutMs?: number;
  sessionId?: string;
  allowReadOnlySystemPaths?: boolean;
}): Promise<SandboxCommandTrace[]> {
  const cleanSession = params.sessionId?.trim();
  const usePersistentSession = Boolean(cleanSession && SAFE_SESSION_ID_REGEX.test(cleanSession));
  const sandboxId = usePersistentSession ? cleanSession! : crypto.randomUUID();
  const rootDir = path.resolve(os.tmpdir(), usePersistentSession ? 'jedi-cmd-sessions' : 'jedi-cmd-sandboxes');
  const runDir = path.resolve(rootDir, sandboxId);
  if (!runDir.startsWith(rootDir + path.sep)) {
    throw new Error('Identifiant de session sandbox invalide.');
  }
  await fs.mkdir(rootDir, { recursive: true, mode: 0o700 });
  await fs.mkdir(runDir, { recursive: true, mode: 0o700 });
  const realRoot = await fs.realpath(rootDir);
  const realRunDir = await fs.realpath(runDir);
  if (!realRunDir.startsWith(realRoot + path.sep)) {
    throw new Error('Évasion de répertoire sandbox détectée.');
  }
  const timeoutMs = Math.max(1000, Math.min(params.timeoutMs ?? 8000, 30_000));

  try {
    // Mount full target artifact as an independent read-only copy (0444) to avoid hardlink aliasing
    let mountedTargetFile: string | undefined;
    if (params.language === 'binary') {
      mountedTargetFile = 'target_binary.bin';
      const targetPath = resolveSafePath(realRunDir, mountedTargetFile);
      const lstat = await fs.lstat(targetPath).catch(() => null);
      if (lstat?.isSymbolicLink()) {
        throw new Error('Lien symbolique interdit sur la cible sandbox.');
      }
      if (params.binaryPath) {
        await fs.copyFile(params.binaryPath, targetPath);
        await fs.chmod(targetPath, 0o444);
      } else if (params.binaryBuffer && params.binaryBuffer.length > 0) {
        await fs.writeFile(targetPath, params.binaryBuffer);
        await fs.chmod(targetPath, 0o444);
      }
    } else if (params.sourceCode) {
      mountedTargetFile =
        params.language === 'python'
          ? 'target_module.py'
          : params.language === 'c'
            ? isCppSourceCode(params.sourceCode)
              ? 'target.cpp'
              : 'target.c'
            : params.language === 'typescript'
              ? 'target.ts'
              : 'target.mjs';
      const targetPath = resolveSafePath(realRunDir, mountedTargetFile);
      const lstat = await fs.lstat(targetPath).catch(() => null);
      if (lstat?.isSymbolicLink()) {
        throw new Error('Lien symbolique interdit sur la cible sandbox.');
      }
      await fs.writeFile(targetPath, params.sourceCode, 'utf8');
      await fs.chmod(targetPath, 0o444);
    }

    const isolateNetwork = isSandboxNetworkIsolationEnabled();
    const canUnshare = await supportsLinuxUnshare();
    const shimPath = canUnshare ? null : await ensureDeterministicShim();
    if (!canUnshare && !shimPath) {
      return params.commands.slice(0, 6).map((req, i) => ({
        id: `CMD-${String(i + 1).padStart(2, '0')}`,
        cmd: String(req.cmd || '').trim(),
        args: req.args ?? [],
        exitCode: 126,
        durationMs: 0,
        stdout: '',
        stderr: 'Isolation réseau indisponible (ni unshare ni shim LD_PRELOAD) : exécution refusée (fail-closed).',
        networkIsolated: false,
        triggeredBy: params.triggeredBy,
      }));
    }
    const env = buildSanitizedEnv(realRunDir, undefined, undefined, shimPath);
    if (!canUnshare && isolateNetwork && shimPath) {
      env.JEDI_BLOCK_EXTERNAL_NET = '1';
    }
    const netBlocked = isolateNetwork && (canUnshare || Boolean(shimPath));
    if (params.toolsDir) {
      const npmBin = path.join(params.toolsDir, 'npm', 'node_modules', '.bin');
      const pyBin = path.join(params.toolsDir, 'py', 'bin');
      const pyPath = path.join(params.toolsDir, 'py');
      env.PATH = `${npmBin}:${pyBin}:${env.PATH || '/usr/local/bin:/usr/bin:/bin'}`;
      env.PYTHONPATH = pyPath;
    }

    const traces: SandboxCommandTrace[] = [];

    for (let i = 0; i < Math.min(params.commands.length, 6); i++) {
      const req = params.commands[i];
      const cmd = String(req.cmd || '').trim();
      const start = Date.now();
      const traceId = `CMD-${String(i + 1).padStart(2, '0')}`;

      if (!/^[a-zA-Z0-9._+-]{1,64}$/.test(cmd)) {
        traces.push({
          id: traceId,
          cmd,
          args: req.args ?? [],
          exitCode: 126,
          durationMs: 0,
          stdout: '',
          stderr: `Nom d'exécutable invalide (sans chemin ni shell): ${cmd}`,
          networkIsolated: netBlocked,
          triggeredBy: params.triggeredBy,
        });
        continue;
      }

      // Resolve locally installed Phase 1 tool first, otherwise execute directly from sandbox PATH
      // (pas de liste blanche statique : le confinement est assuré par CLONE_NEWNET + cible RO 0444 + env assaini + execFile sans shell).
      let executablePath = cmd;
      if (params.toolsDir) {
        for (const candidate of [
          path.join(params.toolsDir, 'npm', 'node_modules', '.bin', cmd),
          path.join(params.toolsDir, 'py', 'bin', cmd),
        ]) {
          try {
            await fs.access(candidate);
            executablePath = candidate;
            break;
          } catch {
            // fallback to PATH
          }
        }
      }

      let safeArgs: string[];
      try {
        safeArgs = sanitizeArgsForSandbox(
          req.args ?? [],
          runDir,
          mountedTargetFile,
          Boolean(params.allowReadOnlySystemPaths),
        );
      } catch (err: unknown) {
        traces.push({
          id: traceId,
          cmd,
          args: req.args ?? [],
          exitCode: 126,
          durationMs: 0,
          stdout: '',
          stderr: err instanceof Error ? err.message : 'Argument interdit',
          networkIsolated: netBlocked,
          triggeredBy: params.triggeredBy,
        });
        continue;
      }

      const finalCmd = canUnshare ? 'unshare' : executablePath;
      const finalArgs = canUnshare
        ? [...buildUnshareArgs({ isolateNetwork }), executablePath, ...safeArgs]
        : safeArgs;

      const stdinBuf =
        typeof req.stdin === 'string'
          ? Buffer.from(req.stdin, 'utf8')
          : Buffer.isBuffer(req.stdin)
            ? req.stdin
            : undefined;

      const cmdRes = await new Promise<{ exitCode: number; stdout: string; stderr: string }>((resolve) => {
        const child = spawn(finalCmd, finalArgs, {
          cwd: runDir,
          env,
          detached: true,
          stdio: ['pipe', 'pipe', 'pipe'],
        });
        let stdout = '';
        let stderr = '';
        let settled = false;
        let killTimer: NodeJS.Timeout | undefined;
        const finish = (exitCode: number) => {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          if (killTimer) clearTimeout(killTimer);
          resolve({ exitCode, stdout, stderr });
        };
        const timer = setTimeout(() => {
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
          }, 500);
          killTimer.unref();
          stderr += `\n[timeout ${timeoutMs} ms]`;
        }, timeoutMs);
        child.stdout.on('data', (c: Buffer) => {
          if (stdout.length < 512 * 1024) stdout += c.toString('utf8');
        });
        child.stderr.on('data', (c: Buffer) => {
          if (stderr.length < 256 * 1024) stderr += c.toString('utf8');
        });
        child.on('error', (err) => {
          stderr = stderr || err.message || 'Erreur exécution';
          finish(1);
        });
        child.on('close', (code, signal) => {
          if (signal) stderr += `\n[signal ${signal}]`;
          finish(typeof code === 'number' ? code : 1);
        });
        child.stdin.on('error', () => undefined);
        if (stdinBuf && stdinBuf.length > 0) {
          child.stdin.write(stdinBuf);
        }
        child.stdin.end();
      });

      traces.push({
        id: traceId,
        cmd,
        args: safeArgs,
        exitCode: cmdRes.exitCode,
        durationMs: Date.now() - start,
        stdout: cmdRes.stdout.slice(0, 8000),
        stderr: cmdRes.stderr.slice(0, 4000),
        networkIsolated: netBlocked,
        triggeredBy: params.triggeredBy,
      });
    }

    return traces;
  } finally {
    if (!usePersistentSession) {
      await fs.rm(runDir, { recursive: true, force: true }).catch(() => undefined);
    }
  }
}
