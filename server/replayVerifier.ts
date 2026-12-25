import crypto from 'node:crypto';
import fs from 'node:fs';
import fsp from 'node:fs/promises';
import os from 'node:os';
import type {
  EvidenceLevel,
  EvidenceManifest,
  EvidenceReplayStatus,
} from '../src/types/audit.ts';

export type { EvidenceLevel, EvidenceManifest, EvidenceReplayStatus };

/**
 * Vérificateur de rejeu indépendant (sans LLM).
 *
 * Les fonctions `compareManifests` et `assignEvidenceLevel` sont pures et
 * déterministes. Le reste du module fournit uniquement des utilitaires de
 * calcul de digest et de construction de manifeste scellé.
 */

export function sha256Hex(data: string | Buffer): string {
  return crypto.createHash('sha256').update(data).digest('hex');
}

/**
 * Calcule le sha256 d'un fichier cible sans le charger entièrement en RAM.
 * En cas d'échec, renvoie null + une raison courte (aucune valeur inventée).
 */
export async function sha256File(
  filePath: string,
): Promise<{ sha256: string | null; reason?: string }> {
  try {
    const stat = await fsp.stat(filePath);
    if (!stat.isFile()) {
      return { sha256: null, reason: 'la cible n’est pas un fichier régulier' };
    }
    const hash = crypto.createHash('sha256');
    await new Promise<void>((resolve, reject) => {
      const stream = fs.createReadStream(filePath);
      stream.on('data', (chunk) => hash.update(chunk as Buffer));
      stream.on('end', () => resolve());
      stream.on('error', (err) => reject(err));
    });
    return { sha256: hash.digest('hex') };
  } catch (err: unknown) {
    const message = err instanceof Error ? err.message : 'lecture impossible';
    return {
      sha256: null,
      reason: `sha256 de la cible indisponible (${message.slice(0, 120)})`,
    };
  }
}

export interface BuildEvidenceManifestInput {
  tool: string;
  targetPath?: string | null;
  targetSha256?: string | null;
  targetArtifactId?: string | null;
  targetOrigin?: 'path' | 'cas' | 'unavailable';
  targetUnavailableReason?: string;
  additionalTargets?: Array<{ path: string; sha256: string | null }>;
  argv?: string[] | null;
  stdinSha256?: string | null;
  envKeys?: string[] | null;
  exitCode?: number | null;
  signal?: string | null;
  stdout?: string | null;
  stderr?: string | null;
  durationMs?: number | null;
  sandboxMode?: string | null;
  sandboxNamespaces?: string[] | null;
  networkPolicy?: 'isolated' | 'full' | null;
  networkIsolated?: boolean | null;
  workerId?: string | null;
  workerName?: string | null;
  dockerImage?: string | null;
  dockerImageDigest?: string | null;
  recordedAt?: string;
  unavailableReasons?: Record<string, string>;
}

function shortReason(reason: string | undefined, fallback: string): string {
  const trimmed = (reason ?? '').trim();
  return (trimmed || fallback).slice(0, 200);
}

/**
 * Construit un manifeste scellé. Tout champ non fourni reste null et reçoit
 * une raison courte dans `unavailableReasons` (jamais de valeur fabriquée).
 */
export function buildEvidenceManifest(input: BuildEvidenceManifestInput): EvidenceManifest {
  const reasons: Record<string, string> = { ...(input.unavailableReasons ?? {}) };
  const noteMissing = (key: string, reason: string | undefined, fallback: string) => {
    if (!reasons[key]) reasons[key] = shortReason(reason, fallback);
  };

  const targetPath = input.targetPath ?? null;
  const targetSha256 = input.targetSha256 ?? null;
  const targetArtifactId = input.targetArtifactId ?? null;
  const targetOrigin =
    input.targetOrigin ??
    (targetArtifactId && targetSha256 ? 'cas' : targetPath && targetSha256 ? 'path' : 'unavailable');
  if (!targetSha256) {
    noteMissing('target.sha256', input.targetUnavailableReason, 'sha256 de la cible indisponible');
  }
  if (!targetPath) noteMissing('target.path', undefined, 'chemin de la cible indisponible');
  if (!targetArtifactId) {
    noteMissing('target.artifactId', undefined, 'aucun artefact CAS associé à cette exécution locale');
  }

  const argv = input.argv === undefined ? null : input.argv;
  if (argv === null) noteMissing('argv', undefined, 'argv non capturé par ce runner');

  const stdinSha256 = input.stdinSha256 ?? null;
  if (!stdinSha256) noteMissing('stdin.sha256', undefined, 'sha256 du stdin non capturé');

  const envKeys = input.envKeys === undefined ? null : input.envKeys;
  if (envKeys === null) noteMissing('envKeys', undefined, 'clés d’environnement non capturées');

  const stdout = input.stdout === undefined ? null : input.stdout;
  const stderr = input.stderr === undefined ? null : input.stderr;
  if (stdout === null) noteMissing('stdout.sha256', undefined, 'sortie standard non capturée');
  if (stderr === null) noteMissing('stderr.sha256', undefined, 'sortie d’erreur non capturée');

  const durationMs = input.durationMs ?? null;
  if (durationMs === null) noteMissing('durationMs', undefined, 'durée non mesurée');

  const sandboxMode = input.sandboxMode ?? null;
  const sandboxNamespaces =
    input.sandboxNamespaces === undefined ? null : input.sandboxNamespaces;
  const networkPolicy = input.networkPolicy ?? null;
  const networkIsolated = input.networkIsolated ?? null;
  if (!sandboxMode) noteMissing('sandbox.mode', undefined, 'mode sandbox non exposé');
  if (sandboxNamespaces === null) {
    noteMissing('sandbox.namespaces', undefined, 'namespaces sandbox non exposés');
  }
  if (!networkPolicy) noteMissing('sandbox.networkPolicy', undefined, 'politique réseau non exposée');
  if (networkIsolated === null) {
    noteMissing('sandbox.networkIsolated', undefined, 'isolation réseau non exposée');
  }

  const workerId = input.workerId ?? null;
  const workerName = input.workerName ?? null;
  if (!workerId) noteMissing('worker.id', undefined, 'exécution locale sans worker');
  if (!workerName) noteMissing('worker.name', undefined, 'exécution locale sans worker');

  const dockerImage = input.dockerImage ?? null;
  const dockerImageDigest = input.dockerImageDigest ?? null;
  if (!dockerImage) noteMissing('docker.image', undefined, 'exécution locale sans conteneur Docker');
  if (!dockerImageDigest) {
    noteMissing('docker.imageDigest', undefined, 'exécution locale sans conteneur Docker');
  }

  const manifest: EvidenceManifest = {
    schemaVersion: 1,
    recordedAt: input.recordedAt ?? new Date().toISOString(),
    tool: input.tool,
    target: {
      path: targetPath,
      sha256: targetSha256,
      artifactId: targetArtifactId,
      origin: targetOrigin,
    },
    argv: argv === null ? null : [...argv],
    stdinSha256,
    envKeys: envKeys === null ? null : [...envKeys].sort(),
    exitCode: input.exitCode ?? null,
    signal: input.signal ?? null,
    stdoutSha256: stdout === null ? null : sha256Hex(stdout),
    stderrSha256: stderr === null ? null : sha256Hex(stderr),
    durationMs,
    sandbox: {
      mode: sandboxMode,
      namespaces: sandboxNamespaces === null ? null : [...sandboxNamespaces],
      networkPolicy,
      networkIsolated,
    },
    runtime: {
      nodeVersion: process.version,
      kernelRelease: os.release(),
    },
    worker: { id: workerId, name: workerName },
    docker: { image: dockerImage, imageDigest: dockerImageDigest },
    unavailableReasons: reasons,
  };

  if (input.additionalTargets) {
    manifest.additionalTargets = input.additionalTargets.map((t) => ({
      path: t.path,
      sha256: t.sha256,
    }));
  }

  return manifest;
}

export interface ManifestComparison {
  match: boolean;
  divergences: string[];
}

function compareDigest(
  label: string,
  recorded: string | null | undefined,
  replayed: string | null | undefined,
  divergences: string[],
): void {
  if (recorded === null || recorded === undefined) {
    divergences.push(`${label}: valeur enregistrée indisponible (null)`);
    return;
  }
  if (replayed === null || replayed === undefined) {
    divergences.push(`${label}: valeur rejouée indisponible (null)`);
    return;
  }
  if (recorded !== replayed) {
    divergences.push(`${label}: enregistré=${recorded} rejoué=${replayed}`);
  }
}

/**
 * Compare deux manifestes scellés sur les champs qui prouvent l'identité de
 * l'exécution : cible sha256, argv, stdin sha256, exit code, signal et stdout
 * sha256. La durée (`durationMs`) est volontairement tolérée différente.
 */
export function compareManifests(
  recorded: EvidenceManifest,
  replayed: EvidenceManifest,
): ManifestComparison {
  const divergences: string[] = [];

  compareDigest(
    'target.sha256',
    recorded?.target?.sha256 ?? null,
    replayed?.target?.sha256 ?? null,
    divergences,
  );

  const recArgv = recorded?.argv ?? null;
  const repArgv = replayed?.argv ?? null;
  if (recArgv === null) {
    divergences.push('argv: valeur enregistrée indisponible (null)');
  } else if (repArgv === null) {
    divergences.push('argv: valeur rejouée indisponible (null)');
  } else if (JSON.stringify(recArgv) !== JSON.stringify(repArgv)) {
    divergences.push(
      `argv: enregistré=${JSON.stringify(recArgv)} rejoué=${JSON.stringify(repArgv)}`,
    );
  }

  compareDigest(
    'stdin.sha256',
    recorded?.stdinSha256 ?? null,
    replayed?.stdinSha256 ?? null,
    divergences,
  );

  const recExit = recorded?.exitCode ?? null;
  const repExit = replayed?.exitCode ?? null;
  if (recExit !== repExit) {
    divergences.push(`exitCode: enregistré=${String(recExit)} rejoué=${String(repExit)}`);
  }

  const recSignal = recorded?.signal ?? null;
  const repSignal = replayed?.signal ?? null;
  if (recSignal !== repSignal) {
    divergences.push(`signal: enregistré=${String(recSignal)} rejoué=${String(repSignal)}`);
  }

  compareDigest(
    'stdout.sha256',
    recorded?.stdoutSha256 ?? null,
    replayed?.stdoutSha256 ?? null,
    divergences,
  );

  return { match: divergences.length === 0, divergences };
}

export interface AssignEvidenceLevelInput {
  hasReplay: boolean;
  replayMatch: boolean;
  primitiveDemonstrated?: boolean;
  fixVerified?: boolean;
  justification?: string | null;
}

/**
 * Attribue un niveau E0–E4 selon les faits fournis.
 * - Sans rejeu/exécution vérifiable : E0.
 * - Rejeu tenté mais divergent : E1 (preuve passée conservée, non reproduite).
 * - Rejeu identique : E2.
 * - E3/E4 exigent une justification non vide ; sinon l'élévation est refusée
 *   et le niveau retombe à E2.
 */
export function assignEvidenceLevel(input: AssignEvidenceLevelInput): EvidenceLevel {
  if (!input.hasReplay) return 'E0';
  if (!input.replayMatch) return 'E1';
  const justification = (input.justification ?? '').trim();
  if (input.fixVerified) {
    return justification ? 'E4' : 'E2';
  }
  if (input.primitiveDemonstrated) {
    return justification ? 'E3' : 'E2';
  }
  return 'E2';
}
