import dns from 'node:dns/promises';
import net from 'node:net';
import type { WorkerJobKind } from '../src/types/audit.ts';
import { isBlockedMetadataOrLinkLocalHost, isLoopbackHost, normalizeHost } from './urlSafety.ts';

export const MAX_BINARY_EMULATE_BYTES = 48 * 1024 * 1024;
export const MAX_BINARY_EMULATE_STEPS = 60_000;
export const MAX_BINARY_EMULATE_RESPONSE_BYTES = 2 * 1024 * 1024;

export const NATIVE_PWN_JOB_KINDS: ReadonlySet<WorkerJobKind> = new Set<WorkerJobKind>([
  'pwn_analysis',
  'heap_analysis',
  'kernel_analysis',
  'afl_fuzz',
  'wine_pe',
  'qemu_exec',
]);

export function isPwnNativeExecutionEnabled(env: NodeJS.ProcessEnv = process.env): boolean {
  const raw = String(env.JEDI_PWN_NATIVE_EXEC ?? '').trim().toLowerCase();
  return raw === 'true' || raw === '1' || raw === 'yes';
}

export function assertPwnNativeExecutionAllowed(
  kind: WorkerJobKind,
  env: NodeJS.ProcessEnv = process.env,
): void {
  if (!NATIVE_PWN_JOB_KINDS.has(kind)) return;
  if (isPwnNativeExecutionEnabled(env)) return;
  throw new Error(
    `Exécution native isolée désactivée pour "${kind}". Définissez JEDI_PWN_NATIVE_EXEC=true sur le plan de contrôle et démarrez le profil Docker isolé (--profile pwn).`,
  );
}

export function getAllowedRemoteHosts(env: NodeJS.ProcessEnv = process.env): string[] {
  const raw = String(env.JEDI_ALLOWED_REMOTE_HOSTS ?? '').trim();
  if (!raw) return [];
  return raw
    .split(',')
    .map((entry) => normalizeHost(entry))
    .filter(Boolean);
}

function hostMatchesRule(host: string, rule: string): boolean {
  if (rule.startsWith('*.')) {
    const suffix = rule.slice(1); // includes leading dot
    return host.length > suffix.length && host.endsWith(suffix);
  }
  return host === rule;
}

export function isRemoteTargetAllowed(
  rawHost: string,
  env: NodeJS.ProcessEnv = process.env,
): { allowed: boolean; reason?: string } {
  const host = normalizeHost(rawHost);
  if (!host) {
    return { allowed: false, reason: 'Hôte cible vide.' };
  }
  if (isBlockedMetadataOrLinkLocalHost(host)) {
    return { allowed: false, reason: `Adresse metadata/link-local bloquée : ${host}` };
  }

  const allowlist = getAllowedRemoteHosts(env);
  if (allowlist.length > 0) {
    const matched = allowlist.some((rule) => hostMatchesRule(host, rule));
    if (matched) return { allowed: true };
    return {
      allowed: false,
      reason: `Cible "${host}" hors allowlist JEDI_ALLOWED_REMOTE_HOSTS.`,
    };
  }

  if (isLoopbackHost(host)) {
    return { allowed: true };
  }

  return {
    allowed: false,
    reason: `Rejeu réseau externe refusé vers "${host}" par défaut (loopback uniquement). Ajoutez les hôtes de laboratoire autorisés dans JEDI_ALLOWED_REMOTE_HOSTS.`,
  };
}

export function assertRemoteTargetAllowed(
  rawHost: string,
  env: NodeJS.ProcessEnv = process.env,
): void {
  const check = isRemoteTargetAllowed(rawHost, env);
  if (!check.allowed) {
    throw new Error(check.reason || `Cible distante non autorisée : ${rawHost}`);
  }
}

export async function assertRemoteTargetAllowedAsync(
  rawHost: string,
  env: NodeJS.ProcessEnv = process.env,
): Promise<void> {
  assertRemoteTargetAllowed(rawHost, env);
  const host = normalizeHost(rawHost);
  if (net.isIP(host)) return;
  const allowlist = getAllowedRemoteHosts(env);
  const resolved = await dns.lookup(host, { all: true, verbatim: true });
  for (const entry of resolved) {
    if (isBlockedMetadataOrLinkLocalHost(entry.address)) {
      throw new Error(`Résolution DNS metadata/link-local bloquée pour ${host} (${entry.address}).`);
    }
    if (allowlist.length === 0 && !isLoopbackHost(entry.address)) {
      throw new Error(`Résolution DNS hors loopback bloquée pour ${host} (${entry.address}).`);
    }
  }
}

export function clampEmulateSteps(rawSteps: unknown): number {
  const parsed = Number(rawSteps);
  if (!Number.isFinite(parsed) || parsed <= 0) return 10_000;
  return Math.max(1, Math.min(Math.floor(parsed), MAX_BINARY_EMULATE_STEPS));
}

export interface SecurityPolicySnapshot {
  pwnNativeExecEnabled: boolean;
  remoteReplayMode: 'loopback_only' | 'allowlist';
  allowedRemoteHostsCount: number;
  apiTokenRequired: boolean;
  maxBinaryEmulateBytes: number;
  maxEmulateSteps: number;
  nativeJobKinds: WorkerJobKind[];
}

export function getSecurityPolicySnapshot(
  env: NodeJS.ProcessEnv = process.env,
): SecurityPolicySnapshot {
  const allowlist = getAllowedRemoteHosts(env);
  return {
    pwnNativeExecEnabled: isPwnNativeExecutionEnabled(env),
    remoteReplayMode: allowlist.length > 0 ? 'allowlist' : 'loopback_only',
    allowedRemoteHostsCount: allowlist.length,
    apiTokenRequired: Boolean(String(env.JEDI_API_TOKEN ?? '').trim()),
    maxBinaryEmulateBytes: MAX_BINARY_EMULATE_BYTES,
    maxEmulateSteps: MAX_BINARY_EMULATE_STEPS,
    nativeJobKinds: Array.from(NATIVE_PWN_JOB_KINDS),
  };
}
