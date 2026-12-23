export type SandboxNetworkPolicy = 'isolated' | 'full';

/**
 * Politique réseau des exécutions locales du sandbox.
 *
 * Par défaut l'isolation réseau historique est conservée (CLONE_NEWNET).
 * `JEDI_SANDBOX_NETWORK=full` (alias : host, open, internet, 1, true, yes)
 * donne au sandbox l'accès Internet complet de l'hôte tout en conservant
 * les autres namespaces (user/pid/ipc/mount), les rlimits, l'environnement
 * assaini et le montage en lecture seule de la cible.
 */
export function getSandboxNetworkPolicy(env: NodeJS.ProcessEnv = process.env): SandboxNetworkPolicy {
  const raw = String(env.JEDI_SANDBOX_NETWORK ?? '').trim().toLowerCase();
  if (['full', 'host', 'open', 'internet', '1', 'true', 'yes', 'on'].includes(raw)) return 'full';
  return 'isolated';
}

export function isSandboxNetworkIsolationEnabled(env: NodeJS.ProcessEnv = process.env): boolean {
  return getSandboxNetworkPolicy(env) === 'isolated';
}

/**
 * Flags `unshare` communs. `-n` (CLONE_NEWNET) n'est ajouté que si
 * l'isolation réseau est demandée ; sans `-n` le processus reste confiné
 * (user/pid/ipc/mount) mais partage la pile réseau de l'hôte.
 */
export function buildUnshareArgs(options: { isolateNetwork?: boolean } = {}): string[] {
  return ['-r', ...(options.isolateNetwork ? ['-n'] : []), '-i', '-p', '-f', '--mount-proc'];
}
