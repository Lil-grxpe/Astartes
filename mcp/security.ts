import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { supportsLinuxUnshare } from '../server/sandboxRunner.ts';
import { assertRemoteTargetAllowedAsync } from '../server/securityPolicy.ts';
import type {
  EvidenceLevel,
  EvidenceManifest,
  EvidenceReplaySpec,
  EvidenceReplayStatus,
} from '../src/types/audit.ts';

export const DEFAULT_MAX_OUTPUT_BYTES = 48 * 1024;
export const MIN_OUTPUT_BYTES = 4 * 1024;
export const MAX_OUTPUT_BYTES = 256 * 1024;

export const MAX_EVIDENCE_RECORDS = 128;
export const MAX_EVIDENCE_TEXT_BYTES = 64 * 1024;
export const MIN_EXCERPT_LENGTH = 8;

const SENSITIVE_PATH_PATTERNS: RegExp[] = [
  /^\/etc\/(shadow|gshadow|sudoers|master\.passwd|passwd\.bak)(\/|$)/i,
  /^\/proc\/[^/]+\/(environ|mem|cmdline)(\/|$)/i,
  /\/\.ssh(\/|$)/i,
  /\/\.gnupg(\/|$)/i,
  /\/\.aws(\/|$)/i,
  /\/\.kube(\/|$)/i,
  /\/\.docker\/config\.json$/i,
  /\/\.env(\.|$)/i,
  /\.jedi-store\/jedi\.sqlite/i,
];

export class McpInputError extends Error {
  readonly code: number;
  constructor(message: string, code = -32602) {
    super(message);
    this.name = 'McpInputError';
    this.code = code;
  }
}

export class McpSecurityError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'McpSecurityError';
  }
}

export function getAllowedRootsInfo(env: NodeJS.ProcessEnv = process.env): {
  roots: string[];
  source: 'env' | 'default_cwd';
} {
  const raw = String(env.JEDI_MCP_ALLOWED_ROOTS ?? '').trim();
  if (!raw) {
    const cwd = path.resolve(process.cwd());
    try {
      return { roots: [fs.realpathSync(cwd)], source: 'default_cwd' };
    } catch {
      return { roots: [cwd], source: 'default_cwd' };
    }
  }
  const roots: string[] = [];
  for (const part of raw.split(',')) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    const resolved = path.resolve(trimmed);
    try {
      roots.push(fs.realpathSync(resolved));
    } catch {
      roots.push(resolved);
    }
  }
  if (roots.length === 0) {
    const cwd = path.resolve(process.cwd());
    try {
      return { roots: [fs.realpathSync(cwd)], source: 'default_cwd' };
    } catch {
      return { roots: [cwd], source: 'default_cwd' };
    }
  }
  return { roots: Array.from(new Set(roots)), source: 'env' };
}

export function getAllowedRoots(env: NodeJS.ProcessEnv = process.env): string[] {
  return getAllowedRootsInfo(env).roots;
}

export function isSensitivePath(candidate: string): boolean {
  const normalized = candidate.replace(/\\/g, '/');
  return SENSITIVE_PATH_PATTERNS.some((re) => re.test(normalized));
}

export function isWithinDirectory(target: string, root: string): boolean {
  const normRoot = path.resolve(root);
  const normTarget = path.resolve(target);
  return normTarget === normRoot || normTarget.startsWith(normRoot + path.sep);
}

/**
 * Validates and resolves a filesystem path supplied by an MCP client.
 * - Rejects empty strings, null bytes, CR/LF, and sensitive host paths.
 * - Resolves symlinks with `realpathSync` before checking both the sensitive
 *   blocklist and `JEDI_MCP_ALLOWED_ROOTS` (defaults to current working directory).
 */
export function assertSafeInputPath(
  rawPath: unknown,
  options: {
    label?: string;
    mustExist?: boolean;
    mustBeFile?: boolean;
    mustBeDirectory?: boolean;
    env?: NodeJS.ProcessEnv;
  } = {},
): string {
  const label = options.label ?? 'chemin';
  if (typeof rawPath !== 'string') {
    throw new McpInputError(`${label} doit être une chaîne de caractères.`);
  }
  const cleaned = rawPath.trim();
  if (!cleaned || cleaned.includes('\0') || /[\r\n]/.test(cleaned)) {
    throw new McpInputError(`${label} invalide.`);
  }
  if (cleaned.length > 4096) {
    throw new McpInputError(`${label} trop long (max 4096 caractères).`);
  }

  const resolved = path.resolve(cleaned);
  if (isSensitivePath(cleaned) || isSensitivePath(resolved)) {
    throw new McpSecurityError(`Accès refusé au ${label} sensible.`);
  }

  let canonical = resolved;
  const exists = fs.existsSync(resolved);
  if (options.mustExist && !exists) {
    throw new McpInputError(`${label} introuvable : ${cleaned}`);
  }
  if (exists) {
    try {
      canonical = fs.realpathSync(resolved);
    } catch {
      throw new McpSecurityError(`Impossible de résoudre le chemin réel du ${label}.`);
    }
    if (isSensitivePath(canonical)) {
      throw new McpSecurityError(`Accès refusé : le lien symbolique du ${label} pointe vers un fichier sensible.`);
    }
    if (options.mustBeFile) {
      const stat = fs.statSync(canonical);
      if (!stat.isFile()) {
        throw new McpInputError(`${label} doit être un fichier régulier.`);
      }
    }
    if (options.mustBeDirectory) {
      const stat = fs.statSync(canonical);
      if (!stat.isDirectory()) {
        throw new McpInputError(`${label} doit être un dossier.`);
      }
    }
  }

  const rootsInfo = getAllowedRootsInfo(options.env);
  const insideAllowed = rootsInfo.roots.some((root) => isWithinDirectory(canonical, root));
  if (!insideAllowed) {
    const hint =
      rootsInfo.source === 'default_cwd'
        ? 'Par défaut, seul le dossier de travail courant est autorisé. Ajoutez d’autres dossiers dans JEDI_MCP_ALLOWED_ROOTS si nécessaire.'
        : 'Vérifiez les dossiers déclarés dans JEDI_MCP_ALLOWED_ROOTS.';
    throw new McpSecurityError(`Accès refusé : ${label} hors des répertoires autorisés. ${hint}`);
  }

  return canonical;
}

export function isUnisolatedExecAllowed(env: NodeJS.ProcessEnv = process.env): boolean {
  const raw = String(env.JEDI_ALLOW_UNISOLATED_EXEC ?? '').trim().toLowerCase();
  return raw === '1' || raw === 'true' || raw === 'yes';
}

/**
 * Enforces fail-closed Linux namespace isolation before native target execution.
 */
export async function assertSandboxIsolationReady(
  actionLabel: string,
  options: { requireUnshare?: boolean; env?: NodeJS.ProcessEnv } = {},
): Promise<{ unshareAvailable: boolean; isolated: boolean; degradedNotice?: string }> {
  const unshareAvailable = await supportsLinuxUnshare();
  if (unshareAvailable) {
    return { unshareAvailable: true, isolated: true };
  }
  if (options.requireUnshare !== false && !isUnisolatedExecAllowed(options.env)) {
    throw new McpSecurityError(
      `Isolation Linux (unshare) indisponible : exécution refusée pour "${actionLabel}" (mode fail-closed). ` +
        `Utilisez le conteneur sandbox/worker isolé, ou définissez explicitement JEDI_ALLOW_UNISOLATED_EXEC=1 uniquement sur une VM jetable.`,
    );
  }
  return {
    unshareAvailable: false,
    isolated: false,
    degradedNotice: `Exécution non isolée par unshare autorisée explicitement pour "${actionLabel}".`,
  };
}

/**
 * Validates a remote target (`host:port`, `tcp://host:port`, or `ssh://user@host:port/cmd`)
 * against `JEDI_ALLOWED_REMOTE_HOSTS` (loopback-only by default; metadata always blocked).
 */
export async function assertRemoteEndpointAllowed(rawRemote: string, env: NodeJS.ProcessEnv = process.env): Promise<void> {
  const trimmed = rawRemote.trim();
  if (!trimmed) {
    throw new McpInputError('Cible distante vide.');
  }
  let host = '';
  if (/^(tcp|ssh):\/\//i.test(trimmed)) {
    let parsed: URL;
    try {
      parsed = new URL(trimmed);
    } catch {
      throw new McpInputError(`URL distante invalide : ${trimmed}`);
    }
    host = parsed.hostname;
  } else {
    const ipv6Match = trimmed.match(/^\[([^\]]+)\](?::\d+)?$/);
    if (ipv6Match) {
      host = ipv6Match[1];
    } else {
      const idx = trimmed.lastIndexOf(':');
      host = idx > 0 ? trimmed.slice(0, idx) : trimmed;
    }
  }
  await assertRemoteTargetAllowedAsync(host, env);
}

export function getMaxOutputBytes(env: NodeJS.ProcessEnv = process.env): number {
  const raw = Number(env.JEDI_MCP_MAX_OUTPUT_BYTES);
  if (!Number.isFinite(raw) || raw <= 0) return DEFAULT_MAX_OUTPUT_BYTES;
  return Math.max(MIN_OUTPUT_BYTES, Math.min(MAX_OUTPUT_BYTES, Math.floor(raw)));
}

export const MAX_API_TOKEN_LENGTH = 512;

/**
 * Résout le jeton API côté client MCP :
 * 1. `JEDI_API_TOKEN` s'il est défini et non vide ;
 * 2. sinon le fichier `$JEDI_STORE_DIR/api-token` (0600 côté serveur).
 *
 * Le jeton est trimmé, borné à 512 caractères, et la fonction reste
 * silencieuse (retourne '') si le fichier est absent ou illisible.
 */
export function resolveJediApiToken(
  env: NodeJS.ProcessEnv = process.env,
  storeDir?: string,
): string {
  const rawEnv = typeof env.JEDI_API_TOKEN === 'string' ? env.JEDI_API_TOKEN.trim() : '';
  if (rawEnv) {
    return rawEnv.length <= MAX_API_TOKEN_LENGTH ? rawEnv : '';
  }
  const explicitDir = typeof storeDir === 'string' ? storeDir.trim() : '';
  const envDir = typeof env.JEDI_STORE_DIR === 'string' ? env.JEDI_STORE_DIR.trim() : '';
  const baseDir = path.resolve(explicitDir || envDir || path.join(process.cwd(), '.jedi-store'));
  const tokenPath = path.join(baseDir, 'api-token');
  try {
    const content = fs.readFileSync(tokenPath, 'utf8').trim();
    if (!content || content.length > MAX_API_TOKEN_LENGTH) return '';
    return content;
  } catch {
    return '';
  }
}

/**
 * Serializes a tool result into a strictly bounded UTF-8 JSON string so
 * large Ghidra/xref/objdump dumps never overflow the LLM context window.
 */
export function formatBoundedJsonOutput(payload: unknown, maxBytes = getMaxOutputBytes()): string {
  const serialized = JSON.stringify(payload, null, 2);
  const originalBytes = Buffer.byteLength(serialized, 'utf8');
  if (originalBytes <= maxBytes) {
    return serialized;
  }
  const reserveBytes = 512;
  const previewBudget = Math.max(512, maxBytes - reserveBytes);
  const previewBuf = Buffer.from(serialized, 'utf8').subarray(0, previewBudget);
  const preview = previewBuf.toString('utf8').replace(/\uFFFD$/, '');
  return JSON.stringify(
    {
      truncated: true,
      originalBytes,
      maxBytes,
      note: 'Sortie tronquée pour préserver la fenêtre de contexte. Affinez le filtre/la fonction cible ou augmentez JEDI_MCP_MAX_OUTPUT_BYTES.',
      preview,
    },
    null,
    2,
  );
}

// --- Strict schema validation helpers ---

export function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

export function assertNoUnknownKeys(
  obj: Record<string, unknown>,
  allowedKeys: ReadonlySet<string>,
  toolName: string,
): void {
  for (const key of Object.keys(obj)) {
    if (!allowedKeys.has(key)) {
      throw new McpInputError(`Paramètre inconnu "${key}" pour l'outil ${toolName}.`);
    }
  }
}

export function readOptionalString(
  obj: Record<string, unknown>,
  key: string,
  maxLen = 65_536,
): string | undefined {
  const val = obj[key];
  if (val === undefined || val === null) return undefined;
  if (typeof val !== 'string') {
    throw new McpInputError(`Le paramètre "${key}" doit être une chaîne.`);
  }
  if (val.length > maxLen) {
    throw new McpInputError(`Le paramètre "${key}" dépasse ${maxLen} caractères.`);
  }
  return val;
}

export function readRequiredString(
  obj: Record<string, unknown>,
  key: string,
  maxLen = 65_536,
): string {
  const val = readOptionalString(obj, key, maxLen);
  if (val === undefined || !val.trim()) {
    throw new McpInputError(`Le paramètre requis "${key}" est manquant ou vide.`);
  }
  return val;
}

export function readOptionalBoolean(obj: Record<string, unknown>, key: string): boolean | undefined {
  const val = obj[key];
  if (val === undefined || val === null) return undefined;
  if (typeof val !== 'boolean') {
    throw new McpInputError(`Le paramètre "${key}" doit être un booléen.`);
  }
  return val;
}

export function readOptionalInt(
  obj: Record<string, unknown>,
  key: string,
  min: number,
  max: number,
): number | undefined {
  const val = obj[key];
  if (val === undefined || val === null) return undefined;
  if (typeof val !== 'number' || !Number.isFinite(val) || !Number.isInteger(val)) {
    throw new McpInputError(`Le paramètre "${key}" doit être un entier.`);
  }
  if (val < min || val > max) {
    throw new McpInputError(`Le paramètre "${key}" doit être compris entre ${min} et ${max}.`);
  }
  return val;
}

export function readOptionalStringArray(
  obj: Record<string, unknown>,
  key: string,
  maxItems = 32,
  maxItemLen = 4096,
): string[] | undefined {
  const val = obj[key];
  if (val === undefined || val === null) return undefined;
  if (!Array.isArray(val)) {
    throw new McpInputError(`Le paramètre "${key}" doit être un tableau de chaînes.`);
  }
  if (val.length > maxItems) {
    throw new McpInputError(`Le paramètre "${key}" dépasse ${maxItems} éléments.`);
  }
  return val.map((item, idx) => {
    if (typeof item !== 'string') {
      throw new McpInputError(`Élément ${key}[${idx}] invalide : chaîne attendue.`);
    }
    if (item.length > maxItemLen) {
      throw new McpInputError(`Élément ${key}[${idx}] trop long (max ${maxItemLen} caractères).`);
    }
    return item;
  });
}

export function readOptionalEnum<T extends string>(
  obj: Record<string, unknown>,
  key: string,
  allowed: readonly T[],
): T | undefined {
  const val = readOptionalString(obj, key, 128);
  if (val === undefined) return undefined;
  if (!(allowed as readonly string[]).includes(val)) {
    throw new McpInputError(
      `Valeur invalide pour "${key}" : "${val}". Valeurs acceptées : ${allowed.join(', ')}.`,
    );
  }
  return val as T;
}

// --- Session-scoped cryptographic execution evidence ledger ---

export interface EvidenceRecord {
  id: string;
  tool: string;
  command: string;
  exitCode: number | null;
  signal: string | null;
  timedOut: boolean;
  networkIsolated: boolean;
  outputSha256: string;
  normalizedOutput: string;
  createdAt: string;
  level: EvidenceLevel;
  replayStatus: EvidenceReplayStatus;
  manifest: EvidenceManifest | null;
  replaySpec: EvidenceReplaySpec | null;
  replayJustification: string | null;
  replayedAt: string | null;
}

export type EvidenceRecordSummary = Omit<EvidenceRecord, 'normalizedOutput' | 'replaySpec'>;

function normalizeWhitespace(value: string): string {
  return value.toLowerCase().replace(/\s+/g, ' ').trim();
}

export interface EvidencePersistence {
  save: (record: EvidenceRecord) => void;
  get: (id: string) => EvidenceRecord | null;
  list: (limit: number) => EvidenceRecordSummary[];
}

export class EvidenceLedger {
  private readonly records = new Map<string, EvidenceRecord>();
  private readonly order: string[] = [];
  private readonly persistence?: EvidencePersistence;

  constructor(options?: { persistence?: EvidencePersistence }) {
    this.persistence = options?.persistence;
  }

  record(input: {
    tool: string;
    command: string;
    stdout?: string;
    stderr?: string;
    extraText?: string;
    exitCode: number | null;
    signal?: string | null;
    timedOut?: boolean;
    networkIsolated: boolean;
    level?: EvidenceLevel;
    replayStatus?: EvidenceReplayStatus;
    manifest?: EvidenceManifest | null;
    replaySpec?: EvidenceReplaySpec | null;
    replayJustification?: string | null;
    replayedAt?: string | null;
  }): EvidenceRecord {
    const rawCombined = [input.stdout ?? '', input.stderr ?? '', input.extraText ?? '']
      .filter((s) => s.length > 0)
      .join('\n')
      .slice(0, MAX_EVIDENCE_TEXT_BYTES);

    const outputSha256 = crypto.createHash('sha256').update(rawCombined, 'utf8').digest('hex');
    const id = `ev-${crypto.randomBytes(6).toString('hex')}`;
    const entry: EvidenceRecord = {
      id,
      tool: input.tool,
      command: input.command.slice(0, 500),
      exitCode: input.exitCode,
      signal: input.signal ?? null,
      timedOut: Boolean(input.timedOut),
      networkIsolated: input.networkIsolated,
      outputSha256,
      normalizedOutput: normalizeWhitespace(rawCombined),
      createdAt: new Date().toISOString(),
      level: input.level ?? 'E1',
      replayStatus: input.replayStatus ?? 'not_replayed',
      manifest: input.manifest ?? null,
      replaySpec: input.replaySpec ?? null,
      replayJustification: input.replayJustification ?? null,
      replayedAt: input.replayedAt ?? null,
    };

    this.records.set(id, entry);
    this.order.push(id);
    while (this.order.length > MAX_EVIDENCE_RECORDS) {
      const oldest = this.order.shift();
      if (oldest) this.records.delete(oldest);
    }
    this.persistence?.save(entry);
    return entry;
  }

  get(evidenceId: string): EvidenceRecord | undefined {
    const id = evidenceId.trim();
    const cached = this.records.get(id);
    if (cached) return cached;
    if (this.persistence) {
      const loaded = this.persistence.get(id);
      if (loaded) {
        this.records.set(id, loaded);
        return loaded;
      }
    }
    return undefined;
  }

  size(): number {
    if (this.persistence) {
      return Math.max(this.records.size, this.persistence.list(50).length);
    }
    return this.records.size;
  }

  listSummaries(limit = 20): EvidenceRecordSummary[] {
    const cap = Math.max(1, Math.min(limit, 50));
    if (this.persistence) {
      return this.persistence.list(cap);
    }
    const ids = this.order.slice(-cap).reverse();
    return ids
      .map((id) => this.records.get(id))
      .filter((r): r is EvidenceRecord => Boolean(r))
      .map(({ normalizedOutput: _out, replaySpec: _spec, ...rest }) => rest);
  }

  /**
   * Met à jour le résultat d'un rejeu pour une preuve existante (niveau,
   * statut, justification, horodatage) et persiste la fiche complète.
   */
  updateEvidenceReplay(
    evidenceId: string,
    patch: {
      level: EvidenceLevel;
      replayStatus: EvidenceReplayStatus;
      replayJustification?: string | null;
      replayedAt?: string | null;
    },
  ): EvidenceRecord | null {
    const existing = this.get(evidenceId);
    if (!existing) return null;
    const updated: EvidenceRecord = {
      ...existing,
      level: patch.level,
      replayStatus: patch.replayStatus,
      replayJustification: patch.replayJustification ?? existing.replayJustification,
      replayedAt: patch.replayedAt ?? new Date().toISOString(),
    };
    this.records.set(updated.id, updated);
    this.persistence?.save(updated);
    return updated;
  }

  /**
   * Verifies that a bug report claim is backed by an actual execution captured
   * in this MCP session and that the quoted excerpt appears verbatim in the
   * normalized output of that exact execution.
   */
  verifyExcerpt(evidenceId: string, pocExcerpt: string): {
    verified: boolean;
    reason?: string;
    record?: EvidenceRecord;
  } {
    const rec = this.get(evidenceId);
    if (!rec) {
      return {
        verified: false,
        reason: `Preuve "${evidenceId}" introuvable dans le registre de cette session. Exécutez d'abord un test réel.`,
      };
    }
    const normExcerpt = normalizeWhitespace(pocExcerpt);
    if (normExcerpt.length < MIN_EXCERPT_LENGTH) {
      return {
        verified: false,
        reason: `Extrait de preuve trop court (minimum ${MIN_EXCERPT_LENGTH} caractères réels).`,
      };
    }
    if (!rec.normalizedOutput.includes(normExcerpt)) {
      return {
        verified: false,
        reason: `L'extrait cité ne figure pas dans la sortie réelle capturée pour ${evidenceId}.`,
      };
    }
    return { verified: true, record: rec };
  }
}
