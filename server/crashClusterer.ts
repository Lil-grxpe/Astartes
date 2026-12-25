export interface CrashSample {
  id: string;
  signal: string;
  asanType?: string;
  /** Instruction fautive, par ex. "0x4012ab: mov eax, [rcx+0x10]" ou "mov rax, [rbx+0x18] @ 0x4099ff". */
  faultingInstruction: string;
  backtrace: string[];
  allocationOrigin?: string;
  inputOrigin?: string;
}

export interface NormalizedCrashSignature {
  signal: string;
  asanType: string;
  instruction: string;
  mainFrame: string;
  allocationOrigin: string;
  inputOrigin: string;
}

export type CrashConfidence = 'haute' | 'moyenne' | 'faible';

export interface CrashCluster {
  clusterId: string;
  size: number;
  representative: CrashSample;
  members: CrashSample[];
  memberIds: string[];
  rootCause: string;
  confidence: CrashConfidence;
  signature: string;
  normalized: NormalizedCrashSignature;
}

const NOISE_FRAME_RE =
  /^(?:__asan|__hwasan|__ubsan|__tsan|__interceptor|__libc|__gi_|__sanitizer|asan|sanitizer|_start|start_thread|clone|libc|ld-linux|\?\?|unknown)/i;

/**
 * Retire adresses et offsets hexadécimaux de l'instruction fautive tout en
 * gardant sa forme (mnémotique, registres, accès mémoire) pour regrouper les
 * occurrences issues d'ASLR/builds différents.
 */
export function normalizeFaultingInstruction(raw: string): string {
  if (typeof raw !== 'string') return '';
  let s = raw.trim().toLowerCase();
  if (!s) return '';
  // Préfixe d'adresse "0x4012ab:" ou "4012ab:"
  s = s.replace(/^(?:0x)?[0-9a-f]{4,}\s*:\s*/, '');
  // Suffixe d'adresse "@ 0x..." ou "at 0x..."
  s = s.replace(/\s*(?:@|at)\s*(?:0x)?[0-9a-f]+\b/g, '');
  // Littéraux hexadécimaux (adresses et offsets, y compris signés / précédés de +)
  s = s.replace(/[+-]?\s*0x[0-9a-f]+\b/g, ' ');
  // Longues suites hexadécimales nues (adresses sans préfixe)
  s = s.replace(/\b[0-9a-f]{6,}\b/g, ' ');
  // Restes d'offset dans un crochet: "[rcx + ]" -> "[rcx]"
  s = s.replace(/\+\s*(?=[\]\),])/g, ' ');
  s = s.replace(/\[\s+/g, '[').replace(/\s+\]/g, ']');
  s = s.replace(/\s*,\s*/g, ', ');
  s = s.replace(/\s+/g, ' ').trim();
  return s;
}

/** Canonicalise le type d'erreur ASan (ex. "heap buffer overflow" -> "heap-buffer-overflow"). */
export function normalizeAsanType(raw?: string): string {
  if (typeof raw !== 'string') return '';
  return raw
    .trim()
    .toLowerCase()
    .replace(/^addresssanitizer:\s*/, '')
    .replace(/^asan:\s*/, '')
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '');
}

/**
 * Normalise un cadre de pile vers l'identité de fonction (sans adresse, offset,
 * chemin ni numéro de ligne).
 */
export function normalizeBacktraceFrame(raw: string): string {
  if (typeof raw !== 'string') return '';
  let s = raw.trim();
  if (!s) return '';
  s = s.replace(/^#\d+\s+/, '');
  s = s.replace(/^0x[0-9a-f]+\s*/i, '');
  s = s.replace(/^in\s+/i, '');
  s = s.replace(/\+0x[0-9a-f]+/gi, '');
  s = s.replace(/\s*\[0x[0-9a-f]+\]/gi, '');
  s = s.replace(/\s+at\s+\S+$/i, '');
  s = s.replace(/\s*\([^()]*:\d+[^()]*\)\s*$/, '');
  s = s.replace(/\s+\S+:\d+(?::\d+)?$/, '');
  s = s.replace(/\s*\(.*\)\s*$/, '');
  s = s.replace(/\b0x[0-9a-f]+\b/gi, '');
  s = s.replace(/\s+/g, ' ').trim();
  return s.toLowerCase();
}

function pickMainFrame(backtrace: string[] | undefined): string {
  if (!Array.isArray(backtrace)) return '';
  const normalized = backtrace
    .map((f) => normalizeBacktraceFrame(f))
    .filter((f) => f.length > 0);
  if (normalized.length === 0) return '';
  const meaningful = normalized.find((f) => !NOISE_FRAME_RE.test(f));
  return meaningful ?? normalized[0];
}

/** Normalise une origine d'allocation/entrée (retire adresse, offset et n° de ligne). */
export function normalizeOrigin(raw?: string): string {
  if (typeof raw !== 'string') return '';
  let s = raw.trim().toLowerCase();
  if (!s) return '';
  s = s.replace(/^#\d+\s+/, '');
  s = s.replace(/^0x[0-9a-f]+\s*/, '');
  s = s.replace(/\s*@\s*(?:0x)?[0-9a-f]+\b/g, '');
  s = s.replace(/\+0x[0-9a-f]+/g, '');
  s = s.replace(/\b0x[0-9a-f]+\b/g, '');
  s = s.replace(/:\d+(?::\d+)?/g, '');
  // Location de source entre parenthèses puis chemin résiduel : on garde le symbole/origine.
  s = s.replace(/\s*\([^()]*\)\s*$/, '');
  s = s.replace(/\s+\S*[\\/]\S*$/, '');
  s = s.replace(/\s+\S*\.(?:c|cc|cpp|cxx|h|hpp|rs|go|py|ts|tsx|js|java|rb)\.?(?::\d+)?$/i, '');
  s = s.replace(/\s+/g, ' ').trim();
  return s;
}

function normalizeSignal(raw: string): string {
  return typeof raw === 'string' ? raw.trim().toLowerCase().replace(/\s+/g, ' ') : '';
}

export function normalizeCrashSample(item: CrashSample): NormalizedCrashSignature {
  const asanType = normalizeAsanType(item.asanType);
  return {
    signal: normalizeSignal(item.signal),
    asanType,
    instruction: normalizeFaultingInstruction(item.faultingInstruction),
    mainFrame: pickMainFrame(item.backtrace),
    allocationOrigin: normalizeOrigin(item.allocationOrigin),
    inputOrigin: normalizeOrigin(item.inputOrigin),
  };
}

function signatureOf(n: NormalizedCrashSignature): string {
  return [n.signal, n.asanType, n.instruction, n.mainFrame, n.allocationOrigin, n.inputOrigin].join('|');
}

function confidenceOf(n: NormalizedCrashSignature): CrashConfidence {
  const hasCore = Boolean(n.signal && n.instruction);
  const hasOrigin = Boolean(n.allocationOrigin || n.inputOrigin);
  if (hasCore && hasOrigin) return 'haute';
  if (hasCore || (n.signal && n.mainFrame)) return 'moyenne';
  return 'faible';
}

function buildRootCause(n: NormalizedCrashSignature): string {
  const sig = n.signal ? n.signal.toUpperCase() : 'ERREUR INCONNUE';
  const head = n.asanType ? `${sig} (${n.asanType})` : sig;
  const where = n.mainFrame ? ` dans ${n.mainFrame}` : '';
  const instr = n.instruction ? ` — instruction « ${n.instruction} »` : '';
  const parts = [`${head}${where}${instr}`];
  if (n.allocationOrigin) parts.push(`allocation: ${n.allocationOrigin}`);
  if (n.inputOrigin) parts.push(`entrée: ${n.inputOrigin}`);
  return parts.join(' ; ');
}

interface GroupAccumulator {
  firstIndex: number;
  key: string;
  normalized: NormalizedCrashSignature;
  samples: CrashSample[];
}

/**
 * Regroupe des crashs par cause racine normalisée (doublons de signal,
 * type d'erreur, instruction fautive, cadre de pile principal et origines).
 * Fonction pure : renvoie les clusters triés par taille décroissante.
 */
export function clusterCrashes(items: readonly CrashSample[]): CrashCluster[] {
  const groups = new Map<string, GroupAccumulator>();
  const list = Array.isArray(items) ? items : [];

  list.forEach((item, index) => {
    if (!item || typeof item !== 'object') return;
    const normalized = normalizeCrashSample(item);
    const key = signatureOf(normalized);
    const existing = groups.get(key);
    if (existing) {
      existing.samples.push(item);
    } else {
      groups.set(key, { firstIndex: index, key, normalized, samples: [item] });
    }
  });

  const sorted = Array.from(groups.values()).sort(
    (a, b) => b.samples.length - a.samples.length || a.firstIndex - b.firstIndex,
  );

  return sorted.map((group, idx) => {
    const confidence = confidenceOf(group.normalized);
    return {
      clusterId: `cluster-${idx + 1}`,
      size: group.samples.length,
      representative: group.samples[0],
      members: group.samples,
      memberIds: group.samples.map((s) => s.id),
      rootCause: buildRootCause(group.normalized),
      confidence,
      signature: group.key,
      normalized: group.normalized,
    };
  });
}

/**
 * Résumé agrégé pratique pour rapports (sans modifier clusterCrashes).
 */
export function summarizeCrashClusters(items: readonly CrashSample[]): {
  totalCrashes: number;
  uniqueClusters: number;
  duplicatesRemoved: number;
  clusters: CrashCluster[];
} {
  const total = Array.isArray(items) ? items.length : 0;
  const clusters = clusterCrashes(items);
  return {
    totalCrashes: total,
    uniqueClusters: clusters.length,
    duplicatesRemoved: Math.max(0, total - clusters.length),
    clusters,
  };
}
