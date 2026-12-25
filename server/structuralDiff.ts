export interface SecurityFunctionBlock {
  address: string;
  calls: string[];
  branches: number;
  stackSize: number;
}

export interface SecurityFunctionSummary {
  name: string;
  blocks: SecurityFunctionBlock[];
}

export type SecurityCheckFamily =
  | 'borne_longueur'
  | 'validation'
  | 'synchronisation'
  | 'memoire'
  | 'initialisation';

export type SecurityRiskTrend = 'augmenté' | 'diminué' | 'inchangé';

export interface SecurityCheckDelta {
  addedChecks: string[];
  removedChecks: string[];
  addedByFamily: Partial<Record<SecurityCheckFamily, string[]>>;
  removedByFamily: Partial<Record<SecurityCheckFamily, string[]>>;
  branchDelta: number;
  stackDelta: number;
  risk: SecurityRiskTrend;
  reasons: string[];
}

interface ClassifiedCall {
  display: string;
  base: string;
  family: SecurityCheckFamily;
}

const FAMILY_LABELS: Record<SecurityCheckFamily, string> = {
  borne_longueur: 'contrôle de borne/longueur',
  validation: 'validation',
  synchronisation: 'synchronisation',
  memoire: 'gestion mémoire',
  initialisation: 'initialisation',
};

function normalizeCallName(raw: string): { display: string; base: string; tokens: string[] } {
  const trimmed = typeof raw === 'string' ? raw.trim() : '';
  const display = trimmed.replace(/@.*$/, '').replace(/^_+/, '') || trimmed;
  const base = display.toLowerCase();
  const tokens = base
    .replace(/[^a-z0-9]+/g, ' ')
    .trim()
    .split(/\s+/)
    .filter(Boolean);
  return { display: display || base, base, tokens };
}

function classifyCall(raw: string): ClassifiedCall | null {
  const { display, base, tokens } = normalizeCallName(raw);
  if (!base || tokens.length === 0) return null;
  const joined = tokens.join('_');

  // 1) Contrôle de borne / longueur
  if (
    ['strlen', 'strnlen', 'memchr', 'wcslen'].some((t) => tokens.includes(t)) ||
    /(?:bounds?|length|size|len)_(?:check|checker|validate|validation|guard|verify)/.test(joined) ||
    /(?:check|validate|verify|guard)_(?:bounds?|length|size|len)/.test(joined) ||
    joined.includes('boundscheck')
  ) {
    return { display, base, family: 'borne_longueur' };
  }

  // 2) Validation d'entrée
  if (
    ['strtol', 'strtoul', 'strtoll', 'strtoull', 'isdigit', 'isxdigit', 'isalpha', 'isalnum', 'validate', 'validation', 'verify', 'check', 'checker', 'sanitize', 'whitelist', 'allowlist'].some(
      (t) => tokens.includes(t),
    ) ||
    tokens.some((t) => t.startsWith('validate') || t.startsWith('verify') || t.startsWith('check'))
  ) {
    return { display, base, family: 'validation' };
  }

  // 3) Synchronisation
  if (
    ['lock', 'mutex', 'atomic', 'semaphore', 'rwlock', 'spinlock'].some((t) => tokens.includes(t)) ||
    /(?:^|_)(?:lock|mutex|atomic)(?:_|$)/.test(base) ||
    joined.includes('mutex') ||
    joined.includes('atomic')
  ) {
    return { display, base, family: 'synchronisation' };
  }

  // 4) Mémoire
  if (
    ['free', 'memset', 'calloc'].some((t) => tokens.includes(t)) ||
    /(?:^|_)(?:memcpy|memmove|strcpy|strncpy)_s(?:_|$)/.test(base) ||
    base.includes('memcpy_s')
  ) {
    return { display, base, family: 'memoire' };
  }

  // 5) Initialisation
  if (tokens.some((t) => t === 'init' || t === 'setup' || t.startsWith('init'))) {
    return { display, base, family: 'initialisation' };
  }

  return null;
}

function collectChecks(fn: SecurityFunctionSummary | undefined): Map<string, ClassifiedCall> {
  const checks = new Map<string, ClassifiedCall>();
  const blocks = Array.isArray(fn?.blocks) ? fn!.blocks : [];
  for (const block of blocks) {
    const calls = Array.isArray(block?.calls) ? block.calls : [];
    for (const call of calls) {
      const classified = classifyCall(call);
      if (!classified) continue;
      const key = classified.base;
      if (!checks.has(key)) checks.set(key, classified);
    }
  }
  return checks;
}

function sumBranches(fn: SecurityFunctionSummary | undefined): number {
  const blocks = Array.isArray(fn?.blocks) ? fn!.blocks : [];
  let total = 0;
  for (const block of blocks) {
    const value = Number.isFinite(block?.branches) ? Number(block.branches) : 0;
    total += value;
  }
  return total;
}

function maxStackSize(fn: SecurityFunctionSummary | undefined): number {
  const blocks = Array.isArray(fn?.blocks) ? fn!.blocks : [];
  let max = 0;
  for (const block of blocks) {
    const value = Number.isFinite(block?.stackSize) ? Number(block.stackSize) : 0;
    if (value > max) max = value;
  }
  return max;
}

function signed(value: number): string {
  return value > 0 ? `+${value}` : String(value);
}

/**
 * Calcule le delta structurel de contrôles de sécurité entre deux versions
 * d'une fonction, à partir des blocs/calls reconnus par familles de symboles.
 * Fonction pure, sans exécution externe.
 */
export function computeSecurityCheckDelta(
  oldFn: SecurityFunctionSummary,
  newFn: SecurityFunctionSummary,
): SecurityCheckDelta {
  const oldChecks = collectChecks(oldFn);
  const newChecks = collectChecks(newFn);

  const addedChecks: string[] = [];
  const removedChecks: string[] = [];
  const addedByFamily: Partial<Record<SecurityCheckFamily, string[]>> = {};
  const removedByFamily: Partial<Record<SecurityCheckFamily, string[]>> = {};

  for (const [key, check] of newChecks.entries()) {
    if (!oldChecks.has(key)) {
      addedChecks.push(check.display);
      (addedByFamily[check.family] ??= []).push(check.display);
    }
  }
  for (const [key, check] of oldChecks.entries()) {
    if (!newChecks.has(key)) {
      removedChecks.push(check.display);
      (removedByFamily[check.family] ??= []).push(check.display);
    }
  }

  const oldBranches = sumBranches(oldFn);
  const newBranches = sumBranches(newFn);
  const branchDelta = newBranches - oldBranches;

  const oldStack = maxStackSize(oldFn);
  const newStack = maxStackSize(newFn);
  const stackDelta = newStack - oldStack;

  let risk: SecurityRiskTrend = 'inchangé';
  if (removedChecks.length > addedChecks.length) {
    risk = 'augmenté';
  } else if (addedChecks.length > removedChecks.length) {
    risk = 'diminué';
  }

  const reasons: string[] = [];

  if (addedChecks.length > 0) {
    const detail = Object.entries(addedByFamily)
      .map(([family, names]) => `${FAMILY_LABELS[family as SecurityCheckFamily]}: ${(names ?? []).join(', ')}`)
      .join(' ; ');
    reasons.push(`Contrôles ajoutés (${addedChecks.length}) : ${addedChecks.join(', ')} [${detail}]`);
  }
  if (removedChecks.length > 0) {
    const detail = Object.entries(removedByFamily)
      .map(([family, names]) => `${FAMILY_LABELS[family as SecurityCheckFamily]}: ${(names ?? []).join(', ')}`)
      .join(' ; ');
    reasons.push(`Contrôles retirés (${removedChecks.length}) : ${removedChecks.join(', ')} [${detail}]`);
  }
  if (addedChecks.length === removedChecks.length && addedChecks.length > 0) {
    reasons.push('Contrôles remplacés à l’équilibre (même nombre ajouté/retiré).');
  }
  if (branchDelta !== 0) {
    reasons.push(`Branches : ${signed(branchDelta)} (${oldBranches} → ${newBranches}).`);
  }
  if (stackDelta !== 0) {
    reasons.push(`Pile (max bloc) : ${signed(stackDelta)} octets (${oldStack} → ${newStack}).`);
  }
  if (addedChecks.length === 0 && removedChecks.length === 0) {
    reasons.push('Aucun changement de contrôle de sécurité reconnu par les familles de symboles.');
  }
  if (risk === 'augmenté') {
    reasons.push('Risque de vulnérabilité augmenté : davantage de contrôles retirés qu’ajoutés.');
  } else if (risk === 'diminué') {
    reasons.push('Risque de vulnérabilité diminué : davantage de contrôles ajoutés que retirés.');
  }
  reasons.push('Reconnaissance heuristique par familles de noms (non équivalente à une preuve sémantique).');

  return {
    addedChecks,
    removedChecks,
    addedByFamily,
    removedByFamily,
    branchDelta,
    stackDelta,
    risk,
    reasons,
  };
}

/** Expose la classification d'un symbole pour inspection/tests ciblés. */
export function classifySecurityCheck(raw: string): { family: SecurityCheckFamily; display: string } | null {
  const classified = classifyCall(raw);
  return classified ? { family: classified.family, display: classified.display } : null;
}
