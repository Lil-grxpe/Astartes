import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { fetchSafeHttpText } from './urlSafety.ts';

export interface ReKnowledgeEntry {
  id: string;
  title: string;
  category: string;
  tags: string[];
  source: string;
  body: string;
  createdAt: string;
}

export interface ReKnowledgeHit extends ReKnowledgeEntry {
  snippet: string;
  score: number;
}

export interface ReKnowledgeImportOptions {
  category?: string;
  tags?: string[];
  source?: string;
  title?: string;
}

export interface ReUrlImportOptions extends ReKnowledgeImportOptions {
  allowLocal?: boolean;
  timeoutMs?: number;
  maxBytes?: number;
  cacheDir?: string;
}

export interface ReUrlImportResult {
  url: string;
  finalUrl: string;
  title: string;
  category: string;
  tags: string[];
  contentType: string;
  bytes: number;
  entries: number;
  cachedFile?: string;
}

export interface ReCorpusSource {
  category: string;
  tags: string[];
  title: string;
  url: string;
}

export interface ReUrlManifestImportOptions {
  category?: string;
  tags?: string[];
  allowLocal?: boolean;
  timeoutMs?: number;
  maxBytes?: number;
  cacheDir?: string;
  concurrency?: number;
  retries?: number;
}

export interface ReUrlManifestImportResult {
  manifest: string;
  totalSources: number;
  importedSources: number;
  failedSources: number;
  entries: number;
  results: ReUrlImportResult[];
  failures: Array<{ url: string; error: string }>;
}

/**
 * Sous-domaines du dépôt « Anthropic-Cybersecurity-Skills » retenus par défaut :
 * uniquement ceux qui relèvent du RE pur (analyse de binaires, malware,
 * forensics d'artefacts, firmware, exploitation binaire). Les domaines
 * périphériques (red-teaming, pentest, endpoint, conteneurs, supply chain,
 * cryptographie, mobile, purple-team) sont volontairement exclus par défaut et
 * restent importables à la demande via `--subdomains`.
 * Liste de *critères* dynamique : aucun nom de skill n'est épinglé, les
 * nouveaux skills des sous-domaines retenus sont pris au prochain import.
 */
export const DEFAULT_CYBER_SKILL_SUBDOMAINS: readonly string[] = [
  'malware-analysis',
  'digital-forensics',
  'hardware-firmware-security',
  'firmware-analysis',
  'firmware-security',
  'offensive-security',
];

export const CYBER_SKILLS_DEFAULT_REPO =
  'https://github.com/Lil-grxpe/Anthropic-Cybersecurity-Skills.git';

/** Dépôt amont d'origine (le dépôt configuré peut être un fork). */
export const CYBER_SKILLS_UPSTREAM_REPO =
  'https://github.com/mukul975/Anthropic-Cybersecurity-Skills';

/**
 * Sous-domaines périphériques : utiles ponctuellement mais hors du cœur RE.
 * Ils ne sont jamais importés par défaut (voir DEFAULT_CYBER_SKILL_SUBDOMAINS) ;
 * `--subdomains` permet de les ajouter à la demande.
 */
export const CYBER_SKILL_PERIPHERAL_SUBDOMAINS: readonly string[] = [
  'application-security',
  'red-teaming',
  'red-team',
  'penetration-testing',
  'endpoint-security',
  'container-security',
  'supply-chain-security',
  'cryptography',
  'mobile-security',
  'purple-team',
];

export interface CyberSkillFrontmatter {
  name: string;
  description: string;
  subdomain: string;
  tags: string[];
  mitreAttack: string[];
  nistCsf: string[];
  license: string;
  version: string;
  /** Manifeste déclaratif optionnel (jamais exécuté par Jedi). */
  requiredCapabilities?: string[];
  inputTypes?: string[];
  allowedTools?: string[];
  successOracle?: string;
  knownFailureModes?: string[];
}

export interface CyberSkillImportOptions {
  /** Sous-domaines retenus (défaut : DEFAULT_CYBER_SKILL_SUBDOMAINS). */
  subdomains?: string[];
  /** Importer tous les sous-domaines (ignore le filtre). */
  all?: boolean;
  /** Expression régulière optionnelle filtrant nom + description + tags. */
  match?: string;
  /** Préfixe de provenance, ex. "<url>@<commit>" ou "anthropic-cybersecurity-skills@87435c9". */
  sourcePrefix?: string;
  /** Catégorie KB (défaut : "cyber-skill"). */
  category?: string;
  /** N'écrit rien : renvoie seulement la sélection. */
  listOnly?: boolean;
  /** Supprime les entrées skill-* qui ne font plus partie de la sélection (maj du dépôt). */
  prune?: boolean;
  /** Plafond de sécurité (défaut 2000). */
  maxSkills?: number;
}

export interface CyberSkillImportResult {
  scanned: number;
  selected: number;
  skippedBySubdomain: number;
  skippedByMatch: number;
  skippedUnparsed: number;
  entries: number;
  pruned: number;
  subdomains: string[];
  skills: Array<{ name: string; subdomain: string; entries: number }>;
  unparsed: string[];
}

export interface CyberSkillCatalogItem {
  name: string;
  subdomain: string;
  description: string;
  tags: string[];
  entries: number;
  source: string;
  /** Champs optionnels du manifeste déclaratif, exposés seulement s'ils sont fournis. */
  requiredCapabilities?: string[];
  inputTypes?: string[];
  allowedTools?: string[];
  successOracle?: string;
  knownFailureModes?: string[];
}

export interface CyberSkillCatalogResult {
  totalSkills: number;
  matchedSkills: number;
  subdomains: Array<{ subdomain: string; count: number }>;
  skills: CyberSkillCatalogItem[];
  truncated: boolean;
  note: string;
}

export interface CyberSkillBundleExportOptions {
  /** Sous-domaines à exporter (défaut : DEFAULT_CYBER_SKILL_SUBDOMAINS). */
  subdomains?: string[];
  /** Exporter tous les sous-domaines. */
  all?: boolean;
  /** Dossier de sortie des bundles (un fichier Markdown par sous-domaine + index.md). */
  outDir: string;
  /** Préfixe de provenance, ex. "<url>@<commit>". */
  sourcePrefix?: string;
}

export interface CyberSkillBundleExportResult {
  outDir: string;
  sourcePrefix: string;
  totalSkills: number;
  bundles: Array<{ subdomain: string; file: string; skills: number; bytes: number }>;
  indexFile: string;
  unparsed: string[];
}

/**
 * Résout le dossier racine des skills : le dossier donné s'il contient des
 * `<skill>/SKILL.md`, sinon son sous-dossier `skills/`.
 */
function resolveSkillsRoot(dir: string): string {
  const resolved = path.resolve(dir);
  if (!fs.existsSync(resolved)) {
    throw new Error(`Dossier de skills introuvable : ${resolved}`);
  }
  const hasSkillChild = (candidate: string): boolean => {
    try {
      return fs
        .readdirSync(candidate, { withFileTypes: true })
        .some((e) => e.isDirectory() && fs.existsSync(path.join(candidate, e.name, 'SKILL.md')));
    } catch {
      return false;
    }
  };
  const nested = path.join(resolved, 'skills');
  if (!hasSkillChild(resolved) && fs.existsSync(nested) && hasSkillChild(nested)) return nested;
  return resolved;
}

function stripWrappingQuotes(value: string): string {
  const trimmed = value.trim();
  if (
    trimmed.length >= 2 &&
    ((trimmed.startsWith("'") && trimmed.endsWith("'")) ||
      (trimmed.startsWith('"') && trimmed.endsWith('"')))
  ) {
    const inner = trimmed.slice(1, -1).trim();
    return trimmed.startsWith("'") ? inner.replace(/''/g, "'") : inner.replace(/\\"/g, '"');
  }
  return trimmed;
}

/**
 * Parseur minimal de frontmatter YAML (sans dépendance) gérant les scalaires
 * simples, les scalaires multi-lignes (souvent entre quotes) et les listes
 * `- item`, tel qu'utilisé par les SKILL.md du dépôt agentskills.io.
 */
export function parseSkillFrontmatter(frontmatterText: string): Record<string, string | string[]> {
  const out: Record<string, string | string[]> = {};
  let currentKey: string | null = null;
  let currentList: string[] | null = null;
  let scalarLines: string[] = [];
  let openQuote: "'" | '"' | null = null;

  const flush = () => {
    if (!currentKey) return;
    if (currentList) out[currentKey] = currentList;
    else out[currentKey] = scalarLines.join(' ').replace(/\s+/g, ' ').trim();
    currentKey = null;
    currentList = null;
    scalarLines = [];
    openQuote = null;
  };

  for (const rawLine of frontmatterText.split('\n')) {
    const line = rawLine.replace(/\r$/, '');
    const keyMatch = !/^\s/.test(line) ? line.match(/^([A-Za-z_][A-Za-z0-9_-]*):\s*(.*)$/) : null;
    if (keyMatch) {
      flush();
      currentKey = keyMatch[1];
      const rest = keyMatch[2].trim();
      if (!rest) {
        currentList = [];
      } else if (/^[>|][+-]?$/.test(rest)) {
        // YAML folded/literal multi-line block scalar (avoid leaking '>' or '|' into description)
        scalarLines = [];
      } else if (rest.startsWith('[') && rest.endsWith(']')) {
        currentList = rest
          .slice(1, -1)
          .split(',')
          .map((item) => item.trim())
          .filter(Boolean);
      } else if (rest.startsWith("'") || rest.startsWith('"')) {
        openQuote = rest[0] as "'" | '"';
        scalarLines = [rest];
        if (rest.length > 1 && rest.endsWith(openQuote)) openQuote = null;
      } else {
        scalarLines = [rest];
      }
      continue;
    }
    if (!currentKey) continue;
    const trimmed = line.trim();
    if (!trimmed) continue;
    if (trimmed.startsWith('- ')) {
      if (currentList !== null) {
        currentList.push(trimmed.slice(2).trim());
        continue;
      }
      // Un scalaire suivi d'une liste : on privilégie la liste (YAML compact).
      currentList = [trimmed.slice(2).trim()];
      scalarLines = [];
      continue;
    }
    scalarLines.push(trimmed);
    if (openQuote && trimmed.endsWith(openQuote)) openQuote = null;
  }
  flush();

  for (const [key, value] of Object.entries(out)) {
    if (Array.isArray(value)) out[key] = value.map(stripWrappingQuotes);
    else out[key] = stripWrappingQuotes(value);
  }
  return out;
}

/** Sépare le frontmatter YAML du corps Markdown d'un SKILL.md. */
export function parseCyberSkillDocument(raw: string): {
  frontmatter: CyberSkillFrontmatter;
  body: string;
} {
  const normalized = raw.replace(/\r\n?/g, '\n').replace(/^\uFEFF/, '');
  let fmText = '';
  let body = normalized;
  if (normalized.startsWith('---\n')) {
    const closeIdx = normalized.indexOf('\n---', 4);
    if (closeIdx >= 0) {
      fmText = normalized.slice(4, closeIdx);
      const bodyStart = normalized.indexOf('\n', closeIdx + 4);
      body = bodyStart >= 0 ? normalized.slice(bodyStart + 1) : '';
    }
  }
  const fields = parseSkillFrontmatter(fmText);
  const str = (key: string): string => (typeof fields[key] === 'string' ? (fields[key] as string) : '');
  const arr = (key: string): string[] => (Array.isArray(fields[key]) ? (fields[key] as string[]) : []);
  const frontmatter: CyberSkillFrontmatter = {
    name: str('name'),
    description: str('description'),
    subdomain: str('subdomain').toLowerCase(),
    tags: arr('tags'),
    mitreAttack: arr('mitre_attack'),
    nistCsf: arr('nist_csf'),
    license: str('license'),
    version: str('version'),
  };
  const requiredCapabilities = normalizeSkillTextList(fields.required_capabilities);
  if (requiredCapabilities) frontmatter.requiredCapabilities = requiredCapabilities;
  const inputTypes = normalizeSkillTextList(fields.input_types);
  if (inputTypes) frontmatter.inputTypes = inputTypes;
  const allowedTools = normalizeSkillTextList(fields.allowed_tools);
  if (allowedTools) frontmatter.allowedTools = allowedTools;
  const successOracle = normalizeSkillText(fields.success_oracle);
  if (successOracle) frontmatter.successOracle = successOracle;
  const knownFailureModes = normalizeSkillTextList(fields.known_failure_modes);
  if (knownFailureModes) frontmatter.knownFailureModes = knownFailureModes;
  return { frontmatter, body: body.trim() };
}

const CYBER_SKILL_MAX_LIST_ITEMS = 24;
const CYBER_SKILL_MAX_ITEM_CHARS = 200;

function normalizeSkillTextList(value: string | string[] | undefined): string[] | undefined {
  if (value === undefined) return undefined;
  const items = (Array.isArray(value) ? value : [value])
    .map((item) => String(item).replace(/\s+/g, ' ').trim())
    .filter(Boolean)
    .slice(0, CYBER_SKILL_MAX_LIST_ITEMS)
    .map((item) => item.slice(0, CYBER_SKILL_MAX_ITEM_CHARS).trim())
    .filter(Boolean);
  return items.length > 0 ? items : undefined;
}

function normalizeSkillText(value: string | string[] | undefined): string | undefined {
  if (value === undefined) return undefined;
  const text = (Array.isArray(value) ? value.join(' ') : value).replace(/\s+/g, ' ').trim();
  if (!text) return undefined;
  return text.slice(0, CYBER_SKILL_MAX_ITEM_CHARS).trim();
}

type CyberSkillManifestFields = Pick<
  CyberSkillCatalogItem,
  'requiredCapabilities' | 'inputTypes' | 'allowedTools' | 'successOracle' | 'knownFailureModes'
>;

function extractCyberSkillManifest(fm: CyberSkillFrontmatter): CyberSkillManifestFields {
  const manifest: CyberSkillManifestFields = {};
  if (fm.requiredCapabilities?.length) manifest.requiredCapabilities = [...fm.requiredCapabilities];
  if (fm.inputTypes?.length) manifest.inputTypes = [...fm.inputTypes];
  if (fm.allowedTools?.length) manifest.allowedTools = [...fm.allowedTools];
  if (fm.successOracle) manifest.successOracle = fm.successOracle;
  if (fm.knownFailureModes?.length) manifest.knownFailureModes = [...fm.knownFailureModes];
  return manifest;
}

function parseStoredCyberSkillManifest(raw: string): CyberSkillManifestFields {
  let parsed: Record<string, unknown>;
  try {
    const value = JSON.parse(raw) as unknown;
    if (!value || typeof value !== 'object' || Array.isArray(value)) return {};
    parsed = value as Record<string, unknown>;
  } catch {
    return {};
  }
  const field = (key: string): string | string[] | undefined => {
    const value = parsed[key];
    if (typeof value === 'string') return value;
    if (Array.isArray(value) && value.every((v) => typeof v === 'string')) return value as string[];
    return undefined;
  };
  const manifest: CyberSkillManifestFields = {};
  const requiredCapabilities = normalizeSkillTextList(field('requiredCapabilities'));
  if (requiredCapabilities) manifest.requiredCapabilities = requiredCapabilities;
  const inputTypes = normalizeSkillTextList(field('inputTypes'));
  if (inputTypes) manifest.inputTypes = inputTypes;
  const allowedTools = normalizeSkillTextList(field('allowedTools'));
  if (allowedTools) manifest.allowedTools = allowedTools;
  const successOracle = normalizeSkillText(field('successOracle'));
  if (successOracle) manifest.successOracle = successOracle;
  const knownFailureModes = normalizeSkillTextList(field('knownFailureModes'));
  if (knownFailureModes) manifest.knownFailureModes = knownFailureModes;
  return manifest;
}

const CURATED_RE_KNOWLEDGE_SEED: Array<Omit<ReKnowledgeEntry, 'createdAt'>> = [
  {
    id: 'kb-stack-bof',
    title: 'Stack Buffer Overflow & offset De Bruijn',
    category: 'memory_corruption',
    tags: ['cwe-121', 'cwe-787', 'bof', 'strcpy', 'gets', 'memcpy', 'rop', 'cyclic', 'gdb'],
    source: 'jedi-curated/re-basics',
    body: 'Vérifier d’abord canary/PIE/NX/RELRO (triage_binary). Chercher gets/strcpy/sprintf/memcpy sans contrôle de longueur via analyze_xref_surface. Reproduire avec pattern cyclique sous gdb (find_crash_offset) pour mesurer savedRipOffset, puis vérifier contrôle RIP et gadgets (list_gadgets). Ne jamais conclure sans signal/offset réel.',
  },
  {
    id: 'kb-uaf-tcache',
    title: 'Use-After-Free & glibc tcache / safe-linking',
    category: 'heap',
    tags: ['cwe-416', 'cwe-415', 'uaf', 'double-free', 'heap', 'glibc', 'tcache', 'safe-linking', 'fsop'],
    source: 'jedi-curated/glibc-heap',
    body: 'Identifier la version glibc (inspect_heap) : >=2.26 tcache, >=2.32 safe-linking (fd ^ (pos >> 12)), >=2.34 suppression de __free_hook/__malloc_hook (cibler FSOP / _IO_list_all ou GOT). Chercher les paires free() sans remise à NULL puis réutilisation ou écriture sur pointeur pendant.',
  },
  {
    id: 'kb-fmt-string',
    title: 'Format String (%n / lecture pile)',
    category: 'format_string',
    tags: ['cwe-134', 'printf', 'fprintf', 'snprintf', 'format', '%n', '%x', '%p', 'leak'],
    source: 'jedi-curated/re-basics',
    body: 'Repérer printf/fprintf/syslog recevant un buffer contrôlé en 1er argument (au lieu de "%s"). Tester %p.%p.%p.%p en entrée sandboxée pour confirmer une fuite d’adresses (leak PIE/canary/libc). Si RELRO partiel/absent, vérifier possibilité d’écriture GOT.',
  },
  {
    id: 'kb-int-overflow-parser',
    title: 'Integer Overflow & parseurs de formats',
    category: 'parser',
    tags: ['cwe-190', 'cwe-122', 'cwe-125', 'integer', 'malloc', 'memcpy', 'parser', 'pdf', 'zip', 'image', 'asn1'],
    source: 'jedi-curated/parsers-project-zero',
    body: 'Dans les parseurs binaires (PDF, ZIP, images, TLV, protocoles), surveiller size = count * elem_size ou header_len - 9 avant malloc()/memcpy(). Les sous-dépassements non signés passent les checks `if (len < N)`. Tester avec des champs longueur 0, 0xFFFFFFFF et > taille réelle via AFL++/libFuzzer.',
  },
  {
    id: 'kb-afl-harness',
    title: 'Concevoir un harness AFL++ / libFuzzer efficace',
    category: 'fuzzing',
    tags: ['afl++', 'libfuzzer', 'harness', 'coverage', 'persistent', 'oss-fuzz', 'dictionary', 'asan'],
    source: 'google/oss-fuzz-pattern',
    body: 'Isoler directement la fonction de parsing sur (const uint8_t *data, size_t size), sans I/O disque/réseau ni UI. Réinitialiser tout état global entre deux itérations (__AFL_LOOP). Ajouter un dictionnaire (-x) avec les magic bytes/mots-clés du format et compiler avec ASan+UBSan pour détecter les OOB/UAF silencieux.',
  },
  {
    id: 'kb-patch-diff',
    title: 'Patch diffing & diff entre versions majeures',
    category: 'diffing',
    tags: ['diff', 'patch', 'bindiff', 'diaphora', 'ghidra', 'version', 'regression', 'msrc', 'adobe'],
    source: 'jedi-curated/patch-diffing',
    body: 'Comparer v1 vs v2 (diff_binaries) et prioriser deux cas : (1) code modifié ajoutant un check de bornes (chercher variants similaires ailleurs dans le binaire) ; (2) nouvelles fonctions ajoutées sans audit mémoire. Vérifier systématiquement la faille suspectée par PoC exécuté.',
  },
  {
    id: 'kb-differential-testing',
    title: 'Test différentiel sur formats standards',
    category: 'differential',
    tags: ['differential', 'parser', 'pdf', 'zip', 'tls', 'http', 'discrepancy', 'smuggling'],
    source: 'jedi-curated/differential',
    body: 'Envoyer le même corpus muté à deux implémentations distinctes (run_differential_test). Les crash_asymmetry et sanitizer_asymmetry révèlent directement des bugs mémoire. Les divergences de parsing (longueur/encodage/ordre de headers) révèlent des failles logiques (bypass/smuggling).',
  },
  {
    id: 'kb-symbolic-targeted',
    title: 'Z3 / angr ciblé (hybride avec fuzzing)',
    category: 'symbolic',
    tags: ['z3', 'angr', 'claripy', 'symbolic', 'concolic', 'checksum', 'magic', 'seed'],
    source: 'jedi-curated/hybrid-fuzz',
    body: 'Ne pas lancer angr sur un binaire entier (explosion combinatoire). L’utiliser via symbolic_seed_helper uniquement pour résoudre une contrainte précise (magic header, checksum linéaire, condition de branche bloquante) et réinjecter la seed dans AFL++/libFuzzer.',
  },
  {
    id: 'kb-taxonomy-awesome-re',
    title: 'Taxonomie RE logiciel (hors IoT)',
    category: 'taxonomy',
    tags: ['taxonomy', 'awesome-re', 'workflow', 'bug-bounty', 'desktop', 'electron', 'pe', 'elf', 'mach-o'],
    source: 'morluto/awesome-reverse-engineering (structure)',
    body: 'Workflow RE bug bounty logiciel : 1) Reconnaissance/triage (triage_binary, inspect_protection_surface) -> 2) Réduction d’espace (diff_binaries, analyze_xref_surface) -> 3) Décompilation ciblée (analyze_ghidra) -> 4) Fuzzing/Diff (run_coverage_fuzz, run_differential_test) -> 5) Seed symbolique légère si bloqué -> 6) PoC vérifié gdb/pwntools -> 7) Rapport Verdict.',
  },
  {
    id: 'kb-bench-eval',
    title: 'Référentiels d’évaluation RE agentique',
    category: 'evaluation',
    tags: ['benchmark', 'eval', 'fuzzingbrain', 'oss-fuzz', 'fuzzbench', 'trajectory', 'poc', 'sft'],
    source: 'fuzzingbrain/FuzzingBrain-Bench & google/oss-fuzz',
    body: 'FuzzingBrain-Bench évalue le raisonnement et l’usage d’outils d’un agent RE. Un sous-ensemble d’OSS-Fuzz sert de cibles gold pour la génération de harness, le triage et la reproduction. Les trajectoires issues de save_bug_report avec pocVerified=true servent de corpus few-shot ou SFT/LoRA.',
  },
  {
    id: 'kb-ghidra-headless-docs',
    title: 'Ghidra Headless — décompilation ciblée & xrefs',
    category: 'tool_docs',
    tags: ['ghidra', 'decompile', 'headless', 'xrefs', 'rename', 'stackframe'],
    source: 'docs/ghidra-headless',
    body: 'Utiliser analyze_ghidra avec targetFunction pour éviter le context-rot (cache projet SHA-256). Inspecter stackFrame (offsets locaux), calledFunctions, callers et referencedStrings. Utiliser renameSpec pour figer la compréhension des fonctions clés entre deux tours.',
  },
  {
    id: 'kb-pwntools-seccomp',
    title: 'pwntools, seccomp ORW & ROP x86-64',
    category: 'tool_docs',
    tags: ['pwntools', 'rop', 'seccomp', 'orw', 'ret2libc', 'gdb', 'one_gadget'],
    source: 'docs/pwntools-seccomp',
    body: 'Vérifier seccomp-tools dump avant de tenter system("/bin/sh"). Si execve est bloqué, construire une chaîne ORW (open/read/write). Alignement pile SSE sur 16 octets : insérer un gadget `ret` nu avant `system`. Utiliser list_gadgets pour trouver `pop rdi ; ret`.',
  },
  {
    id: 'kb-abi-x64-arm64',
    title: 'Conventions d’appel ABI (x86-64 SysV & AArch64)',
    category: 'tool_docs',
    tags: ['abi', 'x86-64', 'arm64', 'aarch64', 'calling-convention', 'registers'],
    source: 'docs/system-v-abi',
    body: 'x86-64 SysV : args dans rdi, rsi, rdx, rcx, r8, r9 ; retour rax ; saved RIP à rbp+8. Windows x64 : rcx, rdx, r8, r9 + shadow space 32B. AArch64 (ARM64) : x0..x7, retour x0, link register x30 (LR). Indispensable pour lire le désassemblage et bâtir des harnesses/ROP.',
  },
  {
    id: 'kb-win-pe-desktop',
    title: 'Audit binaires Windows PE & clients lourds',
    category: 'platform',
    tags: ['windows', 'pe', 'dll', 'iat', 'seh', 'com', 'ipc', 'msrc', 'adobe'],
    source: 'jedi-curated/windows-re',
    body: 'Sur les logiciels desktop Windows (Office, Acrobat, clients lourds), inspecter l’IAT, les parseurs de formats enregistrés, les handlers IPC/named pipes et le chargement dynamique LoadLibrary (DLL hijacking). Utiliser diff_binaries après chaque Patch Tuesday.',
  },
  {
    id: 'kb-electron-native',
    title: 'Applications Electron / ASAR & addons natifs C++',
    category: 'platform',
    tags: ['electron', 'asar', 'node', 'ipc', 'native', 'discord', 'zoom', 'v8'],
    source: 'jedi-curated/electron-re',
    body: 'Dans un client Electron, auditer la frontière contextIsolation / preload / ipcMain (XSS→RCE) ET les modules natifs `.node` (C/C++ pour audio, vidéo, partage d’écran). Les parseurs natifs sont de très bonnes cibles pour le fuzzing guidé par couverture.',
  },
  {
    id: 'kb-pzero-synacktiv-checklist',
    title: 'Checklist bug bounty RE (Project Zero / Synacktiv / ZDI)',
    category: 'methodology',
    tags: ['project-zero', 'synacktiv', 'zdi', 'bug-bounty', 'checklist', 'poc', 'triage'],
    source: 'jedi-curated/bug-bounty-methodology',
    body: '1) Cibler une surface atteignable sans privilèges (fichier, réseau, IPC). 2) Vérifier la durée de vie des objets (refcount, locks, TOCTOU). 3) Contrôler les conversions signé/non-signé et troncatures 64→32 bits. 4) Prouver l’impact par un PoC minimal reproductible (zéro rapport spéculatif).',
  },
];

function sanitizeFtsQuery(raw: string): string {
  const tokens = raw
    .replace(/[^a-zA-Z0-9_+-]/g, ' ')
    .split(/\s+/)
    .map((t) => t.trim())
    .filter((t) => t.length >= 2)
    .slice(0, 8);
  if (tokens.length === 0) return '';
  return tokens.map((t) => `"${t.replace(/"/g, '')}"`).join(' OR ');
}

function decodeHtmlEntities(input: string): string {
  return input
    .replace(/&nbsp;/gi, ' ')
    .replace(/&amp;/gi, '&')
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    .replace(/&quot;/gi, '"')
    .replace(/&#39;|&#x27;|&apos;/gi, "'")
    .replace(/&#(\d{1,7});/g, (_m, code: string) => {
      const n = Number(code);
      return Number.isFinite(n) && n > 0 && n <= 0x10ffff ? String.fromCodePoint(n) : ' ';
    })
    .replace(/&#x([0-9a-f]{1,6});/gi, (_m, hex: string) => {
      const n = parseInt(hex, 16);
      return Number.isFinite(n) && n > 0 && n <= 0x10ffff ? String.fromCodePoint(n) : ' ';
    });
}

function htmlToReadableMarkdown(html: string): { title: string; markdown: string } {
  const titleMatch = html.match(/<title[^>]*>([\s\S]*?)<\/title>/i) || html.match(/<h1[^>]*>([\s\S]*?)<\/h1>/i);
  const title = decodeHtmlEntities((titleMatch?.[1] || '').replace(/<[^>]+>/g, ' '))
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, 140);
  let body = html
    .replace(/<script[\s\S]*?<\/script>/gi, ' ')
    .replace(/<style[\s\S]*?<\/style>/gi, ' ')
    .replace(/<noscript[\s\S]*?<\/noscript>/gi, ' ')
    .replace(/<svg[\s\S]*?<\/svg>/gi, ' ')
    .replace(/<!--[\s\S]*?-->/g, ' ');
  body = body.replace(/<h([1-3])[^>]*>([\s\S]*?)<\/h\1>/gi, (_m, level: string, inner: string) => {
    const text = decodeHtmlEntities(inner.replace(/<[^>]+>/g, ' '))
      .replace(/\s+/g, ' ')
      .trim();
    return text ? `\n\n${'#'.repeat(Number(level))} ${text}\n\n` : '\n\n';
  });
  body = body
    .replace(/<br\s*\/?>/gi, '\n')
    .replace(/<\/(p|div|section|article|li|tr|pre|blockquote|table|ul|ol)>/gi, '\n')
    .replace(/<(p|div|section|article|li|tr|pre|blockquote|table|ul|ol)(\s[^>]*)?>/gi, '\n')
    .replace(/<[^>]+>/g, ' ');
  const markdown = decodeHtmlEntities(body)
    .replace(/\r\n?/g, '\n')
    .replace(/[ \t]+\n/g, '\n')
    .replace(/\n[ \t]+/g, '\n')
    .replace(/[ \t]{2,}/g, ' ')
    .replace(/\n{3,}/g, '\n\n')
    .trim();
  return { title: title || 'Document HTML', markdown };
}

function chunkText(text: string, maxChars: number): string[] {
  const chunks: string[] = [];
  let rest = text.trim();
  while (rest.length > maxChars) {
    let cut = rest.lastIndexOf('\n', maxChars);
    if (cut < Math.floor(maxChars * 0.5)) cut = rest.lastIndexOf(' ', maxChars);
    if (cut < Math.floor(maxChars * 0.5)) cut = maxChars;
    const part = rest.slice(0, cut).trim();
    if (part) chunks.push(part);
    rest = rest.slice(cut).trim();
  }
  if (rest) chunks.push(rest);
  return chunks;
}

function slugify(input: string): string {
  const slug = input
    .normalize('NFD')
    .replace(/[\u0300-\u036f]/g, '')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 60);
  return slug || 'document';
}

function safePathSegment(input: string, fallback = 'misc'): string {
  const cleaned = input
    .normalize('NFD')
    .replace(/[\u0300-\u036f]/g, '')
    .toLowerCase()
    .replace(/[^a-z0-9._-]+/g, '-')
    .replace(/^\.+|\.+$/g, '')
    .replace(/^-+|-+$/g, '')
    .slice(0, 50);
  return cleaned && cleaned !== '.' && cleaned !== '..' ? cleaned : fallback;
}

function titleFromUrl(rawUrl: string): string {
  try {
    const parsed = new URL(rawUrl);
    const base = decodeURIComponent(path.posix.basename(parsed.pathname) || parsed.hostname);
    return base.replace(/\.(md|markdown|txt|html?|rst|json)$/i, '') || parsed.hostname || 'Document';
  } catch {
    return 'Document';
  }
}

/**
 * Analyse un manifeste texte de sources corpus :
 *   catégorie|tags|titre|url
 * Les lignes vides et commentaires `#` sont ignorés ; une URL seule est aussi acceptée.
 */
export function parseReCorpusSourceManifest(
  raw: string,
  defaults: { category?: string; tags?: string[] } = {},
): ReCorpusSource[] {
  const defaultCategory = defaults.category || 'writeup';
  const defaultTags = defaults.tags && defaults.tags.length > 0 ? defaults.tags : ['writeup', 're'];
  const out: ReCorpusSource[] = [];
  const lines = raw.replace(/^\uFEFF/, '').split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].trim();
    if (!line || line.startsWith('#')) continue;
    if (/^https?:\/\//i.test(line)) {
      out.push({ category: defaultCategory, tags: [...defaultTags], title: '', url: line });
      continue;
    }
    const parts = line.split('|').map((p) => p.trim());
    if (parts.length !== 4) {
      throw new Error(`Manifeste corpus invalide ligne ${i + 1} : format attendu "catégorie|tags|titre|url".`);
    }
    const [category, rawTags, title, url] = parts;
    if (!/^https?:\/\//i.test(url)) {
      throw new Error(`Manifeste corpus invalide ligne ${i + 1} : URL http(s) requise.`);
    }
    const tags = rawTags
      .split(/[,\s]+/)
      .map((t) => t.trim())
      .filter(Boolean);
    out.push({
      category: category || defaultCategory,
      tags: tags.length > 0 ? tags : [...defaultTags],
      title: title.slice(0, 140),
      url,
    });
  }
  return out;
}

export class ReKnowledgeBase {
  readonly dbPath: string;
  private db: DatabaseSync;

  constructor(dbPath?: string) {
    const defaultDir = process.env.JEDI_STORE_DIR || path.join(process.cwd(), '.jedi-store');
    fs.mkdirSync(defaultDir, { recursive: true });
    this.dbPath = dbPath ? path.resolve(dbPath) : path.join(defaultDir, 'jedi.sqlite');
    this.db = new DatabaseSync(this.dbPath);
    this.db.exec(`
      PRAGMA journal_mode = WAL;
      PRAGMA busy_timeout = 5000;
      CREATE TABLE IF NOT EXISTS re_knowledge (
        id TEXT PRIMARY KEY,
        title TEXT NOT NULL,
        category TEXT NOT NULL,
        tags_json TEXT NOT NULL,
        source TEXT NOT NULL,
        body TEXT NOT NULL,
        created_at TEXT NOT NULL
      );
      CREATE VIRTUAL TABLE IF NOT EXISTS re_knowledge_fts USING fts5(
        id UNINDEXED,
        title,
        category,
        tags,
        source,
        body
      );
      CREATE TABLE IF NOT EXISTS re_skill_manifests (
        skill_id TEXT PRIMARY KEY,
        manifest_json TEXT NOT NULL
      );
    `);
    this.seedDefaultsIfEmpty();
  }

  private seedDefaultsIfEmpty(): void {
    const row = this.db.prepare('SELECT COUNT(*) AS c FROM re_knowledge').get() as { c: number };
    if ((row?.c ?? 0) > 0) return;
    for (const entry of CURATED_RE_KNOWLEDGE_SEED) {
      this.upsertEntry(entry);
    }
  }

  upsertEntry(entry: Omit<ReKnowledgeEntry, 'createdAt'> & { createdAt?: string }): ReKnowledgeEntry {
    const createdAt = entry.createdAt || new Date().toISOString();
    const id = entry.id || `kb-${crypto.createHash('sha256').update(entry.title + entry.source).digest('hex').slice(0, 12)}`;
    const tagsStr = entry.tags.join(' ');
    this.db.prepare('DELETE FROM re_knowledge_fts WHERE id = ?').run(id);
    this.db
      .prepare(
        `INSERT INTO re_knowledge (id, title, category, tags_json, source, body, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(id) DO UPDATE SET
           title=excluded.title, category=excluded.category, tags_json=excluded.tags_json,
           source=excluded.source, body=excluded.body`,
      )
      .run(id, entry.title, entry.category, JSON.stringify(entry.tags), entry.source, entry.body, createdAt);
    this.db
      .prepare('INSERT INTO re_knowledge_fts (id, title, category, tags, source, body) VALUES (?, ?, ?, ?, ?, ?)')
      .run(id, entry.title, entry.category, tagsStr, entry.source, entry.body);
    return {
      id,
      title: entry.title,
      category: entry.category,
      tags: entry.tags,
      source: entry.source,
      body: entry.body,
      createdAt,
    };
  }

  private writeCyberSkillManifest(skillId: string, manifest: CyberSkillManifestFields): void {
    if (Object.keys(manifest).length === 0) {
      this.db.prepare('DELETE FROM re_skill_manifests WHERE skill_id = ?').run(skillId);
      return;
    }
    this.db
      .prepare(
        `INSERT INTO re_skill_manifests (skill_id, manifest_json) VALUES (?, ?)
         ON CONFLICT(skill_id) DO UPDATE SET manifest_json = excluded.manifest_json`,
      )
      .run(skillId, JSON.stringify(manifest));
  }

  search(params: { query: string; tags?: string[]; category?: string; limit?: number }): ReKnowledgeHit[] {
    const limit = Math.max(1, Math.min(params.limit ?? 4, 12));
    // `tags` est désormais un VRAI filtre (ET logique, insensible à la casse),
    // et non plus des mots-clés ajoutés en OR à la requête FTS : demander
    // `tags: ["malware-analysis"]` restreint réellement le résultat.
    const requiredTags = (params.tags ?? [])
      .map((t) => String(t ?? '').trim().toLowerCase())
      .filter(Boolean);
    const ftsQuery = sanitizeFtsQuery(params.query || '');
    const sqlLimit = requiredTags.length > 0 ? Math.min(1000, Math.max(limit * 20, 200)) : limit;
    let rows: Array<{
      id: string;
      title: string;
      category: string;
      tags_json: string;
      source: string;
      body: string;
      created_at: string;
      snippet: string;
      score: number;
    }> = [];

    if (ftsQuery) {
      const sql = params.category
        ? `SELECT k.id, k.title, k.category, k.tags_json, k.source, k.body, k.created_at,
                  snippet(re_knowledge_fts, 5, '[', ']', '…', 24) AS snippet,
                  bm25(re_knowledge_fts) AS score
           FROM re_knowledge_fts
           JOIN re_knowledge k ON k.id = re_knowledge_fts.id
           WHERE re_knowledge_fts MATCH ? AND k.category = ?
           ORDER BY score LIMIT ?`
        : `SELECT k.id, k.title, k.category, k.tags_json, k.source, k.body, k.created_at,
                  snippet(re_knowledge_fts, 5, '[', ']', '…', 24) AS snippet,
                  bm25(re_knowledge_fts) AS score
           FROM re_knowledge_fts
           JOIN re_knowledge k ON k.id = re_knowledge_fts.id
           WHERE re_knowledge_fts MATCH ?
           ORDER BY score LIMIT ?`;
      rows = (
        params.category
          ? this.db.prepare(sql).all(ftsQuery, params.category, sqlLimit)
          : this.db.prepare(sql).all(ftsQuery, sqlLimit)
      ) as typeof rows;
    }

    if (rows.length === 0 && !ftsQuery) {
      const rawRows = (
        params.category
          ? this.db
              .prepare('SELECT id, title, category, tags_json, source, body, created_at FROM re_knowledge WHERE category = ? ORDER BY created_at DESC LIMIT ?')
              .all(params.category, sqlLimit)
          : this.db
              .prepare('SELECT id, title, category, tags_json, source, body, created_at FROM re_knowledge ORDER BY created_at DESC LIMIT ?')
              .all(sqlLimit)
      ) as Array<{ id: string; title: string; category: string; tags_json: string; source: string; body: string; created_at: string }>;
      rows = rawRows.map((r) => ({ ...r, snippet: r.body.slice(0, 220), score: 0 }));
    }

    const hits = rows.map((r) => {
      let tags: string[] = [];
      try {
        tags = JSON.parse(r.tags_json);
      } catch {
        tags = [];
      }
      return {
        id: r.id,
        title: r.title,
        category: r.category,
        tags,
        source: r.source,
        body: r.body,
        createdAt: r.created_at,
        snippet: r.snippet || r.body.slice(0, 220),
        score: Number(r.score || 0),
      };
    });
    if (requiredTags.length === 0) return hits;
    return hits
      .filter((hit) => {
        const lower = hit.tags.map((t) => String(t).toLowerCase());
        return requiredTags.every((needle) => lower.includes(needle));
      })
      .slice(0, limit);
  }

  /**
   * Catalogue des compétences cybersécurité indexées (métadonnées uniquement,
   * sans le corps) : sert à lister/répartir les skills avant de choisir
   * lesquels charger via search(category: "cyber-skill", tags: [...]).
   */
  listCyberSkills(opts: { subdomain?: string; query?: string; limit?: number } = {}): CyberSkillCatalogResult {
    const rows = this.db
      .prepare(
        `SELECT id, title, tags_json, source, body FROM re_knowledge
         WHERE category = 'cyber-skill' ORDER BY id`,
      )
      .all() as Array<{ id: string; title: string; tags_json: string; source: string; body: string }>;

    const groups = new Map<string, typeof rows>();
    for (const row of rows) {
      const baseId = row.id.split('#')[0];
      const list = groups.get(baseId);
      if (list) list.push(row);
      else groups.set(baseId, [row]);
    }

    const manifestRows = this.db
      .prepare('SELECT skill_id, manifest_json FROM re_skill_manifests')
      .all() as Array<{ skill_id: string; manifest_json: string }>;
    const manifests = new Map<string, CyberSkillManifestFields>();
    for (const row of manifestRows) {
      manifests.set(row.skill_id, parseStoredCyberSkillManifest(row.manifest_json));
    }

    const items: CyberSkillCatalogItem[] = [];
    for (const [baseId, group] of groups.entries()) {
      const first = group[0];
      if (!first) continue;
      let tags: string[] = [];
      try {
        tags = JSON.parse(first.tags_json);
      } catch {
        tags = [];
      }
      const metaTags = new Set(['cyber-skill', 'agentskills.io']);
      const firstNonMeta = tags.find(
        (t) => !metaTags.has(t.toLowerCase()) && !/^apache-/.test(t.toLowerCase()),
      );
      // L'importeur place le sous-domaine en premier tag (avant tags MITRE/NIST).
      const subdomain = firstNonMeta || 'unknown';
      const name = baseId.startsWith('skill-') ? baseId.slice('skill-'.length) : baseId;
      const firstBody = first.body || '';
      const descMatch = firstBody.match(/^Quand l’utiliser\s*:\s*([\s\S]*?)(?:\n\n|$)/);
      let description = (descMatch ? descMatch[1] : firstBody.split('\n')[0] || '').replace(/\s+/g, ' ').trim();
      if (description.length > 160) description = `${description.slice(0, 157)}…`;
      const item: CyberSkillCatalogItem = {
        name,
        subdomain,
        description,
        tags: tags.filter((t) => !metaTags.has(t.toLowerCase())),
        entries: group.length,
        source: first.source,
      };
      const manifest = manifests.get(baseId);
      if (manifest) Object.assign(item, manifest);
      items.push(item);
    }

    const subdomains = Array.from(
      items.reduce((acc, item) => {
        acc.set(item.subdomain, (acc.get(item.subdomain) ?? 0) + 1);
        return acc;
      }, new Map<string, number>()),
    )
      .map(([subdomain, count]) => ({ subdomain, count }))
      .sort((a, b) => b.count - a.count || a.subdomain.localeCompare(b.subdomain));

    const wantedSub = (opts.subdomain || '').trim().toLowerCase();
    const query = (opts.query || '').trim().toLowerCase();
    let filtered = items;
    if (wantedSub) filtered = filtered.filter((item) => item.subdomain.toLowerCase() === wantedSub);
    if (query) {
      filtered = filtered.filter((item) =>
        `${item.name} ${item.description} ${item.tags.join(' ')}`.toLowerCase().includes(query),
      );
    }
    filtered.sort((a, b) => a.subdomain.localeCompare(b.subdomain) || a.name.localeCompare(b.name));
    const limit = Math.max(1, Math.min(opts.limit ?? 100, 300));
    const skills = filtered.slice(0, limit);
    return {
      totalSkills: items.length,
      matchedSkills: filtered.length,
      subdomains,
      skills,
      truncated: filtered.length > skills.length,
      note:
        'Catalogue : métadonnées seules (aucun corps chargé). Utilisez jedi_knowledge(action: "search", category: "cyber-skill", tags: ["<sous-domaine>"], query: "…") pour lire le contenu.',
    };
  }

  private importTextDocument(
    raw: string,
    opts: ReKnowledgeImportOptions = {},
  ): { entries: number; title: string } {
    const normalized = raw.replace(/\r\n?/g, '\n').replace(/^\uFEFF/, '').trim();
    const category = opts.category || 'writeup';
    const tags = opts.tags && opts.tags.length > 0 ? opts.tags : ['writeup', 're'];
    const source = opts.source || 'import';
    const fallbackTitle = (opts.title?.trim() || titleFromUrl(source)).slice(0, 140);
    if (!normalized) return { entries: 0, title: fallbackTitle };

    const blocks = normalized
      .split(/\n(?=#{1,3}\s+)/)
      .map((b) => b.trim())
      .filter(Boolean);
    const firstHeading = normalized.match(/^#{1,3}\s+(.+)$/m)?.[1]?.replace(/\s+/g, ' ').trim();
    const docTitle = (firstHeading || fallbackTitle || 'Document').slice(0, 140);
    let count = 0;

    for (let blockIndex = 0; blockIndex < blocks.length; blockIndex++) {
      const block = blocks[blockIndex];
      const lines = block.split('\n');
      const headingMatch = lines[0]?.match(/^#{1,3}\s+(.+)$/);
      let title = docTitle;
      let body: string;
      if (headingMatch) {
        title = (headingMatch[1].replace(/\s+/g, ' ').trim() || docTitle).slice(0, 140);
        body = lines.slice(1).join('\n').trim();
      } else {
        const plain = block.replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim();
        if (plain.length < 30) continue;
        title = blockIndex === 0 ? docTitle : `${docTitle} (partie ${blockIndex + 1})`.slice(0, 140);
        body = block;
      }
      if (body.length < 30) continue;

      const chunks = chunkText(body, 4000);
      for (let ci = 0; ci < chunks.length; ci++) {
        const chunkTitle = chunks.length > 1 ? `${title} (${ci + 1}/${chunks.length})`.slice(0, 140) : title;
        const id = `md-${crypto
          .createHash('sha256')
          .update(`${source}:${blockIndex}:${title}:${ci}`)
          .digest('hex')
          .slice(0, 12)}`;
        this.upsertEntry({
          id,
          title: chunkTitle,
          category,
          tags,
          source,
          body: chunks[ci].slice(0, 4000),
        });
        count++;
      }
    }
    return { entries: count, title: docTitle };
  }

  importMarkdownFile(filePath: string, opts: ReKnowledgeImportOptions = {}): number {
    const resolved = path.resolve(filePath);
    const raw = fs.readFileSync(resolved, 'utf8');
    const source = opts.source || path.basename(resolved);
    return this.importTextDocument(raw, {
      category: opts.category,
      tags: opts.tags,
      source,
      title: opts.title,
    }).entries;
  }

  /**
   * Télécharge un document Markdown/texte/HTML public via fetchSafeHttpText
   * (validation SSRF + redirections revalidées) puis l'indexe dans FTS5.
   */
  async importUrl(rawUrl: string, opts: ReUrlImportOptions = {}): Promise<ReUrlImportResult> {
    const cleanedUrl = String(rawUrl || '').trim();
    if (!cleanedUrl) throw new Error('URL requise.');
    const fetched = await fetchSafeHttpText(cleanedUrl, {
      allowLocal: opts.allowLocal,
      requireHttps: true,
      timeoutMs: opts.timeoutMs,
      maxBytes: opts.maxBytes,
      label: 'URL corpus RE',
    });

    const contentType = fetched.contentType.toLowerCase();
    const looksHtml =
      contentType.includes('html') ||
      /^\s*(?:<!doctype\s+html|<html[\s>])/i.test(fetched.text.slice(0, 500));
    let text = fetched.text;
    let htmlTitle = '';
    if (looksHtml) {
      const parsed = htmlToReadableMarkdown(fetched.text);
      text = parsed.markdown;
      htmlTitle = parsed.title;
    }

    const category = opts.category || 'writeup';
    const tags = opts.tags && opts.tags.length > 0 ? opts.tags : ['writeup', 're'];
    const titleHint = opts.title?.trim() || htmlTitle || undefined;
    const imported = this.importTextDocument(text, {
      category,
      tags,
      source: fetched.finalUrl,
      title: titleHint,
    });

    let cachedFile: string | undefined;
    if (opts.cacheDir) {
      const cacheRoot = path.resolve(opts.cacheDir);
      const categoryDir = path.join(cacheRoot, safePathSegment(category, 'misc'));
      fs.mkdirSync(categoryDir, { recursive: true });
      const slug = slugify(imported.title || titleHint || titleFromUrl(fetched.finalUrl));
      const urlHash = crypto.createHash('sha256').update(fetched.finalUrl).digest('hex').slice(0, 8);
      const cacheText = /^#{1,3}\s+/m.test(text) ? text : `# ${imported.title}\n\n${text}`;
      cachedFile = path.join(categoryDir, `${slug}-${urlHash}.md`);
      fs.writeFileSync(cachedFile, cacheText, 'utf8');
    }

    return {
      url: cleanedUrl,
      finalUrl: fetched.finalUrl,
      title: imported.title,
      category,
      tags,
      contentType: fetched.contentType,
      bytes: fetched.bytes,
      entries: imported.entries,
      cachedFile,
    };
  }

  /**
   * Importe toutes les URLs d'un manifeste `catégorie|tags|titre|url`
   * (traitement borné en parallèle, erreurs collectées par source).
   */
  async importUrlManifest(
    manifestPath: string,
    opts: ReUrlManifestImportOptions = {},
  ): Promise<ReUrlManifestImportResult> {
    const resolved = path.resolve(manifestPath);
    const sources = parseReCorpusSourceManifest(fs.readFileSync(resolved, 'utf8'), {
      category: opts.category,
      tags: opts.tags,
    });
    const results: Array<ReUrlImportResult | undefined> = new Array(sources.length);
    const failures: Array<{ url: string; error: string } | undefined> = new Array(sources.length);
    const concurrency = Math.max(1, Math.min(opts.concurrency ?? 4, 8));
    const maxAttempts = Math.max(1, Math.min((opts.retries ?? 1) + 1, 4));
    let nextIndex = 0;

    const worker = async (): Promise<void> => {
      while (true) {
        const index = nextIndex++;
        if (index >= sources.length) return;
        const source = sources[index];
        let lastError: unknown;
        for (let attempt = 1; attempt <= maxAttempts; attempt++) {
          try {
            results[index] = await this.importUrl(source.url, {
              category: source.category,
              tags: source.tags,
              title: source.title || undefined,
              allowLocal: opts.allowLocal,
              timeoutMs: opts.timeoutMs,
              maxBytes: opts.maxBytes,
              cacheDir: opts.cacheDir,
            });
            lastError = undefined;
            break;
          } catch (err) {
            lastError = err;
            if (attempt < maxAttempts) {
              await new Promise((resolve) => setTimeout(resolve, 200 * attempt));
            }
          }
        }
        if (!results[index]) {
          failures[index] = {
            url: source.url,
            error: lastError instanceof Error ? lastError.message : String(lastError),
          };
        }
      }
    };

    const workerCount = Math.min(concurrency, sources.length);
    await Promise.all(Array.from({ length: workerCount }, () => worker()));
    const successful = results.filter((r): r is ReUrlImportResult => Boolean(r));
    const failed = failures.filter((f): f is { url: string; error: string } => Boolean(f));
    return {
      manifest: resolved,
      totalSources: sources.length,
      importedSources: successful.length,
      failedSources: failed.length,
      entries: successful.reduce((sum, r) => sum + r.entries, 0),
      results: successful,
      failures: failed,
    };
  }

  importCorpusDirectory(dirPath: string, opts: { category?: string; tags?: string[]; maxFiles?: number } = {}): { files: number; entries: number } {
    const resolved = path.resolve(dirPath);
    const maxFiles = Math.max(1, Math.min(opts.maxFiles ?? 100, 500));
    let files = 0;
    let entries = 0;
    const walk = (cur: string) => {
      if (files >= maxFiles) return;
      for (const item of fs.readdirSync(cur, { withFileTypes: true })) {
        if (files >= maxFiles) break;
        const full = path.join(cur, item.name);
        if (item.isDirectory() && !item.name.startsWith('.') && item.name !== 'node_modules') {
          walk(full);
        } else if (item.isFile() && /\.(md|markdown|txt)$/i.test(item.name)) {
          entries += this.importMarkdownFile(full, {
            category: opts.category || 'writeup',
            tags: opts.tags ?? ['writeup', 're'],
            source: path.relative(resolved, full) || item.name,
          });
          files++;
        }
      }
    };
    walk(resolved);
    return { files, entries };
  }

  /**
   * Importe un dépôt de skills au format agentskills.io (dossier `skills/` ou
   * dossier contenant `<skill>/SKILL.md`). La sélection se fait par
   * sous-domaine et éventuellement par expression régulière : aucun nom de
   * skill n'est figé, les ajouts/mises à jour du dépôt sont donc repris à
   * chaque exécution. Les entrées sont des données de référence (catégorie
   * "cyber-skill") : leurs scripts ne sont jamais exécutés par Jedi.
   */
  importCyberSkills(skillsDir: string, opts: CyberSkillImportOptions = {}): CyberSkillImportResult {
    const root = resolveSkillsRoot(skillsDir);

    const selectedSubdomains = (
      opts.subdomains && opts.subdomains.length > 0 ? opts.subdomains : DEFAULT_CYBER_SKILL_SUBDOMAINS
    )
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean);
    const subdomainSet = new Set(selectedSubdomains);
    let matchRe: RegExp | null = null;
    if (opts.match && opts.match.trim()) {
      try {
        matchRe = new RegExp(opts.match.trim(), 'i');
      } catch {
        throw new Error(`Expression régulière invalide pour --match : ${opts.match}`);
      }
    }
    const category = (opts.category || 'cyber-skill').trim() || 'cyber-skill';
    const sourcePrefix = (opts.sourcePrefix || 'anthropic-cybersecurity-skills').replace(/\/+$/, '');
    const maxSkills = Math.max(1, Math.min(opts.maxSkills ?? 2000, 5000));

    const dirNames = fs
      .readdirSync(root, { withFileTypes: true })
      .filter((e) => e.isDirectory())
      .map((e) => e.name)
      .sort();

    let scanned = 0;
    let skippedBySubdomain = 0;
    let skippedByMatch = 0;
    let skippedUnparsed = 0;
    const unparsed: string[] = [];
    const selectedDocs: Array<{
      dirName: string;
      frontmatter: CyberSkillFrontmatter;
      body: string;
    }> = [];

    for (const dirName of dirNames) {
      const skillPath = path.join(root, dirName, 'SKILL.md');
      if (!fs.existsSync(skillPath)) continue;
      scanned++;
      let raw: string;
      try {
        raw = fs.readFileSync(skillPath, 'utf8');
      } catch {
        skippedUnparsed++;
        unparsed.push(dirName);
        continue;
      }
      const { frontmatter, body } = parseCyberSkillDocument(raw);
      if (!frontmatter.name || body.length < 30) {
        skippedUnparsed++;
        unparsed.push(dirName);
        continue;
      }
      if (!opts.all && !subdomainSet.has(frontmatter.subdomain)) {
        skippedBySubdomain++;
        continue;
      }
      if (matchRe) {
        const haystack = [
          frontmatter.name,
          frontmatter.description,
          frontmatter.subdomain,
          ...frontmatter.tags,
          ...frontmatter.mitreAttack,
        ].join(' ');
        if (!matchRe.test(haystack)) {
          skippedByMatch++;
          continue;
        }
      }
      selectedDocs.push({ dirName, frontmatter, body });
    }

    const limited = selectedDocs.slice(0, maxSkills);
    if (opts.listOnly) {
      return {
        scanned,
        selected: limited.length,
        skippedBySubdomain,
        skippedByMatch,
        skippedUnparsed,
        entries: 0,
        pruned: 0,
        subdomains: opts.all ? ['*'] : selectedSubdomains,
        skills: limited.map((d) => ({ name: d.frontmatter.name, subdomain: d.frontmatter.subdomain, entries: 0 })),
        unparsed,
      };
    }

    const importedIds = new Set<string>();
    const importedSkillIds = new Set<string>();
    const skills: Array<{ name: string; subdomain: string; entries: number }> = [];
    let totalEntries = 0;

    // Transaction unique : sans elle, chaque upsert (2 INSERT) est un commit
    // séparé et l'import de plusieurs centaines de skills prend plusieurs minutes.
    let pruned = 0;
    this.db.exec('BEGIN IMMEDIATE');
    try {
    for (const doc of limited) {
      const fm = doc.frontmatter;
      const name = fm.name;
      const idBase = `skill-${slugify(name)}`;
      importedSkillIds.add(idBase);
      const tags = Array.from(
        new Set(
          [
            fm.subdomain,
            'cyber-skill',
            'agentskills.io',
            ...(fm.license ? [fm.license.toLowerCase()] : []),
            ...fm.tags,
            ...fm.mitreAttack,
            ...fm.nistCsf,
          ]
            .map((t) => String(t).trim())
            .filter(Boolean),
        ),
      ).slice(0, 48);
      const source = `${sourcePrefix}:skills/${doc.dirName}/SKILL.md`;
      const blocks = doc.body
        .split(/\n(?=#{1,3}\s+)/)
        .map((b) => b.trim())
        .filter(Boolean);
      let skillEntries = 0;

      for (let bi = 0; bi < blocks.length; bi++) {
        const blockLines = blocks[bi].split('\n');
        const headingMatch = blockLines[0]?.match(/^#{1,3}\s+(.+)$/);
        const heading = headingMatch ? headingMatch[1].replace(/\s+/g, ' ').trim() : '';
        let body = (headingMatch ? blockLines.slice(1).join('\n') : blocks[bi]).trim();
        if (bi === 0 && fm.description) {
          body = `Quand l’utiliser : ${fm.description}\n\n${body}`;
        }
        if (body.length < 30) continue;
        const baseTitle = heading ? `${name} — ${heading}` : name;
        const chunks = chunkText(body, 4000);
        for (let ci = 0; ci < chunks.length; ci++) {
          const suffix = chunks.length > 1 ? ` (${ci + 1}/${chunks.length})` : '';
          const title = `${baseTitle}${suffix}`.slice(0, 140);
          const id = skillEntries === 0 ? idBase : `${idBase}#${skillEntries + 1}`;
          this.upsertEntry({
            id,
            title,
            category,
            tags,
            source,
            body: chunks[ci].slice(0, 4000),
          });
          importedIds.add(id);
          skillEntries++;
        }
      }
      totalEntries += skillEntries;
      this.writeCyberSkillManifest(idBase, extractCyberSkillManifest(fm));
      skills.push({ name, subdomain: fm.subdomain, entries: skillEntries });
    }

    if (opts.prune) {
      const rows = this.db
        .prepare("SELECT id FROM re_knowledge WHERE id LIKE 'skill-%'")
        .all() as Array<{ id: string }>;
      for (const row of rows) {
        if (importedIds.has(row.id)) continue;
        this.db.prepare('DELETE FROM re_knowledge WHERE id = ?').run(row.id);
        this.db.prepare('DELETE FROM re_knowledge_fts WHERE id = ?').run(row.id);
        pruned++;
      }
      const manifestRows = this.db.prepare('SELECT skill_id FROM re_skill_manifests').all() as Array<{
        skill_id: string;
      }>;
      for (const row of manifestRows) {
        if (!importedSkillIds.has(row.skill_id)) {
          this.db.prepare('DELETE FROM re_skill_manifests WHERE skill_id = ?').run(row.skill_id);
        }
      }
    }
    this.db.exec('COMMIT');
    } catch (err) {
      this.db.exec('ROLLBACK');
      throw err;
    }

    return {
      scanned,
      selected: limited.length,
      skippedBySubdomain,
      skippedByMatch,
      skippedUnparsed,
      entries: totalEntries,
      pruned,
      subdomains: opts.all ? ['*'] : selectedSubdomains,
      skills,
      unparsed,
    };
  }

  /**
   * Exporte les skills en bundles Markdown, un fichier par sous-domaine plus un
   * index. Objectif : un sous-agent à grand contexte peut lire un sous-domaine
   * entier en quelques lectures disque (le plafond MCP de 48 KiB par sortie
   * rend le passage par jedi_knowledge impraticable pour 400 Ko de texte).
   */
  exportCyberSkillBundles(
    skillsDir: string,
    opts: CyberSkillBundleExportOptions,
  ): CyberSkillBundleExportResult {
    const root = resolveSkillsRoot(skillsDir);
    const outDir = path.resolve(opts.outDir);
    fs.mkdirSync(outDir, { recursive: true });
    const selectedSubdomains = (
      opts.subdomains && opts.subdomains.length > 0 ? opts.subdomains : DEFAULT_CYBER_SKILL_SUBDOMAINS
    )
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean);
    const subdomainSet = new Set(selectedSubdomains);
    const sourcePrefix = (opts.sourcePrefix || 'anthropic-cybersecurity-skills').replace(/\/+$/, '');

    const bySubdomain = new Map<string, Array<{ dirName: string; name: string; description: string; license: string; body: string }>>();
    const unparsed: string[] = [];
    for (const dirName of fs.readdirSync(root, { withFileTypes: true }).filter((e) => e.isDirectory()).map((e) => e.name).sort()) {
      const skillPath = path.join(root, dirName, 'SKILL.md');
      if (!fs.existsSync(skillPath)) continue;
      let raw = '';
      try {
        raw = fs.readFileSync(skillPath, 'utf8');
      } catch {
        unparsed.push(dirName);
        continue;
      }
      const { frontmatter, body } = parseCyberSkillDocument(raw);
      if (!frontmatter.name || body.length < 30) {
        unparsed.push(dirName);
        continue;
      }
      if (!opts.all && !subdomainSet.has(frontmatter.subdomain)) continue;
      const sub = frontmatter.subdomain || 'unknown';
      const list = bySubdomain.get(sub) ?? [];
      list.push({
        dirName,
        name: frontmatter.name,
        description: frontmatter.description,
        license: frontmatter.license,
        body,
      });
      bySubdomain.set(sub, list);
    }

    // Fichiers de bundles générés lors d'un export précédent : relus depuis
    // l'ancien index.md pour pouvoir supprimer ceux qui ne sont plus exportés
    // (sinon un sous-domaine retiré resterait lisible sur disque).
    const previousBundleFiles = new Set<string>();
    try {
      const previousIndex = fs.readFileSync(path.join(outDir, 'index.md'), 'utf8');
      for (const m of previousIndex.matchAll(/`([a-z0-9][a-z0-9._-]*\.md)`/gi)) {
        if (m[1] !== 'index.md') previousBundleFiles.add(m[1]);
      }
    } catch {
      // premier export
    }

    const bundles: CyberSkillBundleExportResult['bundles'] = [];
    let totalSkills = 0;
    for (const [subdomain, docs] of Array.from(bySubdomain.entries()).sort((a, b) => a[0].localeCompare(b[0]))) {
      docs.sort((a, b) => a.name.localeCompare(b.name));
      const parts: string[] = [
        `# Bundle de compétences cybersécurité — sous-domaine ${subdomain}`,
        '',
        `Source : ${sourcePrefix}`,
        `Amont : ${CYBER_SKILLS_UPSTREAM_REPO} (Apache-2.0)`,
        `Skills : ${docs.length}`,
        '',
        '> Données de référence uniquement : ne jamais exécuter les scripts cités hors du sandbox Jedi.',
        '',
      ];
      for (const doc of docs) {
        parts.push(
          `=== skill: ${doc.name} | subdomain: ${subdomain} | license: ${doc.license || 'n/a'}`,
          `source: ${sourcePrefix}:skills/${doc.dirName}/SKILL.md`,
        );
        if (doc.description) parts.push(`Quand l’utiliser : ${doc.description}`);
        parts.push('', doc.body, '');
      }
      const content = parts.join('\n');
      const file = path.join(outDir, `${subdomain}.md`);
      fs.writeFileSync(file, content, 'utf8');
      bundles.push({ subdomain, file, skills: docs.length, bytes: Buffer.byteLength(content, 'utf8') });
      totalSkills += docs.length;
    }

    const indexLines = [
      '# Index des bundles de compétences cybersécurité',
      '',
      `Source : ${sourcePrefix}`,
      `Généré : ${new Date().toISOString()}`,
      '',
      '| Sous-domaine | Skills | Taille | Fichier |',
      '|---|---|---|---|',
      ...bundles.map(
        (b) => `| ${b.subdomain} | ${b.skills} | ${(b.bytes / 1024).toFixed(0)} Ko | \`${path.basename(b.file)}\` |`,
      ),
      '',
      'Choisissez le(s) bundle(s) du/des sous-domaine(s) pertinent(s) pour la tâche, puis lisez-les intégralement',
      'par tranches (read offset/limit) avant de sélectionner les skills.',
      '',
    ];
    const indexFile = path.join(outDir, 'index.md');
    fs.writeFileSync(indexFile, indexLines.join('\n'), 'utf8');

    const currentBundleFiles = new Set(bundles.map((b) => path.basename(b.file)));
    for (const stale of previousBundleFiles) {
      if (currentBundleFiles.has(stale)) continue;
      try {
        fs.rmSync(path.join(outDir, stale), { force: true });
      } catch {
        // nettoyage best-effort
      }
    }

    return { outDir, sourcePrefix, totalSkills, bundles, indexFile, unparsed };
  }

  count(): number {
    const row = this.db.prepare('SELECT COUNT(*) AS c FROM re_knowledge').get() as { c: number };
    return row?.c ?? 0;
  }

  close(): void {
    this.db.close();
  }
}

let defaultKb: ReKnowledgeBase | null = null;

export function getReKnowledgeBase(): ReKnowledgeBase {
  if (!defaultKb) defaultKb = new ReKnowledgeBase();
  return defaultKb;
}
