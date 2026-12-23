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

  search(params: { query: string; tags?: string[]; category?: string; limit?: number }): ReKnowledgeHit[] {
    const limit = Math.max(1, Math.min(params.limit ?? 4, 12));
    const q = [params.query || '', ...(params.tags ?? [])].join(' ');
    const ftsQuery = sanitizeFtsQuery(q);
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
          ? this.db.prepare(sql).all(ftsQuery, params.category, limit)
          : this.db.prepare(sql).all(ftsQuery, limit)
      ) as typeof rows;
    }

    if (rows.length === 0 && !ftsQuery) {
      const rawRows = (
        params.category
          ? this.db
              .prepare('SELECT id, title, category, tags_json, source, body, created_at FROM re_knowledge WHERE category = ? ORDER BY created_at DESC LIMIT ?')
              .all(params.category, limit)
          : this.db
              .prepare('SELECT id, title, category, tags_json, source, body, created_at FROM re_knowledge ORDER BY created_at DESC LIMIT ?')
              .all(limit)
      ) as Array<{ id: string; title: string; category: string; tags_json: string; source: string; body: string; created_at: string }>;
      rows = rawRows.map((r) => ({ ...r, snippet: r.body.slice(0, 220), score: 0 }));
    }

    return rows.map((r) => {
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
