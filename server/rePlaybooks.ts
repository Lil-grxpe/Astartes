export type ReMissionId =
  | 'triage'
  | 'protections'
  | 'decompile'
  | 'xrefs'
  | 'patch_diff'
  | 'harness_fuzz'
  | 'differential'
  | 'exploit_poc'
  | 'report';

export const PLAYBOOKS_VERSION = '2.0.0';

export const PLAYBOOKS_CHANGELOG: Array<{ version: string; date: string; reason: string }> = [
  {
    version: '2.0.0',
    date: '2026-12-23',
    reason:
      'Intégration de la méthode de triage A/B/C (Confiance-d’abord par lots de 5, Bruit-d’abord, Impact-d’abord), blocage séquentiel du RAG pendant la passe A étape 1, scan indépendant anti-angles-morts, registre FP/FN et clôture unifiée « cible saine ». Aucune anonymisation de noms en audit réel.',
  },
  {
    version: '1.0.0',
    date: '2026-01-01',
    reason: 'Version initiale des 9 guides procéduraux de rétro-ingénierie et d’audit.',
  },
];

export interface RePlaybook {
  id: ReMissionId;
  version: string;
  title: string;
  triggers: RegExp;
  tools: string[];
  steps: string[];
  proofCriteria: string;
  stopRule: string;
  pivotRule?: string;
}

export const RE_PLAYBOOKS: RePlaybook[] = [
  {
    id: 'triage',
    version: PLAYBOOKS_VERSION,
    title: 'Triage structuré A/B/C et protections initiales',
    triggers: /\b(triage|elf|pe|mach-?o|binaire|binary|checksec|seccomp|glibc|pie|canary|relro)\b/i,
    tools: ['jedi_triage_session', 'triage_binary', 'inspect_target', 'inspect_protection_surface'],
    steps: [
      'Ouvrir une session jedi_triage_session(start) en méthode A (Confiance-d’abord par défaut), B (Bruit-d’abord si opaque) ou C (Impact-d’abord si fonction critique connue).',
      'Passe A étape 1 : cartographier la frontière de confiance (sans RAG ni registre FP/FN) et constituer un lot de 5 points d’entrée non fiables maximum, chacun avec au moins un indicateur de confiance.',
      'Identifier format/arch/protections (PIE, NX, canary, RELRO, seccomp) et imports risqués ; conserver les vrais noms de fonctions en audit réel.',
      'Valider la sortie de passe via jedi_triage_session(advance) pour débloquer le RAG en lecture seule et lancer en parallèle l’analyse fonctionnelle et l’analyse d’entrée sur le lot courant.',
    ],
    proofCriteria: 'Indicateurs de protection, architecture et liste du lot d’entrées avec indicateur de confiance réel.',
    stopRule: 'Une cible n’est jamais déclarée « saine » sur la seule passe A : exiger couverture multi-zones, scan indépendant (sast_scan) et 2–3 points sensibles pour relecture humaine.',
    pivotRule: 'Si la passe A reste floue ou dépasse le budget temps sans lot clair → basculer vers B ou C sur la même cible avant d’abandonner.',
  },
  {
    id: 'protections',
    version: PLAYBOOKS_VERSION,
    title: 'Protections / packers (lecture seule)',
    triggers: /\b(pack|upx|vmprotect|themida|denuvo|drm|licen[cs]e|anti[- ]?debug|obfusc|entrop)/i,
    tools: ['inspect_protection_surface'],
    steps: [
      'Vérifier entropie, packer, anti-debug et indicateurs de crypto faible.',
      'Évaluer auditFeasibility (direct | needs_unpacking | heavy_vm_external_dump).',
    ],
    proofCriteria: 'Rapport statique lecture seule avec indicateurs exacts.',
    stopRule: 'Méthode 6 volontairement légère : refuser tout bypass DRM, crack ou keygen.',
    pivotRule: 'Si le binaire est trop opaque pour la méthode A → basculer en méthode B (Bruit-d’abord).',
  },
  {
    id: 'decompile',
    version: PLAYBOOKS_VERSION,
    title: 'Décompilation ciblée (anti context-rot)',
    triggers: /\b(ghidra|décompil|decompil|pseudo[- ]?c|renomm|rename|fonction|symbole)\b/i,
    tools: ['analyze_ghidra', 'inspect_target'],
    steps: [
      'Décompiler uniquement les fonctions cibles (pas tout le binaire).',
      'Relever stackFrame, calledFunctions, callers et chaînes référencées.',
      'Conserver des noms lisibles et fidèles au métier (pas d’anonymisation pendant un audit réel ; rotation réservée aux évaluations).',
    ],
    proofCriteria: 'Pseudo-C + offsets de pile + callers/callees de la fonction cible.',
    stopRule: 'Si analyzeHeadless absent : fallback objdump/lifter heuristique et annoncer la limite.',
  },
  {
    id: 'xrefs',
    version: PLAYBOOKS_VERSION,
    title: 'Surface d’attaque par xrefs source→sink',
    triggers: /\b(xref|surface|sink|source|memcpy|strcpy|sprintf|system|alloca|reachab|taint|appel)\b/i,
    tools: ['analyze_xref_surface', 'query_atlas_graph', 'jedi_triage_session'],
    steps: [
      'Tracer les chemins depuis read/recv/fread/fgets/main/parse_* vers les sinks mémoire/exec par lots de 5 points d’entrée.',
      'Lancer aussi le scan indépendant jedi_triage_session(sast_scan) comme filet anti-angles-morts.',
      'Classer les cibles prioritaires et consulter search_re_knowledge uniquement APRÈS la cartographie de confiance (passe A étape 1).',
    ],
    proofCriteria: 'Au moins un chemin concret source→sink (liste de fonctions + distance).',
    stopRule: 'Max depth 6 ; rappeler que les appels indirects peuvent manquer sans exécution dynamique.',
    pivotRule: 'Toute trouvaille en branche Entrée qui ressemble à un contournement d’authentification doit être recoupée avec l’hypothèse de Confiance avant clôture.',
  },
  {
    id: 'patch_diff',
    version: PLAYBOOKS_VERSION,
    title: 'Patch diffing / diff versions majeures',
    triggers: /\b(diff|patch|v1|v2|version|régress|regress|cve|bindiff|diaphora|changement)\b/i,
    tools: ['diff_binaries', 'lookup_cve_advisories'],
    steps: [
      'Comparer v1 vs v2 (Ghidra SHA-256 ou objdump normalisé).',
      'Prioriser les fonctions ajoutées/modifiées avec nouveaux appels sensibles.',
      'Auditer les topAuditTargets pour repérer oublis de bornes ou code neuf non audité.',
    ],
    proofCriteria: 'Diff unifié + nouveaux appels sensibles identifiés sur la fonction cible.',
    stopRule: 'Ne jamais conclure à une faille uniquement sur un diff sans PoC reproduit.',
  },
  {
    id: 'harness_fuzz',
    version: PLAYBOOKS_VERSION,
    title: 'Harness & fuzzing guidé par couverture',
    triggers: /\b(fuzz|afl|libfuzzer|harness|corpus|parse|parser|crash|asan|ubsan|couverture|coverage)\b/i,
    tools: ['run_coverage_fuzz', 'symbolic_seed_helper', 'search_re_knowledge'],
    steps: [
      'Détecter afl-fuzz/libFuzzer (action=detect) et générer un harness ciblé si source dispo.',
      'Lancer une campagne bornée (AFL++ instrumenté/-Q ou libFuzzer) avec dictionnaire.',
      'Si une condition simple bloque le fuzzer (magic/checksum), utiliser symbolic_seed_helper (léger).',
    ],
    proofCriteria: 'Artefact de crash/hang reproductible (hex/preview + stats couverture).',
    stopRule: 'Si AFL++/libFuzzer absents sur l’hôte : basculer sur fuzz-bin/sandbox et signaler la limite.',
  },
  {
    id: 'differential',
    version: PLAYBOOKS_VERSION,
    title: 'Test différentiel entre deux implémentations',
    triggers: /\b(diff[ée]rentiel|differential|deux impl|pdf|zip|codec|protocole|format|parser a|parser b)\b/i,
    tools: ['run_differential_test'],
    steps: [
      'Exécuter impl A et impl B sur le même corpus et mutations déterministes.',
      'Prioriser crash_asymmetry (critique), sanitizer_asymmetry et timeout_asymmetry.',
    ],
    proofCriteria: 'Entrée minimisée reproduisant la divergence A vs B avec exit/signal/stderr.',
    stopRule: 'Ne pas déclarer une simple output_divergence comme vulnérabilité sans impact sécurité.',
  },
  {
    id: 'exploit_poc',
    version: PLAYBOOKS_VERSION,
    title: 'Exploitation & PoC vérifié (anti-faux-positif)',
    triggers: /\b(poc|exploit|rop|heap|tcache|uaf|overflow|segfault|rip|offset|gdb|pwntools|format string|shell)\b/i,
    tools: ['find_crash_offset', 'list_gadgets', 'inspect_heap', 'run_binary', 'run_pwntools_script'],
    steps: [
      'Rejouer le crash sous gdb (offset De Bruijn, registres, faultType).',
      'Vérifier exploitabilité (contrôle RIP, gadgets, glibc/tcache/safe-linking).',
      'Exécuter le PoC minimal en sandbox et capturer la sortie réelle.',
    ],
    proofCriteria: 'Exécution réelle confirmée (signal/offset/sortie PoC) avant tout save_bug_report.',
    stopRule: 'Interdit d’appeler save_bug_report sans pocVerified=true, pocCommand et pocOutput réels.',
  },
  {
    id: 'report',
    version: PLAYBOOKS_VERSION,
    title: 'Rapport Verdict et clôture « cible saine »',
    triggers: /\b(rapport|report|verdict|résumé|resume|sarif|junit|export|cl[ôo]tur|saine|clean)\b/i,
    tools: ['save_bug_report', 'jedi_triage_session'],
    steps: [
      'Si faille prouvée : enregistrer uniquement les bugs liés à une preuve exécutée, avec méthode (A/B/C) et note RAG 1 ligne (inchangé / révisé).',
      'Consigner tout faux positif ou faux négatif découvert via jedi_triage_session(record_fp_fn).',
      'Si rien n’est trouvé : ne clôturer « cible saine » via jedi_triage_session(close_clean) qu’après couverture multi-zones, sast_scan exécuté et liste de 2–3 points sensibles pour relecture humaine.',
    ],
    proofCriteria: 'Dossier sauvegardé avec PoC vérifié ou fiche formelle de clôture « cible saine ».',
    stopRule: 'Format chat strict : 4–6 lignes max, zéro blabla.',
  },
];

export function selectRePlaybooks(query: string, maxCount = 3): RePlaybook[] {
  const q = query || '';
  const matched = RE_PLAYBOOKS.filter((p) => p.triggers.test(q));
  const selected = matched.slice(0, maxCount);
  if (selected.length === 0) {
    return [RE_PLAYBOOKS[0], RE_PLAYBOOKS[3], RE_PLAYBOOKS[5]].slice(0, maxCount);
  }
  return selected;
}

export function formatPlaybooksForPrompt(playbooks: RePlaybook[]): string {
  if (playbooks.length === 0) return '';
  const blocks = playbooks.map(
    (p) =>
      `[${p.id} v${p.version}] ${p.title} | outils: ${p.tools.join(', ')}\n` +
      `  étapes: ${p.steps.join(' → ')}\n` +
      `  preuve: ${p.proofCriteria}\n` +
      `  arrêt: ${p.stopRule}` +
      (p.pivotRule ? `\n  bascule: ${p.pivotRule}` : ''),
  );
  return `PLAYBOOKS RE ACTIFS (v${PLAYBOOKS_VERSION} — procédures uniquement, jamais de réponses pré-écrites) :\n${blocks.join('\n')}`;
}

export interface CompactToolDescriptor {
  name: string;
  description?: string;
  parameters?: {
    properties?: Record<string, unknown>;
    required?: string[];
  };
}

/**
 * Formats tool descriptions and compact argument schemas so non-Google providers
 * (OpenAI, Anthropic, DeepSeek, Mistral, Ollama...) see actual tool semantics and
 * required parameters instead of bare tool names.
 */
function renderCompactType(schema: unknown, depth = 0): string {
  const raw = schema as
    | { type?: unknown; items?: unknown; properties?: Record<string, unknown>; required?: string[]; enum?: unknown[] }
    | undefined;
  if (!raw) return 'any';
  const kind = String(raw.type ?? '').toUpperCase();
  if (kind === 'ARRAY') return `array<${renderCompactType(raw.items, depth + 1)}>`;
  if (kind === 'OBJECT' && depth < 2 && raw.properties) {
    const required = new Set(raw.required ?? []);
    const fields = Object.entries(raw.properties)
      .slice(0, 8)
      .map(
        ([key, value]) =>
          `${key}${required.has(key) ? '' : '?'}: ${renderCompactType(value, depth + 1)}`,
      )
      .join(', ');
    return `{${fields}}`;
  }
  if (Array.isArray(raw.enum) && raw.enum.length > 0) {
    return raw.enum.map((value) => String(value)).join('|');
  }
  return kind ? kind.toLowerCase() : 'any';
}

export function formatCompactToolSchemas(
  tools: CompactToolDescriptor[],
  mcpServers: Array<{ name: string; tools?: Array<{ name: string; description?: string }> }> = [],
): string {
  const lines = tools.map((t) => {
    const desc = (t.description || '').replace(/\s+/g, ' ').trim().slice(0, 140);
    const entries = t.parameters?.properties
      ? Object.entries(t.parameters.properties).slice(0, 10)
      : [];
    const req = new Set(t.parameters?.required ?? []);
    const argsStr = entries
      .map(([key, value]) => `${key}${req.has(key) ? '*' : ''}: ${renderCompactType(value)}`)
      .join(', ');
    return `- ${t.name}(${argsStr}): ${desc}`;
  });
  if (mcpServers.length > 0) {
    const mcpLines: string[] = [];
    for (const s of mcpServers) {
      const toolList = (s.tools ?? [])
        .slice(0, 8)
        .map((mt) => `${mt.name}${mt.description ? ` (${mt.description.replace(/\s+/g, ' ').slice(0, 60)})` : ''}`)
        .join(', ');
      mcpLines.push(`- MCP ${s.name}: ${toolList || '(aucun outil découvert)'}`);
    }
    return `${lines.join('\n')}\nSERVEURS MCP (via call_mcp_tool):\n${mcpLines.join('\n')}`;
  }
  return lines.join('\n');
}
