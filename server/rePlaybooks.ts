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

export interface RePlaybook {
  id: ReMissionId;
  title: string;
  triggers: RegExp;
  tools: string[];
  steps: string[];
  proofCriteria: string;
  stopRule: string;
}

export const RE_PLAYBOOKS: RePlaybook[] = [
  {
    id: 'triage',
    title: 'Triage binaire initial',
    triggers: /\b(triage|elf|pe|mach-?o|binaire|binary|checksec|seccomp|glibc|pie|canary|relro)\b/i,
    tools: ['triage_binary', 'inspect_target', 'inspect_protection_surface'],
    steps: [
      'Identifier format/arch/protections (PIE, NX, canary, RELRO, seccomp).',
      'Repérer version glibc/tcache/safe-linking et imports risqués.',
      'Choisir la mission suivante (protections, xrefs, diff ou fuzz).',
    ],
    proofCriteria: 'Protection flags, arch et imports risqués lus depuis le binaire.',
    stopRule: 'Si binaire étranger sans QEMU ou Mach-O sous Linux : signaler la limite et rester en statique.',
  },
  {
    id: 'protections',
    title: 'Protections / packers (lecture seule)',
    triggers: /\b(pack|upx|vmprotect|themida|denuvo|drm|licen[cs]e|anti[- ]?debug|obfusc|entrop)/i,
    tools: ['inspect_protection_surface'],
    steps: [
      'Vérifier entropie, packer, anti-debug et indicateurs de crypto faible.',
      'Évaluer auditFeasibility (direct | needs_unpacking | heavy_vm_external_dump).',
    ],
    proofCriteria: 'Rapport statique lecture seule avec indicateurs exacts.',
    stopRule: 'Méthode 6 volontairement légère : refuser tout bypass DRM, crack ou keygen.',
  },
  {
    id: 'decompile',
    title: 'Décompilation ciblée (anti context-rot)',
    triggers: /\b(ghidra|décompil|decompil|pseudo[- ]?c|renomm|rename|fonction|symbole)\b/i,
    tools: ['analyze_ghidra', 'inspect_target'],
    steps: [
      'Décompiler uniquement les fonctions cibles (pas tout le binaire).',
      'Relever stackFrame, calledFunctions, callers et chaînes référencées.',
      'Renommer les symboles utiles via renameSpec pour stabiliser la suite.',
    ],
    proofCriteria: 'Pseudo-C + offsets de pile + callers/callees de la fonction cible.',
    stopRule: 'Si analyzeHeadless absent : fallback objdump/lifter heuristique et annoncer la limite.',
  },
  {
    id: 'xrefs',
    title: 'Surface d’attaque par xrefs source→sink',
    triggers: /\b(xref|surface|sink|source|memcpy|strcpy|sprintf|system|alloca|reachab|taint|appel)\b/i,
    tools: ['analyze_xref_surface', 'query_atlas_graph'],
    steps: [
      'Tracer les chemins depuis read/recv/fread/fgets/main/parse_* vers les sinks mémoire/exec.',
      'Classer les topFuzzTargets par score de risque et distance.',
      'Injecter les techniques associées via search_re_knowledge si nécessaire.',
    ],
    proofCriteria: 'Au moins un chemin concret source→sink (liste de fonctions + distance).',
    stopRule: 'Max depth 6 ; rappeler que les appels indirects peuvent manquer sans exécution dynamique.',
  },
  {
    id: 'patch_diff',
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
    title: 'Rapport Verdict concis',
    triggers: /\b(rapport|report|verdict|résumé|resume|sarif|junit|export)\b/i,
    tools: ['save_bug_report'],
    steps: [
      'Enregistrer uniquement les bugs prouvés par PoC exécuté.',
      'Inclure cause racine, entrée minimale, comportement observé/attendu, patch proposé et limites.',
    ],
    proofCriteria: 'Dossier sauvegardé avec PoC vérifié et limites honnêtes.',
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
      `[${p.id}] ${p.title} | outils: ${p.tools.join(', ')}\n` +
      `  étapes: ${p.steps.join(' → ')}\n` +
      `  preuve: ${p.proofCriteria}\n` +
      `  arrêt: ${p.stopRule}`,
  );
  return `PLAYBOOKS RE ACTIFS :\n${blocks.join('\n')}`;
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
