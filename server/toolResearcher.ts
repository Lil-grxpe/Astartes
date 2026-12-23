import { GoogleGenAI, Type } from '@google/genai';
import type {
  BinaryInspectionSummary,
  SupportedLanguage,
  ToolRecommendation,
  ToolResearchReport,
  WebGroundingSource,
} from '../src/types/audit.ts';
import { generateStructuredWithProvider, getProvidersSnapshot } from './llmProvidersRouter.ts';

interface LlmToolPlanPayload {
  summary: string;
  recommendedTools: Array<{
    name: string;
    ecosystem: 'system' | 'npm' | 'pip';
    packageName: string;
    purpose: string;
  }>;
  suggestedCommands: Array<{
    cmd: string;
    args: string[];
    rationale: string;
  }>;
}

function buildDeterministicToolPlan(params: {
  language: SupportedLanguage;
  targetFunction: string;
  binaryInspection?: BinaryInspectionSummary;
}): ToolResearchReport {
  const targetFormat = params.binaryInspection
    ? `${params.binaryInspection.format} (${params.binaryInspection.arch})`
    : params.language.toUpperCase();

  if (params.language === 'binary' && params.binaryInspection) {
    const elfType = params.binaryInspection.elfType;
    const targetFile = 'target_binary.bin';

    if (elfType === 'ET_DYN' || elfType === 'ET_EXEC' || elfType === 'ET_REL') {
      return {
        targetFormat,
        summary: `Plan d'outillage Linux natif + pwn pour ${targetFormat} : inspection ELF, checksec/glibc, crash gdb + offset cyclique, gadgets ROP (ROPgadget/ropper), pwntools/z3, inspection noyau/heap et harnais C instrumenté (ASan/UBSan).`,
        usedWebSearch: false,
        providerId: 'local-engine',
        modelId: 'jedi-toolchain-matrix',
        sources: [],
        recommendedTools: [
          { name: 'readelf', ecosystem: 'system', packageName: 'readelf', purpose: 'Inspecter les en-têtes ELF, sections et symboles sans charger tout le binaire' },
          { name: 'gdb', ecosystem: 'system', packageName: 'gdb', purpose: 'Triage crash, registres, offset cyclique De Bruijn et débogage de la cible ELF' },
          { name: 'checksec', ecosystem: 'system', packageName: 'checksec', purpose: 'Vérifier PIE/NX/Canary/RELRO/FORTIFY et le profil d’exploitabilité' },
          { name: 'pwntools', ecosystem: 'pip', packageName: 'pwntools', purpose: 'Scripts d’exploitation ELF, cyclic(), ROP et interaction locale/processus' },
          { name: 'ROPgadget', ecosystem: 'pip', packageName: 'ROPgadget', purpose: 'Énumérer les gadgets ROP (pop rdi/rsi/rdx, syscall, leave;ret)' },
          { name: 'z3', ecosystem: 'pip', packageName: 'z3-solver', purpose: 'Résolution symbolique de contraintes d’entrée / padding exploit' },
          { name: 'strace', ecosystem: 'system', packageName: 'strace', purpose: 'Tracer les syscalls réels (seccomp, ORW, fichiers)' },
          { name: 'valgrind', ecosystem: 'system', packageName: 'valgrind', purpose: 'Détecter corruptions heap/mémoire hors gdb' },
          { name: 'qemu', ecosystem: 'system', packageName: 'qemu-aarch64', purpose: 'Émulation dynamique multi-architecture (ARM/MIPS/PPC/RISC-V/s390x)' },
          { name: 'ghidra', ecosystem: 'system', packageName: 'analyzeHeadless', purpose: 'Décompilation Headless avec cache projet et renommage de symboles' },
        ],
        suggestedCommands: [
          { cmd: 'file', args: ['-b', targetFile], rationale: 'Confirmer le format exact et l’architecture ABI' },
          { cmd: 'readelf', args: ['-h', targetFile], rationale: 'Lire l’en-tête ELF (point d’entrée, type ET_DYN/ET_EXEC)' },
          { cmd: 'checksec', args: [`--file=${targetFile}`], rationale: 'Déterminer PIE/NX/Canary/RELRO' },
          { cmd: 'nm', args: ['-D', '--defined-only', targetFile], rationale: 'Vérifier la présence du symbole cible exporté' },
          { cmd: 'ROPgadget', args: ['--binary', targetFile, '--only', 'pop|ret'], rationale: 'Lister les gadgets ROP de base pour la chaîne d’exploitation' },
          { cmd: 'gdb', args: ['-q', '-batch', '-ex', 'run', '-ex', 'info registers', '-ex', 'bt', targetFile], rationale: 'Capturer le crash, le contrôle de RIP et la pile' },
        ],
      };
    }

    if (elfType === 'PE_EXE' || elfType === 'PE_DLL') {
      return {
        targetFormat,
        summary: `Plan d'outillage pour binaire Windows PE (${params.binaryInspection.arch}) : inspection des tables d'imports (IAT), sections PE et chaînes ciblées.`,
        usedWebSearch: false,
        providerId: 'local-engine',
        modelId: 'jedi-toolchain-matrix',
        sources: [],
        recommendedTools: [
          { name: 'objdump', ecosystem: 'system', packageName: 'objdump', purpose: 'Inspecter les en-têtes PE, sections et DLL importées' },
          { name: 'file', ecosystem: 'system', packageName: 'file', purpose: 'Identifier le sous-système Windows PE32/PE32+' },
          { name: 'strings', ecosystem: 'system', packageName: 'strings', purpose: 'Extraire un échantillon borné de constantes ASCII/UTF-8' },
        ],
        suggestedCommands: [
          { cmd: 'file', args: ['-b', targetFile], rationale: 'Identifier la signature PE exacte' },
          { cmd: 'objdump', args: ['-h', targetFile], rationale: 'Inspecter les sections PE (.text, .rdata, .idata)' },
        ],
      };
    }

    if (elfType === 'WASM') {
      return {
        targetFormat,
        summary: `Module WebAssembly détecté : validation d'en-tête et exécution directe dans le moteur V8 WebAssembly de Node.js en sandbox isolé.`,
        usedWebSearch: false,
        providerId: 'local-engine',
        modelId: 'jedi-toolchain-matrix',
        sources: [],
        recommendedTools: [
          { name: 'node', ecosystem: 'system', packageName: 'node', purpose: 'Instancier WebAssembly.Module et tester les exports en isolation' },
          { name: 'file', ecosystem: 'system', packageName: 'file', purpose: 'Vérifier la version binaire WASM' },
        ],
        suggestedCommands: [
          { cmd: 'file', args: ['-b', targetFile], rationale: 'Vérifier la signature WebAssembly' },
          { cmd: 'sha256sum', args: [targetFile], rationale: 'Confirmer l’intégrité du binaire monté en lecture seule' },
        ],
      };
    }

    return {
      targetFormat,
      summary: `Artefact binaire générique (${targetFormat}) : diagnostic non-destructif par empreinte, signature magique et chaînes d'en-tête en sandbox fermé.`,
      usedWebSearch: false,
      providerId: 'local-engine',
      modelId: 'jedi-toolchain-matrix',
      sources: [],
      recommendedTools: [
        { name: 'file', ecosystem: 'system', packageName: 'file', purpose: 'Identifier le format binaire exact' },
        { name: 'sha256sum', ecosystem: 'system', packageName: 'sha256sum', purpose: 'Calculer l’empreinte immuable de l’artefact monté' },
        { name: 'strings', ecosystem: 'system', packageName: 'strings', purpose: 'Inspecter un échantillon borné des métadonnées lisibles' },
      ],
      suggestedCommands: [
        { cmd: 'file', args: ['-b', targetFile], rationale: 'Identifier le type de binaire' },
        { cmd: 'stat', args: ['-c', '%n %s bytes mode=%a', targetFile], rationale: 'Vérifier la taille complète et les droits 0444' },
      ],
    };
  }

  if (params.language === 'python') {
    return {
      targetFormat,
      summary: `Chaîne de test Python isolée : validation AST, unittest + sys.settrace et fuzzer greybox Python avec shrinking.`,
      usedWebSearch: false,
      providerId: 'local-engine',
      modelId: 'jedi-toolchain-matrix',
      sources: [],
      recommendedTools: [
        { name: 'python3', ecosystem: 'system', packageName: 'python3', purpose: 'Runtime Python, compilation AST (py_compile) et unittest isolé' },
      ],
      suggestedCommands: [
        { cmd: 'python3', args: ['-m', 'py_compile', 'target_module.py'], rationale: 'Vérifier la compilation bytecode sans exécuter le module' },
      ],
    };
  }

  if (params.language === 'c') {
    return {
      targetFormat,
      summary: `Chaîne de test C Linux : gcc avec AddressSanitizer, UndefinedBehaviorSanitizer et couverture de lignes gcov.`,
      usedWebSearch: false,
      providerId: 'local-engine',
      modelId: 'jedi-toolchain-matrix',
      sources: [],
      recommendedTools: [
        { name: 'gcc', ecosystem: 'system', packageName: 'gcc', purpose: 'Compilateur C avec -fsanitize=address,undefined' },
        { name: 'gcov', ecosystem: 'system', packageName: 'gcov', purpose: 'Collecte de couverture ligne par ligne sur target.c' },
      ],
      suggestedCommands: [
        { cmd: 'gcc', args: ['-fsyntax-only', '-Wall', '-Wextra', 'target.c'], rationale: 'Contrôle syntaxique et warnings statiques avant harnais' },
      ],
    };
  }

  return {
    targetFormat,
    summary: `Chaîne de test Node/TypeScript : runner natif node:test, couverture V8 Inspector précise et fuzzer greybox.`,
    usedWebSearch: false,
    providerId: 'local-engine',
    modelId: 'jedi-toolchain-matrix',
    sources: [],
    recommendedTools: [
      { name: 'node', ecosystem: 'system', packageName: 'node', purpose: 'Exécution isolée node:test + V8 Profiler.startPreciseCoverage' },
    ],
    suggestedCommands: [
      { cmd: 'node', args: ['--version'], rationale: 'Vérifier la version du runtime V8 dans le sandbox' },
    ],
  };
}

function parseJsonLoose<T>(raw: string): T | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;
  const fenced = trimmed.match(/```(?:json)?\s*([\s\S]*?)```/i);
  const candidate = fenced?.[1]?.trim() || trimmed;
  const firstBrace = candidate.indexOf('{');
  const lastBrace = candidate.lastIndexOf('}');
  const slice = firstBrace !== -1 && lastBrace > firstBrace ? candidate.slice(firstBrace, lastBrace + 1) : candidate;
  try {
    return JSON.parse(slice) as T;
  } catch {
    return null;
  }
}

function sanitizeRecommendedTools(raw: unknown): ToolRecommendation[] {
  if (!Array.isArray(raw)) return [];
  const clean: ToolRecommendation[] = [];
  for (const item of raw.slice(0, 6)) {
    if (!item || typeof item !== 'object') continue;
    const obj = item as Record<string, unknown>;
    const ecosystem = obj.ecosystem === 'npm' || obj.ecosystem === 'pip' || obj.ecosystem === 'system' ? obj.ecosystem : 'system';
    const packageName = String(obj.packageName || obj.name || '').trim();
    const name = String(obj.name || packageName).trim();
    const purpose = String(obj.purpose || 'Outil de test / diagnostic').trim();
    if (!packageName || !/^[a-zA-Z0-9._@/-]{1,80}$/.test(packageName)) continue;
    clean.push({ name, ecosystem, packageName, purpose });
  }
  return clean;
}

function sanitizeSuggestedCommands(raw: unknown): Array<{ cmd: string; args: string[]; rationale: string }> {
  if (!Array.isArray(raw)) return [];
  const clean: Array<{ cmd: string; args: string[]; rationale: string }> = [];
  for (const item of raw.slice(0, 4)) {
    if (!item || typeof item !== 'object') continue;
    const obj = item as Record<string, unknown>;
    const cmd = String(obj.cmd || '').trim();
    const args = Array.isArray(obj.args) ? obj.args.map((a) => String(a)).slice(0, 8) : [];
    const rationale = String(obj.rationale || 'Commande de diagnostic confinée').trim();
    if (!cmd || !/^[a-zA-Z0-9._-]{1,40}$/.test(cmd)) continue;
    clean.push({ cmd, args, rationale });
  }
  return clean;
}

/**
 * Recherche web sourcée (Google Search Grounding via Gemini, ou routeur LLM configuré)
 * pour identifier les meilleurs outils de test/diagnostic selon le format exact de l'artefact.
 */
export async function researchToolsForTarget(params: {
  providerId: string;
  modelId: string;
  language: SupportedLanguage;
  targetFunction: string;
  suspicionNotes?: string;
  binaryInspection?: BinaryInspectionSummary;
  offlineOnly?: boolean;
}): Promise<ToolResearchReport> {
  const fallback = buildDeterministicToolPlan({
    language: params.language,
    targetFunction: params.targetFunction,
    binaryInspection: params.binaryInspection,
  });

  if (params.offlineOnly) {
    return fallback;
  }

  const snapshot = getProvidersSnapshot();
  const provider = snapshot.providers.find((p) => p.id === params.providerId);
  const geminiKey = process.env.GEMINI_API_KEY;
  const geminiReady = Boolean(geminiKey && geminiKey !== 'MY_GEMINI_API_KEY');

  const targetDescriptor = params.binaryInspection
    ? `Format: ${params.binaryInspection.format}, Arch: ${params.binaryInspection.arch}, Type: ${params.binaryInspection.elfType}, Signature: ${params.binaryInspection.fileSignature || 'N/A'}, Taille: ${params.binaryInspection.fileSizeBytes} octets, Symbole cible: ${params.targetFunction}`
    : `Langage: ${params.language}, Fonction cible: ${params.targetFunction}`;

  const targetFileHint =
    params.language === 'binary'
      ? 'target_binary.bin'
      : params.language === 'python'
        ? 'target_module.py'
        : params.language === 'c'
          ? 'target.c'
          : params.language === 'typescript'
            ? 'target.ts'
            : 'target.mjs';

  const researchPrompt = `Tu es le sous-agent "tool-researcher" d'une plateforme Linux de test de robustesse logicielle.
Effectue une recherche web ciblée pour déterminer les meilleurs outils légitimes de test, couverture, fuzzing et inspection ABI/statique sous Linux pour la cible suivante :
${targetDescriptor}
Suspicion utilisateur : ${params.suspicionNotes || 'Vérification générale de robustesse et cas limites'}
Fichier monté en lecture seule dans le sandbox : ${targetFileHint}

CONTRAINTES STRICTES :
- Propose uniquement des outils légitimes de QA / test unitaire / fuzzing / inspection (jamais d'outils d'attaque ou de désobfuscation).
- Les commandes suggérées doivent utiliser des outils Linux standards (file, readelf, eu-readelf, objdump, nm, strings, ldd, gdb, strace, ltrace, valgrind, gcc, gcov, node, python3, sha256sum, stat) ou des paquets npm/pip installables en sandbox isolé.
- Réponds en JSON valide avec EXACTEMENT les clés :
{
  "summary": "résumé court en français (2 phrases max)",
  "recommendedTools": [
    { "name": "nom", "ecosystem": "system|npm|pip", "packageName": "nom-paquet", "purpose": "rôle précis" }
  ],
  "suggestedCommands": [
    { "cmd": "readelf", "args": ["-h", "${targetFileHint}"], "rationale": "pourquoi lancer cette commande" }
  ]
}`;

  // 1. Si Gemini est configuré (et sélectionné ou disponible pour Google Search Grounding), utiliser Google Search Grounding réel
  if (geminiReady && (params.providerId === 'google' || !provider?.configured)) {
    try {
      const ai = new GoogleGenAI({
        apiKey: geminiKey,
        httpOptions: { headers: { 'User-Agent': 'aistudio-build' } },
      });
      const searchModel = params.providerId === 'google' ? params.modelId : 'gemini-4-hydrogen';
      const response = await ai.models.generateContent({
        model: searchModel,
        contents: researchPrompt,
        config: {
          tools: [{ googleSearch: {} }],
        },
      });

      const chunks = response.candidates?.[0]?.groundingMetadata?.groundingChunks ?? [];
      const sources: WebGroundingSource[] = [];
      const seenUris = new Set<string>();
      for (const ch of chunks) {
        const uri = ch?.web?.uri;
        const title = ch?.web?.title || uri;
        if (uri && !seenUris.has(uri)) {
          seenUris.add(uri);
          sources.push({ title: String(title), uri: String(uri) });
        }
      }

      const parsed = parseJsonLoose<LlmToolPlanPayload>(response.text ?? '');
      const tools = sanitizeRecommendedTools(parsed?.recommendedTools);
      const cmds = sanitizeSuggestedCommands(parsed?.suggestedCommands);

      return {
        targetFormat: fallback.targetFormat,
        summary: parsed?.summary?.trim() || response.text?.trim().slice(0, 320) || fallback.summary,
        usedWebSearch: true,
        providerId: 'google',
        modelId: searchModel,
        sources: sources.slice(0, 6),
        recommendedTools: tools.length > 0 ? tools : fallback.recommendedTools,
        suggestedCommands: cmds.length > 0 ? cmds : fallback.suggestedCommands,
      };
    } catch {
      // Fall through to configured provider or local matrix
    }
  }

  // 2. Sinon si un autre fournisseur OpenCode est configuré, utiliser son routeur structuré
  if (provider?.configured) {
    try {
      const parsed = await generateStructuredWithProvider<LlmToolPlanPayload>({
        providerId: params.providerId,
        modelId: params.modelId,
        prompt: researchPrompt,
        googleResponseSchema: {
          type: Type.OBJECT,
          properties: {
            summary: { type: Type.STRING },
            recommendedTools: {
              type: Type.ARRAY,
              items: {
                type: Type.OBJECT,
                properties: {
                  name: { type: Type.STRING },
                  ecosystem: { type: Type.STRING },
                  packageName: { type: Type.STRING },
                  purpose: { type: Type.STRING },
                },
                required: ['name', 'ecosystem', 'packageName', 'purpose'],
              },
            },
            suggestedCommands: {
              type: Type.ARRAY,
              items: {
                type: Type.OBJECT,
                properties: {
                  cmd: { type: Type.STRING },
                  args: { type: Type.ARRAY, items: { type: Type.STRING } },
                  rationale: { type: Type.STRING },
                },
                required: ['cmd', 'args', 'rationale'],
              },
            },
          },
          required: ['summary', 'recommendedTools', 'suggestedCommands'],
        },
      });

      const tools = sanitizeRecommendedTools(parsed.recommendedTools);
      const cmds = sanitizeSuggestedCommands(parsed.suggestedCommands);
      return {
        targetFormat: fallback.targetFormat,
        summary: parsed.summary || fallback.summary,
        usedWebSearch: false,
        providerId: params.providerId,
        modelId: params.modelId,
        sources: [],
        recommendedTools: tools.length > 0 ? tools : fallback.recommendedTools,
        suggestedCommands: cmds.length > 0 ? cmds : fallback.suggestedCommands,
      };
    } catch {
      return fallback;
    }
  }

  return fallback;
}
