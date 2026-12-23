import type {
  ArchitectureContext,
  AuditLimitation,
  BinaryInspectionSummary,
  CveScanMeta,
  ExecutedTestResult,
  SandboxExecutionOptions,
  SandboxIsolationMeta,
  SupportedLanguage,
  WebProbeReport,
} from '../src/types/audit.ts';
import { detectNonNativeSourceLanguage } from '../src/utils/auditLogic.ts';
import { isSandboxNetworkIsolationEnabled } from './sandboxNetworkPolicy.ts';

const HEAVY_PACKERS = ['vmprotect', 'themida', 'enigma', 'obsidium', 'securom', 'denuvo'];

export interface LimitationsCollectorInput {
  language: SupportedLanguage;
  sourceCode: string;
  useLlm: boolean;
  offlineOnly?: boolean;
  sandboxOptions: SandboxExecutionOptions;
  isolation?: SandboxIsolationMeta;
  sandboxToolsInstalled: string[];
  parsedArchitecture: ArchitectureContext;
  testResults: ExecutedTestResult[];
  binaryInspection?: BinaryInspectionSummary;
  webProbeReport?: WebProbeReport;
  cveScanMeta?: CveScanMeta;
}

export function collectAuditLimitations(input: LimitationsCollectorInput): AuditLimitation[] {
  const limitations: AuditLimitation[] = [];

  // 1) Non-native source languages (Rust/Go/Java/PHP/C#/Ruby)
  const nonNative = input.language !== 'binary' ? detectNonNativeSourceLanguage(input.sourceCode) : null;
  if (nonNative) {
    limitations.push({
      id: 'LIM-LANG-RUNTIME',
      scope: 'sandbox',
      severity: 'bloque',
      title: `Langage ${nonNative.displayName} sans runner natif dédié dans l’Arène`,
      whatWasDone: `Cartographie/analyse syntaxique statique disponible dans Atlas ; aucune compilation native ${nonNative.displayName} fiable dans l’Arène.`,
      whatCouldNotBeDone: `Compilation, couverture de code et fuzzing natif avec la toolchain ${nonNative.toolchainBinary}.`,
      reason: `Le sandbox Arène exécute et instrumente nativement TypeScript, JavaScript, Python, C, C++17, WebAssembly et les binaires ELF Linux.`,
      suggestedWorkaround: `Exécutez votre suite ${nonNative.displayName} localement ou via un script custom si la toolchain est installée sur votre poste.`,
    });
  }

  // 2) Sandbox network isolation mode (CLONE_NEWNET vs LD_PRELOAD vs none vs full host network)
  if (input.sandboxOptions.blockNetwork && !isSandboxNetworkIsolationEnabled()) {
    limitations.push({
      id: 'LIM-NET-FULL',
      scope: 'sandbox',
      severity: 'degrade',
      title: 'Accès Internet complet activé dans le sandbox local (JEDI_SANDBOX_NETWORK=full)',
      whatWasDone: 'Source/cible montée en lecture seule (0444), environnement assaini, rlimits et namespaces user/pid/ipc/mount conservés.',
      whatCouldNotBeDone: 'Blocage du réseau sortant par CLONE_NEWNET : le code exécuté partage la pile réseau de l’hôte.',
      reason: 'Ouverture réseau explicite via JEDI_SANDBOX_NETWORK=full.',
      suggestedWorkaround: 'Pour des cibles non fiables, repasser en mode isolé (retirer JEDI_SANDBOX_NETWORK=full) ou utiliser un conteneur/VM dédié.',
    });
  } else if (input.sandboxOptions.blockNetwork && isSandboxNetworkIsolationEnabled()) {
    if (input.isolation?.networkIsolationMode === 'ld_preload_connect') {
      limitations.push({
        id: 'LIM-NET-LDPRELOAD',
        scope: 'sandbox',
        severity: 'partiel',
        title: 'Isolation réseau assurée par shim LD_PRELOAD (namespaces Linux bloqués)',
        whatWasDone: 'Filtrage libc de connect() bloquant toutes les connexions IPv4/IPv6 sortantes (seul loopback 127.0.0.0/8 et ::1 autorisés).',
        whatCouldNotBeDone: 'Isolation noyau complète via namespace réseau unshare(CLONE_NEWNET).',
        reason: 'L’environnement hôte ou conteneur interdit la création de namespaces utilisateur/réseau unshare.',
        suggestedWorkaround: 'Les binaires liés statiquement sans glibc (ex. Go pur) ne passent pas par LD_PRELOAD connect().',
      });
    } else if (input.isolation && !input.isolation.networkIsolated) {
      limitations.push({
        id: 'LIM-NET-UNISOLATED',
        scope: 'sandbox',
        severity: 'degrade',
        title: 'Isolation réseau active non disponible sur cette exécution',
        whatWasDone: 'Source montée en lecture seule (0444), environnement assaini et limites CPU/mémoire appliquées.',
        whatCouldNotBeDone: 'Blocage réseau noyau (CLONE_NEWNET) ou par shim LD_PRELOAD.',
        reason: 'unshare(CLONE_NEWNET) indisponible et LD_PRELOAD désactivé pour éviter tout conflit avec ASan.',
      });
    }
  }

  // 3) Stubbed imports / loopback HTTP+TCP doubles instead of full external stack
  const usedStubs = input.sandboxToolsInstalled.some((t) => t.startsWith('stub:'));
  const usedLoopback = Boolean(input.isolation?.loopbackEnabled || (input.isolation?.networkMockHits?.length ?? 0) > 0);
  const hasExternalNodes = input.parsedArchitecture.nodes.some(
    (n) => n.kind === 'external' || n.kind === 'datastore',
  );
  if (usedStubs || (usedLoopback && hasExternalNodes)) {
    limitations.push({
      id: 'LIM-EXTERNAL-STUBS',
      scope: 'sandbox',
      severity: 'partiel',
      title: 'Dépendances externes et infrastructure simulées par doubles locaux',
      whatWasDone: 'Substitution des imports manquants par doubles contractuels et capture des appels sur serveur loopback 127.0.0.1.',
      whatCouldNotBeDone: 'Exécution contre une vraie pile distante (PostgreSQL, Redis, Docker Compose, API tierces).',
      reason: 'Le sandbox est confiné localement sans orchestration de services d’infrastructure externes.',
      suggestedWorkaround: 'Complétez par des tests d’intégration en staging contre vos bases et services réels.',
    });
  }

  // 4) Non-Linux binaries, foreign ELF, heavy packers, bounded CPU emulator
  if (input.language === 'binary') {
    const elfType = input.binaryInspection?.elfType;
    const staticOnlyHit = input.testResults.some((r) => r.id === 'SC-STATIC-ONLY');
    const packer = (input.binaryInspection?.packerSuspected || '').toLowerCase();

    if (elfType === 'PE_EXE' || elfType === 'PE_DLL') {
      limitations.push({
        id: 'LIM-BIN-PE',
        scope: 'binary',
        severity: 'partiel',
        title: 'Binaire Windows PE : émulation CPU x86/x64 bornée sans noyau Win32',
        whatWasDone: 'Analyse structurelle PE, dépacking classique, désassemblage et émulation CPU bornée (jusqu’à 60 000 instructions) avec PEB/TEB et thunks IAT.',
        whatCouldNotBeDone: 'Exécution native complète des API Win32, interface graphique, registre Windows ou noyau Wine/QEMU.',
        reason: 'Hôte Linux sans Wine ni émulateur système complet type QEMU/Unicorn.',
      });
    } else if (elfType === 'MACHO') {
      limitations.push({
        id: 'LIM-BIN-MACHO',
        scope: 'binary',
        severity: 'bloque',
        title: 'Binaire macOS/iOS Mach-O : exécution native impossible sous Linux',
        whatWasDone: 'Décodage d’en-tête Mach-O, détection d’architecture et extraction des dépendances LC_LOAD_DYLIB.',
        whatCouldNotBeDone: 'Exécution dynamique ou instrumentation ASan/dlopen sur cible Mach-O.',
        reason: 'Noyau Darwin/XNU absent de cet hôte Linux.',
      });
    } else if (elfType === 'ARCHIVE_JAR_APK') {
      limitations.push({
        id: 'LIM-BIN-ARCHIVE',
        scope: 'binary',
        severity: 'bloque',
        title: 'Archive APK / JAR : runtime Dalvik/ART/JVM absent du sandbox',
        whatWasDone: 'Inspection directe du Central Directory ZIP, fichiers DEX, ABIs natifs et MANIFEST.MF.',
        whatCouldNotBeDone: 'Exécution du bytecode JVM/Android ni instrumentation dynamique sur émulateur Android.',
        reason: 'Aucun runtime JVM/Dalvik/ART complet dans le sandbox.',
      });
    } else if (staticOnlyHit) {
      limitations.push({
        id: 'LIM-BIN-FOREIGN-ELF',
        scope: 'binary',
        severity: 'bloque',
        title: 'Binaire ELF d’architecture étrangère sans émulateur QEMU-user',
        whatWasDone: 'Inspection statique readelf, symboles, chaînes et slice d’instructions ciblé.',
        whatCouldNotBeDone: 'Exécution dynamique ou fuzzing natif multi-architecture.',
        reason: 'Le binaire qemu-user correspondant (ex. qemu-aarch64 / qemu-arm / qemu-riscv64) est absent sur cet hôte.',
      });
    }

    if (packer && HEAVY_PACKERS.some((hp) => packer.includes(hp))) {
      limitations.push({
        id: 'LIM-BIN-HEAVY-PACKER',
        scope: 'binary',
        severity: 'bloque',
        title: `Protection par virtualisation/DRM détectée (${input.binaryInspection?.packerSuspected})`,
        whatWasDone: 'Détection de signature, calcul d’entropie et inspection des sections.',
        whatCouldNotBeDone: 'Dépacking automatique hors-ligne des routines virtualisées.',
        reason: 'Le dépacking intégré couvre UPX, MPRESS, ASPack, PECompact, FSG, MEW, Petite et NsPack ; VMProtect/Themida/Enigma/Obsidium/SecuROM/Denuvo exigent un dump mémoire externe.',
      });
    }

    limitations.push({
      id: 'LIM-BIN-DECOMPILER',
      scope: 'binary',
      severity: 'degrade',
      title: 'Désassemblage + Pseudo-C heuristique (sans décompilateur complet type Ghidra/IDA)',
      whatWasDone: 'Graphes de flot (CFG), repliage de prédicats opaques, extraction de chaînes et lifting Pseudo-C heuristique.',
      whatCouldNotBeDone: 'Reconstruction complète de types C complexes multi-architectures façon Ghidra/Hex-Rays.',
      reason: 'Le moteur intégré est un lifteur heuristique léger embarqué sans suite Ghidra headless.',
    });
  }

  // 5) Web probing scope
  if (input.webProbeReport) {
    limitations.push({
      id: 'LIM-WEB-PROBE',
      scope: 'web',
      severity: input.webProbeReport.booted ? 'degrade' : 'partiel',
      title: input.webProbeReport.booted
        ? 'Sondes HTTP loopback locales (sans navigateur headless)'
        : 'Routes Web extraites sans serveur HTTP auto-exécutable',
      whatWasDone: `Extraction statique de ${input.webProbeReport.routesDiscovered} route(s) (${input.webProbeReport.framework}) et ${input.webProbeReport.probesExecuted} sonde(s) loopback exécutée(s).`,
      whatCouldNotBeDone: 'Navigation headless (DOM/XSS client) ou crawl authentifié contre une cible distante en production.',
      reason: input.webProbeReport.honestNote,
    });
  }

  // 6) LLM offline / missing API key
  if (!input.useLlm) {
    limitations.push({
      id: 'LIM-LLM-OFFLINE',
      scope: 'llm',
      severity: 'partiel',
      title: input.offlineOnly
        ? 'Audit exécuté en mode hors-ligne strict (sans appel LLM)'
        : 'Aucune clé API LLM active pour le fournisseur sélectionné',
      whatWasDone: 'Slicing AST, fuzzing greybox local, tests structurels déterministes et vérification sandbox avec couverture/sanitizers.',
      whatCouldNotBeDone: 'Preuves sémantiques avancées de failles métier multi-étapes assistées par LLM.',
      reason: input.offlineOnly
        ? 'Option hors-ligne activée par l’utilisateur.'
        : 'Variable d’environnement de clé API manquante ou non configurée pour ce fournisseur.',
      suggestedWorkaround: 'Configurez GEMINI_API_KEY (ou OpenAI/Anthropic/Ollama) dans .env pour activer l’orchestration LLM complète.',
    });
  }

  // 7) CVE & Deep Web scope
  if (input.cveScanMeta) {
    if (input.cveScanMeta.honestNote) {
      limitations.push({
        id: 'LIM-CVE-SCOPE',
        scope: 'cve',
        severity: input.cveScanMeta.versionedPackagesCount === 0 ? 'partiel' : 'degrade',
        title: 'Portée de l’identification CVE (dépend des versions connues)',
        whatWasDone: `Analyse des écosystèmes (${input.cveScanMeta.ecosystemsDetected.join(', ') || 'code source'}) et des motifs CWE structurels.`,
        whatCouldNotBeDone: 'Correspondance exacte d’identifiants CVE sur du code propriétaire inédit ou binaire strippé sans version.',
        reason: input.cveScanMeta.honestNote,
      });
    }
    if (input.cveScanMeta.deepWebEngine === 'direct-fetch-fallback') {
      limitations.push({
        id: 'LIM-DEEPWEB-FALLBACK',
        scope: 'deepweb',
        severity: 'degrade',
        title: 'Firecrawl local absent : repli sur requêtes HTTP/OSV/NVD directes',
        whatWasDone: 'Interrogation directe des API publiques (OSV, NVD, GitHub Advisories) et extraction HTML directe.',
        whatCouldNotBeDone: 'Crawling profond multi-pages avec rendu JS via Firecrawl local.',
        reason: 'Service Firecrawl externe non joignable sur l’URL configurée (par défaut http://127.0.0.1:3002).',
      });
    }
  } else if (input.offlineOnly) {
    limitations.push({
      id: 'LIM-CVE-OFFLINE',
      scope: 'cve',
      severity: 'partiel',
      title: 'Reconnaissance CVE/OSV/NVD ignorée en mode hors-ligne',
      whatWasDone: 'Analyse et tests purement locaux sans requête réseau sortante.',
      whatCouldNotBeDone: 'Interrogation des bases OSV.dev, NIST NVD v2 et bulletins Deep Web.',
      reason: 'Mode hors-ligne actif.',
    });
  }

  return limitations;
}

export interface ReMethodologyCapability {
  id: number;
  key: string;
  tier: 'complete' | 'lightweight';
  toolName: string;
  cliCommand: string;
  summary: string;
  honestLimit: string;
}

export const RE_METHODOLOGY_CAPABILITIES: ReMethodologyCapability[] = [
  {
    id: 1,
    key: 'coverage_fuzzing',
    tier: 'complete',
    toolName: 'run_coverage_fuzz',
    cliCommand: 'afl-fuzz | harness | libfuzzer',
    summary: 'Orchestration AFL++ (instrumenté et mode QEMU -Q), libFuzzer (clang -fsanitize=fuzzer,address,undefined), génération de harness C/C++ et collecte des crashs/hangs.',
    honestLimit: 'Dépend de la présence de afl-fuzz ou clang/compiler-rt (installés dans worker/Dockerfile.pwn).',
  },
  {
    id: 2,
    key: 'xref_attack_surface',
    tier: 'complete',
    toolName: 'analyze_xref_surface',
    cliCommand: 'xrefs',
    summary: 'Atteignabilité source→sink via xrefs/call-graph Ghidra (fallback objdump/imports ELF) et classement des meilleures cibles à fuzzer.',
    honestLimit: 'Pas de taint tracking inter-procédural complet ; appels indirects potentiellement manquants.',
  },
  {
    id: 3,
    key: 'binary_diffing',
    tier: 'complete',
    toolName: 'diff_binaries',
    cliCommand: 'diff-bin',
    summary: 'Comparaison patch diffing et versions majeures via Ghidra Headless (cache SHA-256) ou fallback objdump normalisé, diff unifié et score de risque.',
    honestLimit: 'Appariement heuristique par nom/tokens (non équivalent à un isomorphisme de graphe BinDiff complet).',
  },
  {
    id: 4,
    key: 'differential_testing',
    tier: 'complete',
    toolName: 'run_differential_test',
    cliCommand: 'diff-test',
    summary: 'Exécution comparative de deux implémentations binaires sur le même corpus/mutations : crashs asymétriques, ASan/UBSan, timeouts et divergences de sortie.',
    honestLimit: 'Mutation légère ; pour formats complexes, fournir un corpus de seeds ou coupler avec AFL++.',
  },
  {
    id: 5,
    key: 'symbolic_seed_helper',
    tier: 'lightweight',
    toolName: 'symbolic_seed_helper',
    cliCommand: 'sym-seed',
    summary: 'LÉGER — Aide symbolique/concolique ciblée (Z3/angr) pour débloquer une branche/header/checksum précis et produire une seed de fuzzing.',
    honestLimit: 'Volontairement léger : pas d’exploration symbolique complète d’un gros binaire (explosion combinatoire).',
  },
  {
    id: 6,
    key: 'protection_inspection',
    tier: 'lightweight',
    toolName: 'inspect_protection_surface',
    cliCommand: 'protect-info',
    summary: 'LÉGER (lecture seule) — Détection statique des packers/VM, anti-debug, crypto faible et indicateurs de licence/signature pour l’audit défensif.',
    honestLimit: 'Volontairement léger et lecture seule : aucun bypass DRM, crack, patch de licence ni keygen supporté.',
  },
];
