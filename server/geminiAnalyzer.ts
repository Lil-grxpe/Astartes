import { Type } from '@google/genai';
import {
  buildArchitectureIndex,
  findArchitecturePaths,
  getKHopNeighborhood,
  searchSymbols,
} from '../src/utils/architectureIndex.ts';
import type {
  ArchitectureContext,
  AuditProfile,
  BinaryInspectionSummary,
  BugReportItem,
  ExecutedTestResult,
  GpsQueryTrace,
  SupportedLanguage,
  TestScenario,
} from '../src/types/audit.ts';
import { inspectAndSliceElfBinary } from './binaryAnalyzer.ts';
import { generateStructuredWithProvider } from './llmProvidersRouter.ts';
import { isSandboxNetworkIsolationEnabled } from './sandboxNetworkPolicy.ts';

export async function runPunctualGpsExploration(params: {
  fullArchitecture: ArchitectureContext;
  targetFunction: string;
  suspicionNotes: string;
  binaryBuffer?: Buffer;
  binaryPath?: string;
  artifactId?: string;
  binaryFileName?: string;
}): Promise<{
  focusedArchitecture: ArchitectureContext & {
    totalNodesInFullGraph: number;
    totalEdgesInFullGraph: number;
    sliced: boolean;
  };
  gpsTraces: GpsQueryTrace[];
  binaryInspection?: BinaryInspectionSummary;
}> {
  const index = buildArchitectureIndex(params.fullArchitecture);
  const gpsTraces: GpsQueryTrace[] = [];

  // 1. Recherche ponctuelle du symbole / adresse cible dans le JSON
  const symbolHits = searchSymbols(index, params.targetFunction, 6);
  const targetId = symbolHits[0]?.node.id ?? params.targetFunction;
  gpsTraces.push({
    tool: 'search_symbols',
    argument: params.targetFunction,
    resultSummary:
      symbolHits.length > 0
        ? symbolHits
            .map((h) => `${h.node.name}${h.node.address ? `@${h.node.address}` : ''}`)
            .join(', ')
        : 'Symbole absent du JSON (ciblage direct par nom)',
    matchedCount: symbolHits.length,
  });

  // 2. Extraction ponctuelle k=2 sauts autour du nœud localisé
  const kHop = getKHopNeighborhood(index, targetId, 2);
  gpsTraces.push({
    tool: 'get_k_hop_neighborhood',
    argument: `${targetId}, k=2`,
    resultSummary: `${kHop.nodes.length}/${index.totalNodes} nœuds retenus (${kHop.edges.length}/${index.totalEdges} arêtes)`,
    matchedCount: kHop.nodes.length,
  });

  // 3. Recherche de chemins critiques vers les puits (datastore / external)
  const paths = findArchitecturePaths(index, targetId, undefined, 5);
  gpsTraces.push({
    tool: 'find_paths',
    argument: `${targetId} -> puits critiques`,
    resultSummary:
      paths.paths.length > 0
        ? paths.paths
            .slice(0, 2)
            .map((p) => p.nodeIds.join(' -> '))
            .join(' | ')
        : 'Aucun chemin aval vers puits critique identifié dans l’index',
    matchedCount: paths.paths.length,
  });

  const isSliced = kHop.nodes.length > 0 && kHop.nodes.length < index.totalNodes;
  const focusedNodes = kHop.nodes.length > 0 ? kHop.nodes : params.fullArchitecture.nodes;
  const focusedEdges = kHop.nodes.length > 0 ? kHop.edges : params.fullArchitecture.edges;

  const focusedArchitecture = {
    rawInput: isSliced
      ? JSON.stringify(
          {
            summary: params.fullArchitecture.summary || `Sous-graphe ponctuel k=2 autour de ${targetId}`,
            nodes: focusedNodes,
            edges: focusedEdges,
            criticalPaths: paths.paths.slice(0, 3).map((p) => p.nodeIds),
          },
          null,
          2,
        )
      : params.fullArchitecture.rawInput,
    nodes: focusedNodes,
    edges: focusedEdges,
    summary: isSliced
      ? `Index GPS : ${focusedNodes.length}/${index.totalNodes} nœuds extraits autour de ${targetId}`
      : params.fullArchitecture.summary,
    totalNodesInFullGraph: index.totalNodes,
    totalEdgesInFullGraph: index.totalEdges,
    sliced: isSliced,
  };

  let binaryInspection: BinaryInspectionSummary | undefined;
  if (params.binaryPath || (params.binaryBuffer && params.binaryBuffer.length > 0)) {
    // Le JSON guide exactement quels symboles du binaire découper (cible + voisins directs)
    const sliceCandidates = Array.from(
      new Set([
        params.targetFunction,
        ...kHop.binaryTargets.slice(0, 4).map((t) => t.name),
        ...kHop.binaryTargets.slice(0, 4).map((t) => t.address ?? '').filter(Boolean),
      ]),
    ).filter(Boolean);

    binaryInspection = await inspectAndSliceElfBinary({
      binaryBuffer: params.binaryBuffer,
      binaryPath: params.binaryPath,
      artifactId: params.artifactId,
      fileName: params.binaryFileName || 'target_binary.so',
      targetSymbols: sliceCandidates,
      architecture: params.fullArchitecture,
    });

    gpsTraces.push({
      tool: 'slice_binary_symbol',
      argument: sliceCandidates.join(', '),
      resultSummary: `${binaryInspection.targetedSliceSymbols.length} fonction(s) désassemblée(s) · ${binaryInspection.hiddenDependencies.length} import(s) caché(s) hors JSON`,
      matchedCount: binaryInspection.targetedSliceSymbols.length,
    });
  }

  return {
    focusedArchitecture,
    gpsTraces,
    binaryInspection,
  };
}

function getRunnerContractInstructions(language: SupportedLanguage, profile: AuditProfile): string {
  const fuzzInstruction =
    profile === 'targeted'
      ? ''
      : language === 'typescript' || language === 'javascript'
        ? `- Pour les scénarios de fuzzing / Property-Based Testing (IDs \`FUZZ-01\`, \`FUZZ-02\`), nomme le bloc \`test('[FUZZ-01] Titre (150 itérations)', () => { ... })\` avec une boucle déterministe (PRNG LCG ou Mulberry32 initialisé avec une graine fixe + pool de valeurs extrêmes: NaN, Infinity, -0, négatifs, chaînes vides) exécutant 150 itérations et vérifiant les invariants métier avec shrinking/affichage du premier contre-exemple en cas d'échec.`
        : language === 'python'
          ? `- Pour les scénarios PBT/Fuzzing (\`FUZZ-01\`, \`FUZZ-02\`), nomme les méthodes \`def test_FUZZ_01_invariant(self):\` avec \`random.Random(42)\` exécutant 150 itérations et capturant le contre-exemple exact.`
          : `- Pour les scénarios PBT/Fuzzing (\`FUZZ-01\`, \`FUZZ-02\`), utilise une boucle déterministe \`srand(42)\` de 150 itérations et imprime \`[JEDI_TEST] FUZZ-01|PASS ou FAIL|ms|message\`.`;

  const networkInstruction =
    language === 'typescript' || language === 'javascript'
      ? isSandboxNetworkIsolationEnabled()
        ? `- RÉSEAU CADRÉ (CLONE_NEWNET + Loopback) : Internet est bloqué, mais un serveur mock HTTP/TCP éphémère tourne sur loopback local dans le sandbox. Si la fonction cible fait des appels HTTP ou TCP, dirige-la vers \`process.env.JEDI_MOCK_HTTP_URL\` (ex. \`http://127.0.0.1:<port>\`) ou \`process.env.JEDI_MOCK_TCP_PORT\`.`
        : `- RÉSEAU HÔTE COMPLET (JEDI_SANDBOX_NETWORK=full) : Internet et loopback de l'hôte sont accessibles ; aucun serveur mock automatique n'est injecté. Utilise de vraies URLs/ports ou démarre ton propre mock local éphémère dans le test.`
      : language === 'python'
        ? isSandboxNetworkIsolationEnabled()
          ? `- RÉSEAU CADRÉ (CLONE_NEWNET + Loopback) : Internet est bloqué, mais un serveur mock HTTP/TCP éphémère tourne sur \`os.environ.get("JEDI_MOCK_HTTP_URL")\` / \`os.environ.get("JEDI_MOCK_TCP_PORT")\` pour tester les fonctions réseau en vase clos.`
          : `- RÉSEAU HÔTE COMPLET (JEDI_SANDBOX_NETWORK=full) : Internet et loopback de l'hôte sont accessibles ; aucun serveur mock automatique n'est injecté. Utilise de vraies URLs/ports ou démarre ton propre mock local éphémère dans le test.`
        : '';

  if (language === 'typescript' || language === 'javascript') {
    const ext = language === 'typescript' ? './target.ts' : './target.mjs';
    return `Contraintes d'exécution STRICTES pour le code de test (${language}):
- Utilise exclusivement \`import test from 'node:test';\` et \`import assert from 'node:assert/strict';\`.
- Importe le module cible depuis \`'${ext}'\`.
- N'utilise aucun package tiers non standard (pas de vitest, jest, chai, sinon). Écris tes propres bouchons/mocks directement dans le fichier de test si des dépendances doivent être simulées.
${networkInstruction}
- Chaque bloc \`test(...)\` doit impérativement commencer son nom par \`[SC-01]\`, \`[SC-02]\`, etc. (ou \`[FUZZ-01]\`, \`[FUZZ-02]\`), correspondant exactement aux IDs de \`scenarios\`.
- IMPORTANT : N'utilise PAS de syntaxe TypeScript non effaçable (pas de \`enum\`, pas de \`namespace\`, pas de propriétés de paramètres dans \`constructor\`) afin que le runner natif Node.js avec couverture V8 s'exécute sans repli.
${fuzzInstruction}`;
  }

  if (language === 'python') {
    return `Contraintes d'exécution STRICTES pour le code de test (Python):
- Utilise exclusivement \`import unittest\` et les modules de la bibliothèque standard (\`unittest.mock\`, \`random\`, \`json\`, \`time\`, \`urllib.request\`, \`socket\`, etc.).
- Importe le module cible depuis \`target_module\` (ex: \`from target_module import ...\`).
${networkInstruction}
- Crée une classe héritant de \`unittest.TestCase\`.
- Nomme chaque méthode de test sous la forme \`def test_SC_01_description(self):\`, \`def test_SC_02_description(self):\`, etc., correspondant aux IDs \`SC-01\`, \`SC-02\`, ...
${fuzzInstruction}`;
  }

  if (language === 'binary') {
    return `Contraintes d'exécution STRICTES pour le harnais C de test sur binaire ELF monté RO (\`./target_binary.so\`):
- Le binaire complet est monté en lecture seule dans le répertoire courant sous le nom \`./target_binary.so\`. N'inclus PAS \`#include "target.c"\` !
- Inclus \`#include <stdio.h>\`, \`#include <stdlib.h>\`, \`#include <stdint.h>\`, \`#include <stddef.h>\`, \`#include <string.h>\`, \`#include <dlfcn.h>\`, \`#include <time.h>\`.
- Charge le binaire avec \`void *handle = dlopen("./target_binary.so", RTLD_NOW);\` puis résous les symboles ciblés avec \`dlsym(handle, "<symbole>")\`.
- Le harnais est compilé avec \`gcc -fsanitize=address,undefined -ldl\`. Si le binaire contient un débordement mémoire, un accès NULL ou un entier indéfini, ASan/UBSan capturera la trappe.
- Imprime EXACTEMENT ce format par scénario dans \`int main(void)\` :
  \`printf("[JEDI_TEST] %s|%s|%.2f|%s\\n", id, passed ? "PASS" : "FAIL", elapsed_ms, message);\`
- Retourne \`0\` si tous les scénarios passent, non-zéro sinon.
${fuzzInstruction}`;
  }

  return `Contraintes d'exécution STRICTES pour le code de test (C):
- Inclus \`#include <stdio.h>\`, \`#include <stdlib.h>\`, \`#include <string.h>\`, \`#include <time.h>\`, et \`#include "target.c"\` (assure-toi qu'il n'y a pas de fonction \`main\` dans \`target.c\`).
- Utilise EXACTEMENT ce format de sortie par scénario pour que le collecteur sandbox parse chaque test :
  \`printf("[JEDI_TEST] %s|%s|%.2f|%s\\n", id, passed ? "PASS" : "FAIL", elapsed_ms, message);\`
- Exécute les scénarios depuis \`int main(void)\`, en vérifiant rigoureusement les bornes, pointeurs NULL et dépassements.
${fuzzInstruction}`;
}

export interface GeneratedTestSuite {
  analysisNotes: string;
  scenarios: TestScenario[];
  testCode: string;
}

export async function generateTargetedTests(params: {
  providerId: string;
  modelId: string;
  language: SupportedLanguage;
  profile?: AuditProfile;
  sourceCode: string;
  architecture: ArchitectureContext;
  binaryInspection?: BinaryInspectionSummary;
  targetFunction: string;
  suspicionNotes: string;
}): Promise<GeneratedTestSuite> {
  const profile: AuditProfile = params.profile ?? 'targeted';
  const archSummary =
    params.architecture.rawInput.trim() ||
    `Nœuds: ${params.architecture.nodes.map((n) => n.name).join(', ')}. Dépendances: ${params.architecture.edges.map((e) => `${e.from} -> ${e.to} (${e.relation})`).join('; ')}`;

  const profileDirective =
    profile === 'targeted'
      ? `1. Génère exactement 6 scénarios de test unitaires ultra-ciblés (\`SC-01\` à \`SC-06\`) couvrant :
   - \`nominal\` : 1 cas nominal valide.
   - \`boundary\` : cas limites numériques, bornes, débordements, arrondis ou longueurs extrêmes.
   - \`malformed\` : entrées nulles, indéfinies, types inattendus, trames ou chaînes malformées.
   - \`dependency_fault\` : défaillance, valeur incohérente ou latence d'une dépendance identifiée dans la carte architecturale.
   - \`concurrency_state\` : réentrance, mutation d'état partagé, ordre d'exécution.
   - \`security\` : contournement métier, injection, dépassement d'index/buffer ou fuite d'invariant.`
      : profile === 'pbt_fuzz'
        ? `1. Génère 4 scénarios unitaires ciblés (\`SC-01\` à \`SC-04\` : \`nominal\`, \`boundary\`, \`malformed\`, \`dependency_fault\`) PLUS 2 campagnes de Property-Based Testing / Fuzzing déterministe (\`FUZZ-01\` et \`FUZZ-02\`, catégorie \`fuzz_pbt\`) exécutant chacune 150 itérations déterministes avec vecteurs adversariaux pour briser les invariants de \`${params.targetFunction}\`.`
        : `1. Génère 6 scénarios unitaires couvrant chaque branche conditionnelle et chemin d'erreur (\`SC-01\` à \`SC-06\`) PLUS 2 campagnes Property-Based Testing (\`FUZZ-01\` et \`FUZZ-02\`, catégorie \`fuzz_pbt\`, 150+ itérations) afin de maximiser la couverture.`;

  const targetMaterialBlock =
    params.language === 'binary' && params.binaryInspection
      ? `DÉCOUPE BINAIRE CIBLÉE (ELF ${params.binaryInspection.format} ${params.binaryInspection.arch} — seules les fonctions désignées par le GPS JSON sont fournies, jamais le binaire complet) :
- Fichier monté RO dans le sandbox : \`./target_binary.so\` (${params.binaryInspection.fileName}, ${params.binaryInspection.fileSizeBytes} octets)
- Symboles découpés : ${params.binaryInspection.targetedSliceSymbols.join(', ') || params.targetFunction}
- Imports dynamiques détectés : ${params.binaryInspection.importedSymbols.join(', ') || 'aucun'}
- Dépendances cachées absentes du JSON : ${params.binaryInspection.hiddenDependencies.join(', ') || 'aucune'}
- Chaînes .rodata : ${params.binaryInspection.rodataStrings.slice(0, 12).join(' | ') || 'aucune'}
- Signatures/Notes ABI fournies :
\`\`\`c
${params.sourceCode || `// Résoudre ${params.targetFunction} via dlsym`}
\`\`\`
- Désassemblage ciblé (objdump -d) :
\`\`\`asm
${params.binaryInspection.targetedSliceAsm}
\`\`\``
      : `CODE SOURCE CIBLE :
\`\`\`${params.language}
${params.sourceCode}
\`\`\``;

  const prompt = `Tu es un ingénieur principal en fiabilité logicielle, reverse engineering et audit de robustesse.
Analyse le matériel cible ci-dessous et le sous-graphe architectural extrait ponctuellement par le GPS JSON.

PROFIL D'ÉPREUVE ACTIF : ${profile}
OBJECTIF PRIORITAIRE :
Éprouver en priorité la cible \`${params.targetFunction}\` en ciblant spéciquement les suspicions de robustesse suivantes :
"${params.suspicionNotes || 'Détecter les cas limites, erreurs de validation, corruptions mémoire, failles de logique et défauts d’intégration avec les dépendances.'}"

LANGAGE / CIBLE : ${params.language}

SOUS-GRAPHE ARCHITECTURAL ET DÉPENDANCES (extrait ponctuel du JSON complet) :
${archSummary}

${targetMaterialBlock}

INSTRUCTIONS :
${profileDirective}
2. IMPORTANT : Les assertions doivent vérifier le COMPORTEMENT ATTENDU CORRECT (le contrat robuste), PAS le comportement buggé du code/binaire actuel ! Si la cible contient une faille dans \`${params.targetFunction}\`, le test ou la propriété PBT correspondante DOIT ÉCHOUER (ou déclencher ASan/UBSan) dans le sandbox afin de prouver le bug.
3. Rédige les descriptions et justifications en français clair et précis.
4. Retourne un objet JSON avec les clés \`analysisNotes\`, \`scenarios\` (tableau d'objets \`id\`, \`title\`, \`category\`, \`rationale\`, \`targetedBranchOrLine\`, \`inputSummary\`), et \`testCode\`.

${getRunnerContractInstructions(params.language, profile)}`;

  const parsed = await generateStructuredWithProvider<{
    analysisNotes: string;
    scenarios: TestScenario[];
    testCode: string;
  }>({
    providerId: params.providerId,
    modelId: params.modelId,
    prompt,
    googleResponseSchema: {
      type: Type.OBJECT,
      properties: {
        analysisNotes: {
          type: Type.STRING,
          description: 'Analyse synthétique en français des zones à risque identifiées autour de la cible et de ses dépendances.',
        },
        scenarios: {
          type: Type.ARRAY,
          items: {
            type: Type.OBJECT,
            properties: {
              id: { type: Type.STRING, description: 'Identifiant exact SC-01, SC-02, ... ou FUZZ-01, FUZZ-02' },
              title: { type: Type.STRING, description: 'Titre concis du scénario de test en français.' },
              category: {
                type: Type.STRING,
                description: 'Une valeur parmi: nominal, boundary, malformed, dependency_fault, concurrency_state, security, fuzz_pbt',
              },
              rationale: { type: Type.STRING, description: 'Pourquoi ce scénario cible la suspicion ou la dépendance.' },
              targetedBranchOrLine: { type: Type.STRING, description: 'Zone, adresse ou branche ciblée.' },
              inputSummary: { type: Type.STRING, description: 'Résumé des entrées injectées ou invariants vérifiés.' },
            },
            required: ['id', 'title', 'category', 'rationale', 'inputSummary'],
          },
        },
        testCode: {
          type: Type.STRING,
          description: 'Code source complet, autonome et immédiatement exécutable du harnais ou de la suite de tests.',
        },
      },
      required: ['analysisNotes', 'scenarios', 'testCode'],
    },
  });

  return {
    analysisNotes: parsed.analysisNotes || '',
    scenarios: Array.isArray(parsed.scenarios) ? parsed.scenarios : [],
    testCode: parsed.testCode || '',
  };
}

export async function generateCoverageGapTests(params: {
  providerId: string;
  modelId: string;
  language: SupportedLanguage;
  sourceCode: string;
  existingTestCode: string;
  uncoveredLines: number[];
  targetFunction: string;
}): Promise<{
  addedScenarios: TestScenario[];
  additionalTestCode: string;
}> {
  const numberedSource = params.sourceCode
    .split(/\r?\n/)
    .map((line, i) => `${String(i + 1).padStart(3, ' ')}: ${line}`)
    .join('\n');

  const formatGuide =
    params.language === 'typescript' || params.language === 'javascript'
      ? `Génère uniquement les nouveaux blocs \`test('[COV-01] ...', () => { ... });\` et \`test('[COV-02] ...', () => { ... });\` (sans ré-importer \`node:test\` ni \`node:assert/strict\`, mais en supposant qu'ils sont déjà importés en tête de fichier avec les exports de \`${params.language === 'typescript' ? './target.ts' : './target.mjs'}\`).`
      : params.language === 'python'
        ? `Génère une nouvelle classe \`class TestCoverageGap(unittest.TestCase):\` contenant des méthodes \`def test_COV_01_...(self):\` ciblant les lignes manquantes.`
        : `Génère une fonction \`void run_cov_tests(void) { ... }\` utilisant \`printf("[JEDI_TEST] COV-01|...");\` pour couvrir les branches manquantes.`;

  const prompt = `Tu es un ingénieur en vérification logicielle.
Les lignes suivantes du code source n'ont PAS été exécutées lors de la dernière campagne sandbox : [${params.uncoveredLines.join(', ')}].
Génère 1 à 3 tests unitaires complémentaires (IDs \`COV-01\`, \`COV-02\`, ...) pour atteindre ces lignes non couvertes dans \`${params.targetFunction}\` tout en vérifiant un comportement robuste.

CODE SOURCE NUMÉROTÉ :
\`\`\`${params.language}
${numberedSource}
\`\`\`

SUITE DE TESTS EXISTANTE (à ne pas dupliquer) :
\`\`\`${params.language}
${params.existingTestCode.slice(0, 5000)}
\`\`\`

${formatGuide}`;

  const parsed = await generateStructuredWithProvider<{
    addedScenarios: TestScenario[];
    additionalTestCode: string;
  }>({
    providerId: params.providerId,
    modelId: params.modelId,
    prompt,
    googleResponseSchema: {
      type: Type.OBJECT,
      properties: {
        addedScenarios: {
          type: Type.ARRAY,
          items: {
            type: Type.OBJECT,
            properties: {
              id: { type: Type.STRING, description: 'COV-01, COV-02, ...' },
              title: { type: Type.STRING },
              category: { type: Type.STRING, description: 'Une valeur parmi: boundary, malformed, dependency_fault, security' },
              rationale: { type: Type.STRING },
              targetedBranchOrLine: { type: Type.STRING },
              inputSummary: { type: Type.STRING },
            },
            required: ['id', 'title', 'category', 'rationale', 'inputSummary'],
          },
        },
        additionalTestCode: {
          type: Type.STRING,
          description: 'Nouveaux blocs de test à ajouter directement à la suite existante.',
        },
      },
      required: ['addedScenarios', 'additionalTestCode'],
    },
  });

  return {
    addedScenarios: Array.isArray(parsed.addedScenarios) ? parsed.addedScenarios : [],
    additionalTestCode: parsed.additionalTestCode || '',
  };
}

export async function analyzeSandboxFailures(params: {
  providerId: string;
  modelId: string;
  language: SupportedLanguage;
  sourceCode: string;
  architecture: ArchitectureContext;
  binaryInspection?: BinaryInspectionSummary;
  targetFunction: string;
  suspicionNotes: string;
  testResults: ExecutedTestResult[];
  rawRunnerOutput: string;
}): Promise<{ executiveSummary: string; bugReports: BugReportItem[] }> {
  const failingTests = params.testResults.filter((t) => t.status !== 'passed');

  if (failingTests.length === 0) {
    return {
      executiveSummary: `Tous les scénarios exécutés (${params.testResults.length}/${params.testResults.length}) ont réussi dans le sandbox isolé pour \`${params.targetFunction}\`. Aucune faille de robustesse reproductible n'a été déclenchée sur les vecteurs testés.`,
      bugReports: [],
    };
  }

  const codeOrAsm =
    params.language === 'binary' && params.binaryInspection
      ? `DÉCOUPE ASSEMBLEUR CIBLÉE (${params.binaryInspection.fileName}):\n\`\`\`asm\n${params.binaryInspection.targetedSliceAsm}\n\`\`\``
      : `CODE SOURCE :\n\`\`\`${params.language}\n${params.sourceCode}\n\`\`\``;

  const prompt = `Tu es un auditeur senior en robustesse logicielle et rétro-ingénierie. Des tests unitaires générés pour la cible \`${params.targetFunction}\` viennent d'être exécutés dans un sandbox isolé et ${failingTests.length} test(s) ont échoué.

Produis un rapport d'anomalies détaillé en français basé EXCLUSIVEMENT sur les preuves réelles d'exécution ci-dessous.

LANGAGE / CIBLE : ${params.language}
SUSPICION INITIALE : ${params.suspicionNotes || 'Non précisée'}
ARCHITECTURE / DÉPENDANCES :
${params.architecture.rawInput || 'Non fournie'}

${codeOrAsm}

TESTS EN ÉCHEC OBSERVÉS DANS LE SANDBOX :
${JSON.stringify(failingTests, null, 2)}

SORTIE BRUTE DU SANDBOX (extrait) :
${params.rawRunnerOutput.slice(0, 4000)}

CONSIGNES :
- Retourne un objet JSON avec \`executiveSummary\` et \`bugReports\`.
- Crée une fiche \`bugReports\` pour chaque faille distincte confirmée par les tests en échec.
- Champs requis pour chaque bug: \`id\`, \`testId\`, \`title\`, \`severity\` (\`critique\` | \`elevee\` | \`moyenne\` | \`faible\`), \`category\`, \`affectedFunction\`, \`dependencyImpact\` (string[]), \`rootCause\`, \`reproductionSteps\` (string[]), \`failingInput\`, \`observedBehavior\`, \`expectedBehavior\`, \`recommendedPatch\`, \`fullPatchedFunction\`, \`confidenceNote\`.
- \`recommendedPatch\` est un extrait concis montrant la correction (ou garde binaire/C recommandée).
- \`fullPatchedFunction\` doit contenir la DÉFINITION COMPLÈTE de la fonction \`${params.targetFunction}\` corrigée pour vérification différentielle automatique (ou une chaîne vide "" si \`language === 'binary'\` sans code source modifiable).`;

  const parsed = await generateStructuredWithProvider<{
    executiveSummary: string;
    bugReports: BugReportItem[];
  }>({
    providerId: params.providerId,
    modelId: params.modelId,
    prompt,
    googleResponseSchema: {
      type: Type.OBJECT,
      properties: {
        executiveSummary: {
          type: Type.STRING,
          description: 'Synthèse exécutive claire en 2-4 phrases des failles confirmées dans le sandbox.',
        },
        bugReports: {
          type: Type.ARRAY,
          items: {
            type: Type.OBJECT,
            properties: {
              id: { type: Type.STRING, description: 'Ex: BUG-01' },
              testId: { type: Type.STRING, description: 'ID du scénario en échec, ex: SC-02' },
              title: { type: Type.STRING, description: 'Titre précis du bug détecté.' },
              severity: {
                type: Type.STRING,
                description: 'Une valeur parmi: critique, elevee, moyenne, faible',
              },
              category: { type: Type.STRING, description: 'Type de défaut (ex: Validation des bornes, Gestion mémoire, Dépendance non fiable).' },
              affectedFunction: { type: Type.STRING },
              dependencyImpact: {
                type: Type.ARRAY,
                items: { type: Type.STRING },
                description: 'Composants/dépendances affectés selon la carte architecturale.',
              },
              rootCause: { type: Type.STRING, description: 'Explication technique détaillée de la cause racine dans le code ou le binaire.' },
              reproductionSteps: {
                type: Type.ARRAY,
                items: { type: Type.STRING },
              },
              failingInput: { type: Type.STRING, description: 'Entrée ou état exact ayant déclenché l’échec.' },
              observedBehavior: { type: Type.STRING },
              expectedBehavior: { type: Type.STRING },
              recommendedPatch: { type: Type.STRING, description: 'Extrait de code corrigé pour la fonction ciblée.' },
              fullPatchedFunction: {
                type: Type.STRING,
                description: 'Fonction complète corrigée (signature exacte + corps complet) pour vérification différentielle automatique en sandbox, ou vide pour binaire pur.',
              },
              confidenceNote: { type: Type.STRING, description: 'Preuve issue du sandbox confirmant l’anomalie.' },
            },
            required: [
              'id',
              'testId',
              'title',
              'severity',
              'category',
              'affectedFunction',
              'dependencyImpact',
              'rootCause',
              'reproductionSteps',
              'failingInput',
              'observedBehavior',
              'expectedBehavior',
              'recommendedPatch',
              'fullPatchedFunction',
              'confidenceNote',
            ],
          },
        },
      },
      required: ['executiveSummary', 'bugReports'],
    },
  });

  return {
    executiveSummary: parsed.executiveSummary || '',
    bugReports: Array.isArray(parsed.bugReports) ? parsed.bugReports : [],
  };
}
