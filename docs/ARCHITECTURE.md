# Architecture cible de Jedi (document de cadrage, sans déplacement de code)

> Statut : **documentation uniquement**. Aucun fichier n'est déplacé ni renommé à ce stade.
> Ce document fixe les frontières cibles entre quatre couches afin de réduire la surface
> de confiance (TCB) et de sortir du cœur les extensions optionnelles.

## 1. Les quatre couches

```text
┌─────────────────────────────────────────────────────────────┐
│ agent-profiles        .opencode/ (agents, commandes, skills)│
│                       opencode.example.json                 │
└───────────────────────────┬─────────────────────────────────┘
                            │ outils MCP uniquement (jedi_*)
┌───────────────────────────▼─────────────────────────────────┐
│ control-plane-mcp    server.ts, mcp/, API HTTP, réglages,  │
│                      fournisseurs LLM, routes Atlas         │
└───────────────┬───────────────────────────┬─────────────────┘
                │                           │
┌───────────────▼──────────────┐  ┌─────────▼─────────────────┐
│ core-analysis                │  │ isolation-runtime         │
│ moteurs d'analyse, modèles,  │  │ sandbox, réseaux, workers,│
│ parseurs, fuzzing, éval,     │  │ stockage, politiques de   │
│ génération de rapports       │  │ sécurité et secret API    │
└──────────────────────────────┘  └───────────────────────────┘
```

### Règles de dépendance cibles

1. **`agent-profiles`** ne parle au système que via les outils MCP `jedi_*`. Aucun accès direct
   aux moteurs, au stockage ou au shell hors sandbox.
2. **`control-plane-mcp`** expose les surfaces publiques (HTTP local, MCP stdio, CLI), valide les
   entrées et orchestre les appels. Il ne contient pas de logique d'analyse lourde.
3. **`isolation-runtime`** est la seule couche autorisée à exécuter des processus hôtes, ouvrir
   des sockets, manipuler les namespaces Linux, le stockage persistant et les secrets locaux
   (dont `api-token`). C'est le cœur du TCB avec `mcp/security.ts` et `control-plane-mcp`.
4. **`core-analysis`** regroupe les moteurs et types d'analyse, idéalement purs ou paramétrés par
   un runtime injecté. Elle ne doit dépendre ni du plan de contrôle, ni d'un accès réseau implicite.
5. Les **extensions optionnelles** (§ 4) restent hors du cœur : le cœur doit fonctionner sans
   Atlas, Firecrawl, `geminiAnalyzer` ou `webApiSandbox`, et échouer proprement s'ils sont absents.

---

## 2. Mapping des modules existants

Légende : `(opt.)` = extension optionnelle hors cœur ; `(TCB)` = partie critique de la surface
de confiance. Les fichiers de test (`*.test.ts`) suivent la couche du module qu'ils vérifient.

### 2.1 `server/` — 48 modules historiques + `apiToken.ts`

#### Couche `core-analysis` (32 modules)

| Module | Rôle / rattachement cible |
| --- | --- |
| `aflFuzzRunner.ts` | Campagnes AFL++/libFuzzer et harnesses de fuzzing. |
| `astSlicer.ts` | Slicing AST TypeScript/JS/Python/C. |
| `atlasCompaction.ts` | Compaction du graphe Atlas `(opt. Atlas)`. |
| `atlasDisplayGraph.ts` | Graphe d'affichage paginé Atlas `(opt. Atlas)`. |
| `binaryAnalyzer.ts` | Inspection et découpage ciblé ELF/PE. |
| `binaryDiffer.ts` | Comparaison de binaires et diff de fonctions. |
| `binaryFuzzTriage.ts` | Fuzzing binaire ELF et triage des plantages. |
| `crashTriage.ts` | Triage gdb et offset cyclique De Bruijn. |
| `cveAnalyzer.ts` | Analyse CVE post-slice (peut utiliser Firecrawl optionnel). |
| `diagramGenerator.ts` | Génération de diagrammes d'audit. |
| `differentialTester.ts` | Tests différentiels et sanitizers. |
| `fuzzEngine.ts` | Fuzzing greybox guidé par couverture. |
| `geminiAnalyzer.ts` | Analyse structurée assistée par LLM `(opt. geminiAnalyzer)`. |
| `ghidraRunner.ts` | Adaptateur d'analyse Ghidra headless. |
| `heapInspector.ts` | Inspection d'environnement heap/glibc. |
| `limitations.ts` | Capacités et limites déclaratives de la méthode RE. |
| `mutationTester.ts` | Mutation testing via le sandbox. |
| `orchestrator.ts` | Pipeline d'audit complet et suites hors-ligne. |
| `protectionInspector.ts` | Détection de protections/packers ELF/PE. |
| `pwnBridge.ts` | Outillage pwn/ROP/angr/pwntools. |
| `reKnowledgeBase.ts` | Base de connaissances RE (SQLite FTS5, skills). |
| `rePlaybooks.ts` | Playbooks et sélection de méthode RE. |
| `reTrajectoryEval.ts` | Extraction et évaluation de trajectoires vérifiées. |
| `sastScanner.ts` | Scanner SAST multi-langages. |
| `solveOrchestrator.ts` | Chaîne de preuve d'exploitation. |
| `sourceEngine.ts` | Construction de modèles source/architecture. |
| `streamingBinaryCartographer.ts` | Cartographie binaire streaming `(opt. Atlas)`. |
| `subagentDispatcher.ts` | Orchestration des sous-agents d'analyse. |
| `symbolicSeedHelper.ts` | Aides de seeds symboliques. |
| `treeSitterAst.ts` | Parsing AST tree-sitter. |
| `webRouteExtractor.ts` | Extraction statique de routes web. |
| `xrefSurfaceAnalyzer.ts` | Analyse de surface d'attaque par xrefs. |

#### Couche `isolation-runtime` (12 modules dont `apiToken.ts`)

| Module | Rôle / rattachement cible |
| --- | --- |
| `apiToken.ts` | Résolution/génération du jeton API local (`$JEDI_STORE_DIR/api-token`, 0600) `(TCB)`. |
| `kernelRunner.ts` | Exécution QEMU système et analyse d'artefacts noyau. |
| `remoteTarget.ts` | Transport de replay distant contrôlé par allowlist `(TCB)`. |
| `sandboxNetworkPolicy.ts` | Politique réseau du sandbox (`isolated`/`full`) `(TCB)`. |
| `sandboxRunner.ts` | Exécution confinée des cibles et tests `(TCB)`. |
| `sandboxToolchain.ts` | Provisionnement et commandes confinées d'outils `(TCB)`. |
| `securityPolicy.ts` | Politique de sécurité, bornes et permissions natives `(TCB)`. |
| `storage.ts` | Persistance SQLite WAL, CAS et artefacts `(TCB)`. |
| `toolInstall.ts` | Validation des demandes d'installation d'outils `(TCB)`. |
| `urlSafety.ts` | Garde SSRF/URL et lecture HTTP bornée `(TCB)`. |
| `webApiSandbox.ts` | Sondage de routes web dans le sandbox `(opt. webApiSandbox)`. |
| `workerManager.ts` | File worker, jetons Worker et fusion des verdicts `(TCB)`. |

#### Couche `control-plane-mcp` (5 modules)

| Module | Rôle / rattachement cible |
| --- | --- |
| `atlasRoutes.ts` | Routes Express Atlas et recherche `(opt. Atlas)`. |
| `deepWebResearch.ts` | Recherche web externe via Firecrawl/LLM `(opt. Firecrawl)`. |
| `llmProvidersRouter.ts` | Routage et synchronisation des fournisseurs LLM. |
| `settingsManager.ts` | Préférences runtime, sandbox et worker. |
| `toolResearcher.ts` | Recherche d'outils adaptés (LLM/Firecrawl) `(opt. Firecrawl)`. |

> **Modules apparus en parallèle après le cadrage initial** (hors des 48 modules historiques,
> à confirmer lors de leur intégration) : `crashClusterer.ts` et `structuralDiff.ts` →
> `core-analysis` (regroupement de crashes, diff structurel) ; `semgrepAdapter.ts` →
> `core-analysis` (adaptateur SAST, avec appel `execFile` direct à router vers
> `isolation-runtime`) ; `replayVerifier.ts` → `isolation-runtime` (vérification de rejeu des
> preuves et manifestes).

### 2.2 `src/` — 19 modules

| Module | Couche cible | Rôle |
| --- | --- | --- |
| `src/types/architecture.ts` | `core-analysis` | Schéma du modèle architecture/Atlas. |
| `src/types/audit.ts` | `core-analysis` | Schéma d'audit, sandbox, worker, LLM. |
| `src/utils/architectureIndex.ts` | `core-analysis` | Index et requêtes k-hop/chemins/symboles. |
| `src/utils/auditLogic.ts` | `core-analysis` | Validation d'entrée, patchs, fusion de tests. |
| `src/utils/binaryUnpacker.ts` | `core-analysis` | Détection de packers et déballage. |
| `src/utils/carteAdapter.ts` | `core-analysis` | Adaptation des cartes JSON au modèle interne. |
| `src/utils/cfgDeobfuscator.ts` | `core-analysis` | Récupération de tables de commutation/CFG. |
| `src/utils/codebaseAnalyzer.ts` | `core-analysis` | Analyse de base de code et métriques. |
| `src/utils/cpuEmulator.ts` | `core-analysis` | Émulation CPU virtuelle bornée ELF/PE (sans exécution native). |
| `src/utils/depackCodecs.ts` | `core-analysis` | Codecs de décompression déterministes (LZMA, etc.). |
| `src/utils/dynamicTraceCorrelator.ts` | `core-analysis` | Corrélation de traces dynamiques. |
| `src/utils/elfAnalyzer.ts` | `core-analysis` | Analyse statique ELF. |
| `src/utils/exportFormats.ts` | `core-analysis` | Formats de restitution SARIF/JUnit/Markdown. |
| `src/utils/peAnalyzer.ts` | `core-analysis` | Analyse statique PE32/PE32+. |
| `src/utils/symbolParser.ts` | `core-analysis` | Parsing de symboles PDB/MAP/nm/JSON. |
| `src/utils/universalBinaryCartographer.ts` | `core-analysis` | Cartographie binaire universelle. |
| `src/utils/workspaceBridge.ts` | `core-analysis` | Conversion modèle Atlas vers modèle d'audit. |
| `src/utils/x86Decoder.ts` | `core-analysis` | Décodeur/désassembleur x86-32/64. |
| `src/data/llmProviders.ts` | `control-plane-mcp` | Catalogue déclaratif des fournisseurs LLM. |

### 2.3 `mcp/` — couche `control-plane-mcp`

| Module | Rôle |
| --- | --- |
| `mcp/jedi-mcp-server.ts` | Point d'entrée du serveur MCP stdio. |
| `mcp/launch.mjs` | Lanceur rapide (bundle `dist/` ou repli tsx). |
| `mcp/protocol.ts` | Protocole JSON-RPC MCP et formatage borné des sorties. |
| `mcp/tools.ts` | Déclaration/exécution des 19 outils `jedi_*` (appels API/control plane). |
| `mcp/jobs.ts` | File de tâches longues MCP. |
| `mcp/security.ts` | Verrouillage dossiers, preuves/ledger, garde-fous MCP `(TCB)`. |
| `mcp/jedi-mcp.test.ts` | Tests transverses MCP (suit `control-plane-mcp`). |

### 2.4 `worker/` — runtime d'analyse lourde

| Module | Couche cible | Rôle |
| --- | --- | --- |
| `worker/jedi-worker.mjs` | `isolation-runtime` | Worker Docker : enrôlement, claim de jobs, exécution confinée `(TCB)`. |
| `worker/Dockerfile` | `isolation-runtime` | Image worker standard (Ghidra, QEMU, toolchains). |
| `worker/Dockerfile.pwn` | `isolation-runtime` | Image worker pwn/kernel isolée. |
| `worker/docker-compose.yml` | `isolation-runtime` | Déploiement neutre des workers et réseaux. |
| `worker/docker-compose.override.yml` | `isolation-runtime` | Surcharge locale ignorée par Git (non versionnée). |
| `worker/install.sh` | `isolation-runtime` | Installation/pairing du worker. |
| `worker/README.md` | `isolation-runtime` | Documentation opérationnelle du worker. |
| `worker/ghidra/DecompileAll.java` | `core-analysis` | Script Ghidra de décompilation exécuté dans le worker. |
| `worker/pe_extract.py` | `core-analysis` | Extraction statique PE (overlay, signatures, Authenticode). |

> `worker/.env` est un fichier de configuration local non versionné (comme `.env`) : il n'est pas
> un module et ne doit jamais être committé.

### 2.5 `.opencode/` — couche `agent-profiles`

| Groupe | Fichiers | Rôle |
| --- | --- | --- |
| Agents | `agents/jedi.md`, `agents/jedi-skill-confirmer.md`, `agents/jedi-skill-scout.md`, `agents/jedi-skill-scout-deep.md` | Profils d'agents et sous-agents OpenCode. |
| Commandes | `commands/audit.md`, `commands/crash.md`, `commands/diff.md`, `commands/fuzz.md`, `commands/triage.md`, `commands/verif.md` | Raccourcis `/audit`, `/crash`, `/diff`, `/fuzz`, `/triage`, `/verif`. |
| Skill | `skills/jedi-re/SKILL.md`, `skills/jedi-re/METHODOLOGY.md`, `skills/jedi-re/playbooks/decompile.md`, `differential.md`, `exploit_poc.md`, `harness_fuzz.md`, `patch_diff.md`, `protections.md`, `report.md`, `triage.md`, `xrefs.md` | Guides de méthode RE (données déclaratives). |

### 2.6 Racine et outillage (hors comptage demandé)

| Élément | Couche cible | Rôle |
| --- | --- | --- |
| `server.ts` | `control-plane-mcp` | API HTTP locale, garde jeton API, routes `/api/*`, health. |
| `cli/jedi.ts` | `control-plane-mcp` | CLI opérateur (mêmes moteurs via CLI). |
| `opencode.example.json` | `agent-profiles` | Modèle neutre de configuration OpenCode. |
| `scripts/ensure-api-token.sh` | `isolation-runtime` | Génération non affichée du jeton local 0600. |
| `scripts/test-isolation.sh` | `isolation-runtime` | Vérifications statiques/dynamiques d'isolation. |
| `scripts/install.sh`, `install.sh`, `scripts/jedi-*.sh`, `scripts/doctor.sh` | `control-plane-mcp` (ops) | Installation, lancement, diagnostic. |
| `scripts/generate-reference.mjs`, `scripts/fetch-re-corpus.sh`, `scripts/import-cyber-skills.sh` | Outillage transverse | Documentation de référence et corpus. |

---

## 3. Surface de confiance (TCB) cible et dette connue

- **Dans le TCB** : `server.ts` (garde jeton, validation HTTP), `server/apiToken.ts`,
  `mcp/security.ts`, `mcp/tools.ts` (bornage et permissions), `server/securityPolicy.ts`,
  `server/sandboxRunner.ts`, `server/sandboxNetworkPolicy.ts`, `server/sandboxToolchain.ts`,
  `server/storage.ts`, `server/workerManager.ts`, `worker/jedi-worker.mjs` et les scripts
  d'installation/lancement qui manipulent les permissions.
- **Dette d'isolation à résorber lors du déplacement** : plusieurs modules classés
  `core-analysis` (`binaryAnalyzer.ts`, `aflFuzzRunner.ts`, `ghidraRunner.ts`, `pwnBridge.ts`,
  `kernelRunner.ts`, `binaryUnpacker.ts`, etc.) lancent encore directement des outils hôtes via
  `child_process`. La cible est qu'ils reçoivent une interface d'exécution fournie par
  `isolation-runtime` plutôt que d'appeler `spawn`/`execFile` eux-mêmes.
- Aucun jeton API ni secret ne doit être journalisé ou exposé par `/api/health` : seul le booléen
  `apiTokenRequired` y figure.

---

## 4. Extensions optionnelles hors cœur

Ces briques ne font pas partie du noyau nécessaire au triage/audit hors-ligne. Elles doivent
rester activables/désactivables sans casser le cœur et sans dépendance dure du TCB.

| Extension | Modules concernés | Règle cible |
| --- | --- | --- |
| **Atlas** | `server/atlasCompaction.ts`, `server/atlasDisplayGraph.ts`, `server/atlasRoutes.ts`, `server/streamingBinaryCartographer.ts`, `src/utils/workspaceBridge.ts` (+ schéma partagé `src/types/architecture.ts`) | Chargement optionnel des routes et de la compaction ; le cœur audit/triage fonctionne sans graphe Atlas. |
| **Firecrawl** | `server/deepWebResearch.ts`, `server/toolResearcher.ts` (et usage optionnel dans `server/cveAnalyzer.ts`, service `firecrawl` de `worker/docker-compose.yml` / `worker/Dockerfile`) | Dépend de `FIRECRAWL_API_KEY`/`FIRECRAWL_API_URL` ; hors-ligne propre si absent ou non configuré. |
| **geminiAnalyzer** | `server/geminiAnalyzer.ts` | Analyse LLM structurée optionnelle ; le pipeline déterministe/hors-ligne ne doit pas en dépendre. |
| **webApiSandbox** | `server/webApiSandbox.ts` (+ détection statique `server/webRouteExtractor.ts`) | Sondage dynamique optionnel exécuté dans le sandbox ; ne doit pas élargir les permissions du cœur. |

> État actuel : certains imports croisés existent déjà (par exemple `server.ts` importe
> `registerAtlasAndResearchRoutes`, `orchestrator.ts` importe `geminiAnalyzer`, `cveAnalyzer.ts`
> importe `deepWebResearch`). Ce sont des points de couplage à isoler lors de la migration, pas
> des déplacements effectués par ce document.
