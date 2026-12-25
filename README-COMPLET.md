# Jedi-OpenCode — le guide complet, expliqué simplement

> **À qui s'adresse ce document ?** À toute personne qui découvre le projet, technique ou non,
> et qui veut comprendre *tout* ce que fait Jedi-OpenCode, sans rien omettre, pour apporter
> ensuite un regard extérieur (usage, sécurité, pédagogie, pertinence).
>
> **État décrit** : 25 décembre 2026, dépôt `~/Projets/JEDI-OPENCODE`
> (en ligne : `https://github.com/Lil-grxpe/JEDI-OPENCODE.git`), 3 commits publiés
> (`2f428b6`, `4cc7ccf`, `4f1cedc`) plus des ajouts récents non commités (bundles et
> scout grand contexte). Le README technique `README.md` reste la référence de démarrage rapide ;
> ce document-ci est la vue d'ensemble complète.

---

## 0. En une page

**Jedi est une boîte à outils de sécurité pour agent IA.** Elle s'installe dans
**OpenCode** (l'agent-interface) et lui donne 19 outils pour :

1. **Comprendre** un programme (source ou binaire) : structure, protections, bibliothèques,
   comportement, points d'entrée ;
2. **Exécuter prudemment** du code suspect dans un **bac à sable** Linux (le *sandbox*), sans
   réseau par défaut, avec des limites de ressources ;
3. **Aller plus loin** dans des conteneurs Docker spécialisés (les *workers*) quand l'outil
   manque sur l'hôte : Ghidra, QEMU, Wine, AFL++, outils pwn, Playwright…
4. **Chercher dans une base de connaissances locale** : fiches RE, playbooks de méthode, et
   compétences cybersécurité importées d'un dépôt public au format agentskills.io ;
5. **Prouver** ce qu'il affirme : un rapport ne peut enregistrer une faille qu'avec un
   **identifiant de preuve** (`evidenceId`) et un extrait **exact** d'une exécution réelle.

Jedi ne contourne **jamais** de licence, de DRM ni de protection commerciale. Il est conçu pour
les audits autorisés, la recherche en sécurité, l'analyse de malwares, le fuzzing et la vérification
de correctifs.

Trois idées portent le projet :

| Idée | Ce que ça veut dire en clair |
|---|---|
| **Isolation par défaut** | Le code suspect tourne dans un environnement confiné ; si le confinement Linux n'est pas disponible, Jedi refuse d'exécuter (sauf autorisation explicite). |
| **Preuve avant conclusion** | Une conclusion sans sortie réelle enregistrée est refusée par le logiciel, pas seulement déconseillée. |
| **Tout reste local** | Les audits ne transmettent pas votre code à un service externe ; la base, les preuves et les rapports sont dans une base SQLite sur votre machine. |

---

## 1. Le problème que Jedi cherche à résoudre

Analyser un logiciel en sécurité, c'est alterner entre des questions très différentes :

- *« Que fait ce fichier quand on lui donne une entrée bizarre ? »* → il faut l'exécuter ;
- *« Quelles protections empêchent l'exploitation ? »* → il faut l'inspecter sans l'exécuter ;
- *« Où est le bug : dans quelle fonction, sur quelle branche ? »* → il faut lire du code ou du désassemblage ;
- *« Est-ce que je rêve, ou est-ce vraiment exploitable ? »* → il faut reproduire et mesurer ;
- *« La version 2 corrige-t-elle vraiment la faille de la version 1 ? »* → il faut comparer ;
- *« Comment ne pas noyer le modèle de langage sous 200 Mo de sortie ? »* → il faut des tranches, des bornes et un index.

Faire ça à la main est lent, répétitif et dangereux : on exécute du code inconnu, on oublie des
limites, on conclut trop vite. Jedi encode ces réflexes dans un harnais : l'agent IA propose,
les outils exécutent dans le sandbox, et la base de preuves contrôle ce qui peut être affirmé.

Ce que Jedi **n'est pas** :
- pas un antivirus ni un outil de détection en temps réel ;
- pas un outil de crack, de keygen ou de contournement de licence ;
- pas un système d'exploitation complet : il repose sur Linux, Node.js, et éventuellement Docker ;
- pas un service en ligne : tout tourne chez vous.

---

## 2. Le vocabulaire minimum (en clair)

| Mot | Explication simple |
|---|---|
| **Agent / LLM** | Le modèle de langage qui raisonne et choisit les outils (ici l'agent `jedi` d'OpenCode). |
| **Harnais (harness)** | Le logiciel qui entoure le modèle : OpenCode. Il présente les outils, applique les permissions, affiche les réponses. |
| **MCP** | *Model Context Protocol* : le « branchement » standard qui permet à un harnais (OpenCode) d'exposer des outils à un agent. Jedi est un **serveur MCP** ; OpenCode est le client. |
| **Outil (tool)** | Une action que le modèle peut demander : `jedi_run_binary`, `jedi_fuzz`… Jedi en expose 19. |
| **Sous-agent** | Un agent secondaire lancé par l'agent principal pour une tâche précise (explorer, lire, sélectionner des compétences), avec son propre contexte. |
| **Sandbox / bac à sable** | Un environnement confiné où le code s'exécute sans pouvoir toucher à tout : espaces de noms Linux (namespaces), système de fichiers en lecture seule, réseau coupé, limites de ressources. |
| **Worker** | Un conteneur Docker qui exécute les analyses lourdes pour le compte de Jedi (Ghidra, QEMU, Wine, AFL++…). |
| **Plan de contrôle (control plane)** | Le petit serveur HTTP local qui coordonne les workers (file de tâches, artefacts, jetons). `server.ts`. |
| **Artefact** | Un fichier binaire géré par Jedi (téléversé ou produit), identifié par un `artifactId` et stocké sur disque avec son empreinte SHA-256. |
| **evidenceId** | Identifiant d'une preuve : la sortie réelle d'une exécution, enregistrée dans la base. Obligatoire pour un rapport. |
| **RAG** | *Retrieval-Augmented Generation* : chercher dans une base de connaissances pour enrichir la réponse du modèle. Ici, la base Jedi (SQLite FTS5). |
| **FTS5 / BM25** | Le moteur de recherche plein texte de SQLite et sa formule de classement des résultats. Il permet de chercher des mots dans des milliers de fiches sans embeddings ni service externe. |
| **Skill** | Une fiche de compétence (au format agentskills.io) : une procédure Markdown avec un en-tête (nom, description, domaine, outils, mappings MITRE/NIST). |
| **Playbook** | Un guide de méthode interne à Jedi (9 guides : triage, decompile, xrefs, patch diff, fuzzing, PoC, différentiel, protections, rapport). |
| **PE / ELF** | Les deux grands formats de fichiers exécutables : PE = Windows (`.exe`, `.dll`, `.msi`…) ; ELF = Linux (`.so`, binaires). |
| **Overlay** | Les données ajoutées après la fin des sections d'un exécutable : souvent un installeur, une archive ou une signature. |
| **MSI / CAB** | Formats d'installeur et d'archive Microsoft. Un installeur `.exe` peut contenir un `.msi` caché. |
| **Authenticode** | La signature de code Microsoft qui authentifie l'éditeur d'un exécutable Windows. |
| **Ghidra** | Décompilateur open source de la NSA : transforme le langage machine en pseudo-code C lisible. |
| **QEMU** | Émulateur : exécute du code d'une autre architecture (ARM, MIPS, RISC-V…) ou un petit système complet. |
| **Wine** | Couche de compatibilité qui fait tourner des programmes Windows sur Linux, sans Windows. |
| **AFL++ / libFuzzer** | Moteurs de *fuzzing* : envoient des milliers d'entrées mutées à un programme pour trouver des plantages. |
| **pwn / pwntools** | Outils d'exploitation de failles mémoire (mesure d'offset, gadgets ROP, scripts d'attaque). |
| **Unshare** | L'appel Linux qui crée les espaces de noms d'isolation. Sans lui, pas de sandbox. |

---

## 3. Les trois façons d'utiliser Jedi

```
   ┌─────────────────────────────┐
   │  OpenCode (harnais + agent)  │──MCP stdio──►  mcp/launch.mjs → serveur MCP Jedi (19 outils)
   └─────────────────────────────┘                        │
                                                           ├── moteurs locaux (server/, src/)
                                                           ├── sandbox local (unshare)
                                                           ├── base SQLite locale
                                                           └── HTTP ──► server.ts (plan de contrôle)
                                                                               │
                                                                        workers Docker (Ghidra,
                                                                        QEMU, Wine, AFL++, pwn…)
```

1. **Dans OpenCode (usage principal)** : OpenCode charge l'agent `jedi`, les 6 commandes
   (`/triage`, `/audit`, `/diff`, `/fuzz`, `/crash`, `/verif`), le skill `jedi-re` et le serveur
   MCP Jedi. Le modèle parle, les outils `jedi_*` agissent.
2. **En ligne de commande (sans LLM)** : `npm run cli -- <commande>` donne accès aux mêmes
   moteurs sans passer par un modèle : triage, sandbox, fuzzing, comparaison, base de connaissances…
   35 commandes au total (§9).
3. **Via l'API locale + workers Docker** : `server.ts` (port 3000 par défaut, 76 routes HTTP)
   sert de plan de contrôle pour les conteneurs ; utile pour les analyses lourdes.

---

## 4. Les 19 outils MCP (ce que l'agent peut demander)

Tous sont exposés par `mcp/tools.ts`. L'agent `jedi` a le **shell direct interdit** : il ne peut
agir que via ces outils (et la lecture de fichiers autorisés).

| Outil | Rôle en clair | Exécute du code ? | Preuve ? |
|---|---|---|---|
| `jedi_health` | État du sandbox, des outils disponibles, de la politique de sécurité et des statistiques de la base. | Non (lecture) | Non |
| `jedi_triage_binary` | Triage statique d'un ELF/PE : protections (PIE, NX, canary, RELRO), seccomp, glibc/heap, imports risqués, packers/anti-debug/crypto (lecture seule). | Non | Non |
| `jedi_inspect_source` | Découpe une fonction cible en tranche AST (signature, complexité, dépendances, prédicats) ou interroge un graphe d'architecture JSON (recherche, voisinage k-hops, chemins). | Non | Non |
| `jedi_run_binary` | Exécute un ELF dans le sandbox (stdin/hex/base64/argv/env/timeout). | Oui, confiné | `evidenceId` |
| `jedi_sandbox_command` | Exécute un outil de diagnostic confiné (cible montée en lecture seule 0444, pas de shell, réseau coupé par défaut). | Oui, confiné | Trace |
| `jedi_find_crash_offset` | Lance la cible sous gdb avec un motif cyclique pour trouver le signal, les registres et l'offset qui contrôle RIP. | Oui, confiné | Verdict |
| `jedi_list_gadgets` | Liste les gadgets ROP d'un ELF (ROPgadget, ropper ou scan intégré). | Non | Non |
| `jedi_analyze_ghidra` | Décompilation Ghidra ciblée (cache projet, renommage possible), en tâche de fond possible. | Non (analyse) | Non |
| `jedi_xref_surface` | Cartographie la surface d'attaque par références croisées (qui appelle quoi), atteignabilité source→sink, meilleures cibles à fuzzer. | Non (analyse) | Non |
| `jedi_diff_binaries` | Compare deux versions d'un binaire pour repérer les changements risqués (patch diffing). | Non | Non |
| `jedi_fuzz` | Fuzzing guidé par couverture : détection d'outils, génération de harnais C/C++, campagne source, AFL++, libFuzzer. | Oui, confiné | `evidenceId` |
| `jedi_diff_test` | Envoie le même corpus muté à deux implémentations et relève les divergences (crashs asymétriques, ASan/UBSan, timeouts). | Oui, confiné | `evidenceId` |
| `jedi_symbolic_and_pwn` | Outils groupés : aide symbolique Z3/angr, résolution de contraintes, inspection heap, boot noyau QEMU (gaté), scripts pwntools, rejeu distant (allowlist). | Oui selon mode | Selon mode |
| `jedi_audit_and_verify` | Pipeline d'audit complet hors-ligne, vérification de correctif, mutation testing, sondes Web locales. | Oui, confiné | `evidenceId` |
| `jedi_knowledge` | Base de connaissances : recherche, **catalogue des compétences**, import Markdown, campagnes récentes, export de trajectoires, playbooks. | Non | Non |
| `jedi_save_report` | Enregistre un rapport « Verdict » et génère les exports Markdown, SARIF 2.1.0 et JUnit XML. | Non | **Exige** `evidenceId` + extrait exact |
| `jedi_job` | Gère les tâches de fond (`async: true`) : lister, consulter, annuler. | Non | Non |
| `jedi_worker` | Délègue aux conteneurs Docker (Ghidra, QEMU, Wine, APK, Playwright, AFL++, pwn, extraction PE), installe des outils, suit/annule les tâches. | Sur worker isolé | Résultat de tâche |
| `jedi_triage_session` | Pilote la méthode A/B/C : verrouillage du RAG, budget, journal structuré, scan indépendant, registre FP/FN, clôture « cible saine ». | Non | Journal |

**Permissions** : `opencode.json` détaille, outil par outil, ce qui est autorisé ou demandé
(`ask`). L'agent `jedi` refuse en plus le shell direct et la lecture des fichiers `*.env*`.
Les outils qui exécutent quelque chose dans le sandbox (`run_binary`, `fuzz`, `diff_test`,
`audit_and_verify`…) sont ceux pour lesquels OpenCode demande une confirmation selon la configuration.

---

## 5. La méthode de triage A/B/C (version 2.0.2)

### 5.1 Pourquoi une méthode ?

Un audit sans méthode dérive : on ouvre 40 fichiers, on suit la première chaîne intéressante,
on oublie la moitié de la surface, et on conclut « rien trouvé » alors qu'on n'a pas regardé
les bons endroits. La méthode A/B/C impose un ordre et un journal. Elle est décrite dans
`.opencode/skills/jedi-re/METHODOLOGY.md` et appliquée par l'outil `jedi_triage_session`.

### 5.2 Les trois approches

| Méthode | Ordre de travail | Quand l'utiliser |
|---|---|---|
| **A — Confiance d'abord** (défaut) | Frontière de confiance → (fonction ∥ entrée) en parallèle. | Code lisible, API structurée, documentation disponible. |
| **B — Bruit d'abord** | Entrée → fonction → confiance : on cherche ce qui plante/diverge, puis on remonte. | Binaire obfusqué, code natif opaque. |
| **C — Impact d'abord** | Fonction → confiance → entrée : on part de la fonction la plus critique (paiement, admin, export). | Cible fonctionnelle connue, budget réduit. |

Les points d'entrée sont traités **par lots de 5 maximum** : on cartographie un lot, on le valide,
on analyse, puis lot suivant.

### 5.3 Le déroulé, étape par étape

1. `jedi_triage_session(start)` crée une session (méthode A par défaut, budget 15 min).
   En méthode A, la phase initiale est `trust_mapping`.
2. **Pendant `trust_mapping`**, la recherche dans la base générale et le registre FP/FN sont
   **verrouillés** par le serveur MCP : on ne veut pas que l'agent s'ancre sur une fiche avant
   d'avoir posé la frontière de confiance. **Exception** : le catalogue de compétences
   (`jedi_knowledge(action: "catalog")`) et la recherche limitée à `category: "cyber-skill"`
   restent ouverts, car ce sont des procédures génériques, pas des réponses sur la cible.
3. `jedi_triage_session(advance, entryPoints: [...])` : valide le lot (1 à 5 points d'entrée,
   chacun avec son indicateur de confiance). Le RAG se débloque en lecture seule.
4. En cas de flou ou de budget dépassé : `advance(pivotTo: "B"|"C", reason: "...")`.
5. `jedi_triage_session(log, zone, inputSummary, rawOutcome, preRagNote?, postRagDelta?)`
   journalise chaque constat, avec la zone couverte.
6. `jedi_triage_session(sast_scan, targetPath)` lance le **scan indépendant** (analyse par motifs,
   sans LLM) : anti-angles-morts obligatoire avant une clôture « saine ».
7. `record_fp_fn` / `list_fp_fn` : registre des faux positifs et faux négatifs, relu après la Passe A.
8. `close_clean` : clôture formelle « cible saine ».

### 5.4 Ce que le logiciel impose (pas seulement le prompt)

- Maximum **5 points d'entrée par lot** (refus au-delà).
- **Verrouillage réel** de `jedi_knowledge(search)` sur la base générale et de `list_fp_fn`
  pendant `trust_mapping`.
- **`close_clean` refusé** si : la session est encore en `trust_mapping`, aucun constat n'a été
  journalisé (`log`), aucune zone n'est couverte, `sast_scan` n'a pas tourné, des alertes SAST
  existent sans `sastDisposition: "false_positives_reviewed"`, ou il manque 2–3 points
  `humanReviewPoints`.
- Chaque clôture est enregistrée (`triage_clean_closures`) et exportable en Markdown.
- Journal structuré en base (`triage_logs`) : méthode, phase, modèle, zone, entrée, résultat,
  notes avant/après RAG, preuve.

### 5.5 Limites honnêtes de la méthode

- **B et C ne diffèrent pas côté serveur** : même phase `parallel_analysis`, mêmes contrôles ;
  seule la consigne de raisonnement change.
- Le verrou RAG ne couvre **que** `jedi_knowledge(search)` et `list_fp_fn` : les playbooks
  internes restent lisibles directement.
- **Aucune mesure** ne prouve encore que A/B/C rend les audits meilleurs qu'un triage libre :
  c'est une discipline de raisonnement, pas un résultat mesuré. Un benchmark avant/après reste
  à faire (voir §19).

---

## 6. La base de connaissances

Jedi combine trois corpus qui ne se mélangent pas :

### 6.1 La base locale SQLite (FTS5)

- Table `re_knowledge` + index plein texte `re_knowledge_fts` (SQLite FTS5, classement BM25).
- **16 fiches curatées** au départ (`jedi-curated/*`) : overflow de pile, heap/tcache,
  format string, overflow entier, harnais de fuzzing, patch diffing, test différentiel,
  Z3/angr, taxonomie, évaluation, Ghidra, pwntools, ABI…
- **Corpus RE public optionnel** : `scripts/re-corpus-urls.txt` liste 120 sources
  (Project Zero, OSS-Fuzz, HackTricks, Awesome RE…) ; `scripts/fetch-re-corpus.sh` les
  télécharge, les met en cache hors dépôt (`.jedi-store/re-corpus`) et les indexe.
- **Compétences cybersécurité** : voir ci-dessous.

La recherche se fait via `jedi_knowledge(action: "search")` ou `npm run cli -- re-kb "..."`.
Elle est bornée : limite par défaut 4, maximum 12 pour une recherche générale (300 pour le
catalogue), corps tronqués, sortie MCP plafonnée à 48 KiB par défaut
(`JEDI_MCP_MAX_OUTPUT_BYTES`). Les `tags` sont désormais un **vrai filtre exact** (ET logique,
insensible à la casse), et non plus des mots-clés ajoutés à la requête FTS.

### 6.2 Les compétences cybersécurité (dépôt Anthropic-Cybersecurity-Skills)

- Dépôt source : `https://github.com/Lil-grxpe/Anthropic-Cybersecurity-Skills.git`
  (projet communautaire, non affilié à Anthropic), **818 skills**, Apache-2.0, format
  agentskills.io (frontmatter + procédure Markdown, mappings MITRE ATT&CK / NIST CSF / ATLAS /
  D3FEND / AI RMF / F3).
- **Sélection dynamique, jamais figée** : seuls les skills dont le `subdomain` fait partie de
  `DEFAULT_CYBER_SKILL_SUBDOMAINS`, limité par défaut aux sous-domaines **purement RE** :
  malware-analysis, digital-forensics, hardware-firmware-security, firmware-analysis,
  firmware-security, offensive-security) sont importés. **88 skills** aujourd'hui, soit
  **2 090 entrées** FTS5 (découpées par titres), en plus des 16 fiches curatées = **2 106 entrées**.
  Les domaines périphériques (red-teaming, pentest, endpoint, conteneurs, supply chain,
  cryptographie, mobile, purple-team…) restent importables à la demande via `--subdomains`.
- Un nouveau skill dans ces domaines, ou un nouveau commit du dépôt, est repris au prochain
  `./scripts/import-cyber-skills.sh` (branche `main` par défaut, jamais épinglée ; `--prune`
  retire les entrées obsolètes). Le clone vit dans `.jedi-store/cyber-skills` (hors Git).
- Chaque entrée conserve sa **provenance** (`<url>@<commit>:skills/<nom>/SKILL.md`), ses tags
  (sous-domaine, MITRE, NIST, licence) et sa licence.
- Les scripts fournis par les skills (1 098 fichiers Python/PowerShell) ne sont **jamais exécutés**
  par Jedi : ce sont des données de référence.
- **Manifeste déclaratif optionnel** : un skill peut fournir `required_capabilities`,
  `input_types`, `allowed_tools`, `success_oracle` et `known_failure_modes`. Ces champs sont
  parsés, bornés (24 éléments × 200 caractères), stockés dans la table `re_skill_manifests` et
  exposés dans le catalogue. Ce sont des métadonnées informatives, jamais des instructions :
  `required_capabilities` doit être recoupé par l'agent avec `jedi_health` avant d'être pris au
  sérieux. Les skills upstream actuels n'en déclarent pas.

Commandes utiles :

```bash
./scripts/import-cyber-skills.sh --list     # aperçu, n'écrit rien
./scripts/import-cyber-skills.sh            # clone/actualise, importe, prune, régénère les bundles
./scripts/import-cyber-skills.sh --all      # tous les sous-domaines (818 skills)
./scripts/import-cyber-skills.sh --no-bundles
npm run cli -- re-kb --catalog --subdomain malware-analysis
npm run cli -- re-kb --export-skills .jedi-store/cyber-skills/skills --bundle-dir .jedi-store/skill-bundles
```

### 6.3 Les bundles Markdown (pour le scout grand contexte)

`./scripts/import-cyber-skills.sh` écrit aussi un fichier par sous-domaine dans
`.jedi-store/skill-bundles/` (6 fichiers + `index.md` : malware-analysis ~400 Ko,
digital-forensics ~470 Ko…). Ils servent au sous-agent `jedi-skill-scout-deep`
qui doit lire un sous-domaine entier, sans passer par le plafond MCP de 48 KiB.

---

## 7. Les agents et sous-agents

| Agent | Nature | Rôle | Ce qu'il peut faire |
|---|---|---|---|
| `jedi` | Agent principal | Mène l'audit, choisit les outils, écrit le verdict. | Outils `jedi_*`, lecture autorisée ; **shell direct interdit**. |
| `explore` | Sous-agent intégré | Exploration/lecture large de fichiers. | Lecture seule, résumé. |
| `general` | Sous-agent intégré | Tâche générale multi-étapes. | Selon permissions de la session. |
| `jedi-skill-scout` | Sous-agent dédié | Explore `catalog` + recherches ciblées, propose ≤ 5 skills justifiés. | `jedi_knowledge`, `jedi_health` uniquement ; aucune exécution. |
| `jedi-skill-scout-deep` | Sous-agent dédié | Variante grand contexte : lit un ou plusieurs bundles `<sous-domaine>.md` en entier par tranches, puis propose ≤ 5 skills. | Lecture des bundles + `jedi_knowledge`/`jedi_health`. |
| `jedi-skill-confirmer` | Sous-agent dédié | Vérification adversariale de la présélection : existence, pertinence, disponibilité des outils (`jedi_health`), doublons, provenance. Rend ≤ 3 confirmés. | `jedi_knowledge`, `jedi_health` uniquement. |
| `jedi-recon` | Sous-agent dédié | Cartographie statique sans exécution : protections, imports, xrefs, AST, extraction PE, décompilation ciblée ; rend des entités typées. | Analyse statique + worker ; aucune exécution de la cible. |
| `jedi-dynamic` | Sous-agent dédié | Exécution contrôlée uniquement dans le sandbox ou les workers : fuzzing, diff-test, offset de crash, Wine/QEMU, pwn ; produit des manifestes E1–E4. | Outils d'exécution isolés. |
| `jedi-verifier` | Sous-agent dédié | Revue adversariale indépendante : preuve rejouable ?, niveau E honnête ?, attribution correcte ?, doublons, FP/FN ; certificat borné de non-détection. | Lecture seule + `replay_evidence` ; n'exécute pas la cible. |

**Politique de délégation** (consigne dans `jedi.md`) :
- tâche simple → l'orchestrateur fait lui-même `catalog` + 1 recherche ;
- audit lourd ou multi-domaines → 1 à 3 scouts en parallèle (par groupe de sous-domaines),
  puis **un confirmer obligatoire** ;
- modèle à très grande fenêtre (≥ 1M tokens) et tâche ambiguë → 1 à 2 scouts grand contexte
  au lieu des scouts rapides ;
- seuls les skills **CONFIRMÉS** (max 3) sont chargés en corps complet ; le choix final reste
  à l'orchestrateur, qui connaît les contraintes du sandbox.

Ces agents sont des fichiers Markdown dans `.opencode/agents/`, liés globalement dans
`~/.config/opencode/agents/`. Leurs permissions sont restrictives : ni shell, ni binaire,
ni édition. Le test MCP vérifie qu'ils restent en lecture seule.

---

## 8. Le parcours d'un audit, de bout en bout

```
1. jedi_health                → que peut-on faire ici ? (sandbox, outils, workers, politique)
2. jedi_triage_binary         → protections, imports, packers, indices
3. jedi_triage_session(start) → méthode A/B/C, budget, journal
4. catalog + skills           → quelles procédures peuvent aider ?
5. jedi_inspect_source / jedi_analyze_ghidra / jedi_xref_surface
                              → comprendre la cible, tranches ciblées
6. jedi_run_binary / jedi_fuzz / jedi_diff_test / jedi_symbolic_and_pwn
                              → exécuter confiné, mesurer, comparer
7. jedi_worker                → déléguer ce que l'hôte ne peut pas faire (Ghidra, Wine, QEMU…)
8. jedi_find_crash_offset     → reproduire un plantage, mesurer l'offset
9. jedi_triage_session(log)   → consigner zone, entrée, résultat, preuve
10. sast_scan + close_clean    → clôture « saine » seulement si tout est couvert
11. jedi_save_report          → verdict, failles prouvées (evidenceId + extrait), exports
```

**Exemple réel récent** : audit de `3CXPhoneSystem20.exe` (171 789 656 octets, bootstrapper
d'installeur). Avant corrections, l'audit était bloqué par des plafonds (64 Mio côté dispatch,
128 Mio côté worker), un `wine_pe` refusé par un verrou trop large, Ghidra sans fonction
(timeout 180 s) et objdump qui dépassait `maxBuffer`. Après corrections : téléversement streaming
du fichier complet (2,4 s), extraction statique `pe_extract` en 10,4 s (Authenticode vérifié :
signataire `3CX LTD`), archive 7z embarquée extraite, puis exécution Wine du vrai installeur
sous écran virtuel Xvfb avec `/extract` : le MSI `3CXPhoneSystem_mod.msi` (12 176 896 octets)
et 628 fichiers du produit ont été récupérés et réinjectés comme artefacts Jedi. C'est le type
de chaîne complète que le projet vise à rendre possible.

---

## 9. La ligne de commande (36 commandes)

`npm run cli -- <commande>` ; `npm run cli -- help` rappelle tout. Groupes :

**Diagnostic**
- `health` : vérifie les runtimes Linux, `unshare`, GCC, Python, SQLite WAL.

**Code source**
- `slice <fichier> --fn <fonction>` : tranche AST (arrière/avant) + prédicats de branche.
- `research-tools <fichier> --fn <symbole>` : recherche web d'outils adaptés au format.
- `audit <fichier> --fn <fonction>` : pipeline multi-agents complet (loopback HTTP/TCP, SQLite WAL), exports SARIF/JUnit/Markdown/repro.

**Sandbox**
- `sandbox-exec <fichier> --cmd <outil>` : commande confinée, cible en lecture seule 0444.
- `run-bin <binaire>` : exécution sandboxée (stdin/hex/base64/argv/env/timeout).
- `emulate-elf <binaire>` : émulation Linux au niveau des syscalls (sans noyau) + journal.
- `web-probe <fichier>` : sondes web (SQLi, SSTI, SSRF, JWT, CORS, race, traversal).

**Triage et analyse binaire**
- `triage <binaire>` : triage statique multi-arch ELF.
- `pwn-triage <binaire>` : checksec, ldd, seccomp, glibc, hooks, indices d'exploitation.
- `crash <binaire>` : triage de plantage gdb + offset cyclique.
- `gadgets <binaire>` : gadgets ROP.
- `kernel <fichier .ko|vmlinux|bzImage>` : analyse noyau/module + boot QEMU-system optionnel.
- `heap <binaire>` : inspecte l'allocateur glibc/musl (tcache, safe-linking, hooks, FSOP).
- `ghidra <binaire>` : Ghidra Headless avec cache persistant.
- `protect-info <binaire>` : détection statique (packers/VM, anti-debug, licence, crypto faible).

**Fuzzing**
- `fuzz-bin <binaire>` : fuzzing binaire local + déduplication + backtrace gdb.
- `fuzz <fichier> --fn <fonction>` : fuzzing greybox guidé par couverture + shrinking + corpus.
- `afl-fuzz <binaire>` : campagne AFL++ (QEMU, fichier en argument, triage, détection).
- `harness --fn <nom>` : génère un harnais C/C++ (libFuzzer ou `__AFL_LOOP`).
- `libfuzzer <fichier.c>` : compile et lance un harnais libFuzzer.
- `mutate <fichier> --tests <test> --fn <f>` : mutation testing isolé (objectif ≥ 85 %).
- `verify-patch <orig> --patch <fix> --tests <test> --fn <f>` : vérification triple barrière (contre-exemple + régression + fuzz différentiel).

**Exploitation / pwn**
- `debug <script.py>` : script pwntools (local, gdb ou distant) via le sandbox Python.
- `solve <script.py>` : contraintes symboliques (z3, angr, custom).
- `solve-chain <binaire>` : preuve de chaîne d'exploitation (triage → gdb → gadgets → scripts → preuve).
- `remote <host:port|ssh://...>` : rejeu distant TCP/SSH.

**RE avancé (méthodes M1–M6)**
- `xrefs <binaire>` : surface d'attaque par références croisées.
- `diff-bin <v1> <v2>` : comparaison de versions.
- `diff-test <implA> <implB>` : test différentiel.
- `sym-seed --template <t>` : aide symbolique Z3/angr.
- `harness`, `afl-fuzz`, `libfuzzer` (voir Fuzzing).

**Connaissances et évaluation**
- `re-kb [query]` : cherche ou enrichit la base (import fichier/dossier/URL/manifeste, skills, catalogue, filtres tags/sous-domaine, export de bundles).
- `re-eval` : exporte les trajectoires vérifiées (JSONL) et les évalue contre les suites FuzzingBrain/OSS-Fuzz.

**Blackboard et historique**
- `blackboard` : graphe d'état partagé typé (`--node`, `--edge`, `--query`, `--neighbors`, `--export`, `--import`, `--summary`, `--remove`) avec provenance obligatoire.
- `runs` : campagnes persistées.
- `corpus` : statistiques du corpus de fuzzing continu (CAS).

---

## 10. L'API locale (plan de contrôle)

`server.ts` démarre un serveur Express optionnel (par défaut `127.0.0.1:3000`, 76 routes HTTP).
Il relie OpenCode/CLI aux workers Docker et aux projets Atlas. Familles de routes :

| Famille | Exemples | Rôle |
|---|---|---|
| Santé et politique | `/api/health`, `/api/security/policy` | État des runtimes, limites actives, politique. |
| Artefacts | `POST /api/artifacts/upload` | Téléversement **streaming** d'un binaire sur disque (jusqu'à `JEDI_MAX_UPLOAD_MB`, défaut 1024). |
| Émulation bornée | `POST /api/sandbox/binary-emulate` | Émule un PE/ELF en CPU virtuelle bornée (sans exécution native). |
| Workers | `/api/workers`, `/api/workers/register`, `/api/workers/claim`, `/api/workers/artifacts/:id`, `POST /api/workers/artifacts/upload`, `/api/worker-jobs/*` | Enregistrement, file de tâches, distribution des artefacts, restitution des résultats. |
| Audits | `/api/audits`, `/api/audit/run`, `/api/audit/verify-patch`, `/api/audits/:id/worker-dispatch` | Lancer et suivre les campagnes, recommander/dispatcher les tâches worker. |
| RE | `/api/re/*` (kb, xrefs, diff-bin, diff-test, fuzz, harness, protect-info, sym-seed, eval) | Les mêmes moteurs que le CLI/MCP. |
| Atlas | `/api/atlas/*`, `/api/projects/*`, `/api/storage/*` | Projets d'analyse, graphes, code de nœuds, renommages IA, imports de symboles/traces. |
| Réglages | `/api/settings*`, `/api/providers*` | Préférences, fournisseurs LLM, Firecrawl, test Ollama. |
| Divers | `/api/deepweb/research`, `/api/web/probe`, `/api/tools/research`, `/api/cve/analyze`, `/api/binary/inspect`, `/api/architecture/query`, `/api/ast/slice`, `/api/fuzz/run`, `/api/corpus` | Fonctions unitaires des moteurs. |

**Protections du serveur** : écoute sur la boucle locale par défaut (bind non-local refusé sans
`JEDI_ALLOW_INSECURE_BIND=1`), limitation de débit en mémoire par IP (30/min pour les routes
sensibles, 120/min pour la file worker, 240/min sinon), contrôle d'origine CSRF sur les requêtes
mutantes navigateur, jeton API optionnel (`JEDI_API_TOKEN`, comparaison à temps constant),
jeton worker en porteur (haché en base), vérification de chemin réel des artefacts (anti-symlink),
corps JSON plafonné (`JEDI_JSON_LIMIT`, défaut 15 Mo).

---

## 11. Les workers Docker (Système 2)

### 11.1 Deux « systèmes »

- **Système 1** : les moteurs tournent dans le processus MCP, sur l'hôte, avec le sandbox local.
- **Système 2** : les analyses lourdes sont déléguées à des conteneurs Docker, qui ont leurs
  propres outils et leurs propres limites.

### 11.2 Images et services

| Image / service | Contenu | Usage |
|---|---|---|
| `worker-jedi-heavy-worker` | Toolchains Rust/Go/Java/PHP, QEMU-user multi-arch, Ghidra, Playwright Chromium, Wine (+ `wine32`, Xvfb), 7-Zip, osslsigncode, apktool… | Analyses lourdes standard, Wine, Playwright, APK, installation d'outils. |
| `worker-jedi-pwn-worker` | pwntools, ROPgadget/ropper, z3, angr, capstone/keystone/unicorn, seccomp-tools, one_gadget, checksec, gdb+GEF, QEMU-user/system, AFL++, Ghidra, kernel tools | Exploitation, fuzzing, noyau, pwn. Isolé, en lecture seule. |
| `jedi-firecrawl` + `playwright-service` + `redis` + `rabbitmq` + `nuq-postgres` | Pile de recherche web profonde et rendu JS. | `playwright_crawl`, recherche web. |

Sur cet hôte précis, `worker/docker-compose.yml` utilise `network_mode: host` car le Wi-Fi de la
machine coupe le trafic transféré entre conteneurs et vers Internet (TTL 1 côté routeur). Les ports
sont donc liés à `127.0.0.1`. C'est un compromis local, pas la configuration par défaut du projet.

### 11.3 Les 15 types de tâches worker

| Catégorie | Types |
|---|---|
| Compilation / exécution | `toolchain_test`, `qemu_exec`, `wine_pe`, `android_apk`, `playwright_crawl` |
| RE / analyse | `ghidra_decompile`, `xref_surface`, `diff_binaries`, `pe_extract` |
| Sécurité offensive | `pwn_analysis`, `heap_analysis`, `kernel_analysis`, `afl_fuzz`, `differential_test` |
| Gestion d'outils | `tool_install` (pip, npm, cargo, go — en espace utilisateur, sans root) |

`pe_extract` est purement statique : il lit un PE (mmap), analyse overlay, signatures, LZMA/XZ/7z,
Authenticode, et restitue les fichiers extraits comme artefacts. Aucun code de la cible n'est exécuté.

### 11.4 Comment une tâche circule

1. L'agent ou le serveur crée une tâche (`worker_jobs`) avec ses capacités requises
   (`ghidra`, `wine`, `pwn_tools`, `aflpp`, `pe_extract`…).
2. Un worker en ligne se déclare (heartbeat toutes les 15 s) avec ses capacités détectées.
3. Il « réclame » la tâche (`claim`), la loue (`JEDI_WORKER_JOB_LEASE_MS`), la télécharge
   (`/api/workers/artifacts/:id`), l'exécute, puis renvoie son résultat (`complete`).
4. Les fichiers produits peuvent être restitués via `POST /api/workers/artifacts/upload`
   et réutilisés ensuite par `binaryArtifactId`.

### 11.5 Limites et protections des workers

- Jeton obligatoire (`JEDI_WORKER_TOKEN`), vérifié en porteur et haché en base.
- `cap_drop: ALL`, `no-new-privileges`, limites CPU/mémoire/PID, `tmpfs` borné.
- Worker pwn : lecture seule, `SYS_PTRACE` uniquement (nécessaire à gdb/valgrind/AFL++).
- Réseau interne pour le worker pwn dans le compose racine ; accès Internet seulement si la
  configuration locale l'ouvre (ici, hôte).
- Les outils installés à la demande vivent dans un volume persistant (`/home/jedi/tools`),
  sans root, sans `apt`.

---

## 12. Le bac à sable local (Système 1)

Quand Jedi exécute un binaire ou un outil local, il le fait via `sandboxRunner.ts` :

- **Espaces de noms** : `user`, `pid`, `ipc`, `mount`, et `net` selon la politique.
- **Système de fichiers** : la cible est montée en **lecture seule** (0444) à un chemin fixe ;
  le reste de l'hôte n'est pas exposé.
- **Réseau** : coupé par défaut (`CLONE_NEWNET`). `JEDI_SANDBOX_NETWORK=full` (alias `host`,
  `open`, `internet`…) donne la pile réseau de l'hôte mais **conserve** les autres espaces de
  noms, le montage lecture seule, l'environnement assaini et les rlimits. À réserver aux cibles
  de confiance.
- **Environnement** : variables assainies (pas de secret, pas de jeton worker).
- **Ressources** : limites CPU, taille de fichier, nombre de descripteurs (`JEDI_RLIMIT_*`).
- **Fail-closed** : sans `unshare` disponible, Jedi **refuse** d'exécuter, sauf
  `JEDI_ALLOW_UNISOLATED_EXEC=1` explicite.
- **Pas de shell** : les commandes sont exécutées en liste d'arguments, sans interprétation.

Ce que le sandbox **n'est pas** : une machine virtuelle complète. Un code déterminé qui exploite
une faille du noyau peut toujours tenter de sortir ; c'est pourquoi on superpose les defenses
(namespaces, rlimits, réseau coupé, lecture seule, workers dédiés, `cap_drop`). Ce n'est pas une
garantie mathématique, c'est une défense en profondeur.

---

## 13. Sécurité : garanties et modèle de menace

**Garanties visées**
- Confinement par défaut : pas d'exécution sans isolation.
- Dossiers autorisés verrouillés par défaut (dossier courant uniquement, `JEDI_MCP_ALLOWED_ROOTS`
  pour élargir), fichiers `*.env*` interdits en lecture, chemins résolus par `realpath`
  (anti-symlink, anti-évasion).
- Réseau local uniquement par défaut ; adresses metadata/link-local bloquées **même** si
  explicitement autorisées (anti-SSRF).
- Preuves : le registre vérifie que l'extrait cité existe mot pour mot dans la sortie enregistrée.
- Sorties bornées (48 KiB MCP par défaut, `JEDI_MCP_MAX_OUTPUT_BYTES`).
- Jetons : API optionnelle, worker en base haché ; comparaisons à temps constant.
- Pas de secrets envoyés aux processus cibles (environnement enfant nettoyé).

**Modèle de menace**
- Protégé contre : code ou binaire **non fiable** exécuté par l'utilisateur ; erreurs et
  hallucinations du LLM (contrôle par preuves) ; prompt injection des données tierces (skills
  traités comme données, scripts jamais exécutés) ; accès réseau accidentel.
- Non protégé contre : un utilisateur **malveillant de l'hôte** (il contrôle la machine), une
  faille du noyau Linux exploitée depuis le sandbox (défense en profondeur, pas garantie), une
  mauvaise configuration volontaire (`JEDI_ALLOW_UNISOLATED_EXEC=1`, bind public…).

---

## 14. Installation et exploitation

**Prérequis**
- Linux avec `unshare` disponible (pour le sandbox local).
- Node.js 22+ (les images Docker utilisent Node 22).
- Optionnel : Docker + Docker Compose v2 (workers), gdb (tests de crash ; sinon les tests concernés s'ignorent), Ghidra (sinon le worker Docker le fournit), Java 21 (Ghidra local).

**Installation minimale**

```bash
cd ~/Projets/JEDI-OPENCODE
npm install
npm run build          # vérifie TypeScript et compile le serveur MCP
```

**Intégration OpenCode (globale, recommandée)**

```bash
opencode mcp add jedi --global --env JEDI_MCP_MAX_OUTPUT_BYTES=49152 -- node "$PWD/mcp/launch.mjs"
mkdir -p ~/.config/opencode/agents ~/.config/opencode/commands ~/.config/opencode/skills
ln -sfn "$PWD/.opencode/agents/jedi.md" ~/.config/opencode/agents/jedi.md
ln -sfn "$PWD/.opencode/commands/"*.md ~/.config/opencode/commands/
ln -sfn "$PWD/.opencode/skills/jedi-re" ~/.config/opencode/skills/jedi-re
opencode mcp list    # jedi connected
```

**Installation tout-en-un**

```bash
./install.sh --mode all --yes            # Système 1 + Docker/Firecrawl
./install.sh --mode system1 --install-sys-deps --yes
./install.sh --mode system2 --control-url http://IP:3000 --worker-token JETON --yes
# worker/install.sh fait la même chose depuis le dossier worker/ seul (VPS).
```

**Démarrage / arrêt quotidien**

```bash
./scripts/jedi-up.sh      # API + conteneurs (profil pwn inclus si JEDI_PWN_NATIVE_EXEC=true)
./scripts/jedi-down.sh    # arrête tout, conserve les volumes
./scripts/doctor.sh       # diagnostic (permissions .env, jetons, Docker, santé API)
```

**Configuration** : copier `.env.example` → `.env` (chmod 600), puis renseigner les clés LLM et
les options voulues. Aucune clé réelle ne doit être commitée.

---

## 15. Carte du dépôt (chaque fichier a un rôle)

```
JEDI-OPENCODE/
├── package.json              scripts npm (start, test, test:mcp, build, cli, mcp, docker:*)
├── tsconfig.json             configuration TypeScript
├── opencode.json             configuration OpenCode du dépôt : modèle, default_agent, MCP jedi, permissions
├── server.ts                 API HTTP locale (76 routes) : plan de contrôle, artefact, workers, Atlas
├── install.sh                installateur complet (Système 1 + Système 2 Docker)
├── docker-compose.yml        déploiement conteneurisé racine (control, worker, pwn, Firecrawl…)
├── Dockerfile                image du plan de contrôle (jedi-control)
├── metadata.json             métadonnées historiques (nom legacy « SondeLab »)
├── README.md                 démarrage rapide technique
├── README-COMPLET.md         ce document
├── RAPPORT-CORRECTIONS-LIMITES-2026-12-24.md   derniers correctifs des limites d'audit
├── .env / .env.example       configuration locale (jetons, options, chemins)
├── .github/workflows/ci.yml  CI : typecheck, tests, build, validation Compose, rapport d'isolation
├── public/assets/aistudio/   documentation méthodologique de triage des vulnérabilités
│
├── mcp/                      le serveur MCP (la façade que voit l'agent)
│   ├── jedi-mcp-server.ts    point d'entrée du serveur MCP
│   ├── launch.mjs           lanceur rapide (bundle dist si présent, sinon tsx)
│   ├── protocol.ts          cadre JSON-RPC, versions de protocole, tailles de trames
│   ├── security.ts          confinement des chemins, bornes de sortie, registre de preuves
│   ├── jobs.ts              gestion des tâches de fond (cycle de vie, annulation, concurrence)
│   ├── tools.ts             les 19 outils MCP et leurs schémas
│   └── jedi-mcp.test.ts      tests MCP de bout en bout (11 cas)
│
├── cli/jedi.ts              interface en ligne de commande (35 commandes)
│
├── worker/                  Système 2 (conteneurs)
│   ├── jedi-worker.mjs      démon worker : détection de capacités, file, exécution des 15 types de tâches
│   ├── pe_extract.py        extraction statique PE (overlay, LZMA, 7z, Authenticode)
│   ├── Dockerfile           image heavy (toolchains, Wine, Ghidra, Playwright…)
│   ├── Dockerfile.pwn       image pwn (exploitation, noyau, fuzzing, pwn_tools)
│   ├── docker-compose.yml   services workers + Firecrawl + Redis/RabbitMQ/Postgres
│   ├── ghidra/DecompileAll.java  script Ghidra d'export JSON (fonctions, xrefs, chaînes, globales)
│   ├── install.sh           installateur autonome du Système 2 (VPS)
│   └── README.md            documentation workers
│
├── server/                  moteurs d'analyse côté hôte (56 modules)
├── src/                     bibliothèque d'analyse pure (19 modules) et types
├── scripts/                 up/down/doctor, corpus RE, import cyber-skills, test d'isolation
└── .opencode/               configuration de l'agent
    ├── agents/              jedi (principal) + 3 sous-agents de sélection de skills
    ├── commands/            6 raccourcis : triage, audit, diff, fuzz, crash, verif
    └── skills/jedi-re/      SKILL.md, METHODOLOGY.md (v2.0.2), 9 playbooks détaillés
```

**Les 56 modules du dossier `server/`** (moteurs de l'hôte) :

| Module | Rôle |
|---|---|
| `aflFuzzRunner.ts` | Détection des fuzzers, campagnes AFL++/libFuzzer, harnais, statistiques. |
| `astSlicer.ts` | Découpe AST minimale et validation de syntaxe des tests. |
| `atlasCompaction.ts` | Bornes de la vue compacte des graphes Atlas. |
| `atlasDisplayGraph.ts` | Graphe d'affichage paginé (métadonnées bornées). |
| `atlasRoutes.ts` | Routes HTTP des projets Atlas et des recherches. |
| `binaryAnalyzer.ts` | Inspection ELF (en-têtes readelf), presets de binaires intégrés. |
| `binaryDiffer.ts` | Comparaison de binaires (Ghidra ou objdump), signatures CFG. |
| `binaryFuzzTriage.ts` | Triage binaire, campagne de fuzz, déduplication de crashs. |
| `crashTriage.ts` | Motif cyclique De Bruijn, offset de contrôle RIP, verdicts. |
| `cveAnalyzer.ts` | Empreintes de paquets et motifs CWE sémantiques. |
| `deepWebResearch.ts` | Recherche web profonde via Firecrawl. |
| `diagramGenerator.ts` | Schémas factuels générés depuis les résultats réels. |
| `differentialTester.ts` | Test différentiel entre deux implémentations. |
| `fuzzEngine.ts` | Fuzzing guidé par couverture (source), shrinking, corpus. |
| `geminiAnalyzer.ts` | Exploration GPS ponctuelle et génération de tests ciblés. |
| `ghidraRunner.ts` | Exécution Ghidra Headless avec cache projet SHA-256. |
| `heapInspector.ts` | Environnement heap glibc/musl (tcache, safe-linking, hooks). |
| `kernelRunner.ts` | Analyse d'artefacts noyau et boot QEMU-system. |
| `limitations.ts` | Collecte des limites d'un audit et matrice des capacités RE. |
| `llmProvidersRouter.ts` | Fournisseurs et modèles LLM configurés. |
| `mutationTester.ts` | Génération de mutants et exécution en sandbox. |
| `orchestrator.ts` | Pipeline d'audit complet multi-étapes. |
| `protectionInspector.ts` | Détection lecture seule des protections/packers/crypto. |
| `pwnBridge.ts` | Pont pwntools/z3/angr/gadgets/exécution locale. |
| `reKnowledgeBase.ts` | Base de connaissances FTS5, import de skills, bundles. |
| `remoteTarget.ts` | Rejeu distant TCP/SSH avec attentes. |
| `rePlaybooks.ts` | Les 9 playbooks et leur sélection. |
| `reTrajectoryEval.ts` | Extraction et évaluation des trajectoires vérifiées. |
| `sandboxNetworkPolicy.ts` | Politique réseau du sandbox (isolated/full) et arguments `unshare`. |
| `sandboxRunner.ts` | Cœur du sandbox : exécution confinée, rlimits, montages, preuves. |
| `sandboxToolchain.ts` | Provisionnement d'outils et validation des paquets. |
| `sastScanner.ts` | Scan indépendant par motifs (sans LLM). |
| `securityPolicy.ts` | Portes d'exécution native, plafonds d'artefacts, allowlist distante. |
| `settingsManager.ts` | Préférences persistées (`JEDI_PREFERENCES`). |
| `solveOrchestrator.ts` | Preuve de chaîne d'exploitation. |
| `sourceEngine.ts` | Analyse complète d'une base de code source. |
| `storage.ts` | Base SQLite : 17 tables (campagnes, preuves, workers, triage, Atlas, réglages). |
| `streamingBinaryCartographer.ts` | Cartographie binaire depuis le disque, sans tout charger. |
| `subagentDispatcher.ts` | Orchestration des sous-agents serveur (GPS, AST, recherche d'outils, briefing RE). |
| `symbolicSeedHelper.ts` | Aide symbolique Z3/angr ciblée. |
| `toolInstall.ts` | Validation partagée des installations d'outils. |
| `toolResearcher.ts` | Recherche d'outils adaptés à une cible. |
| `treeSitterAst.ts` | Analyse AST via tree-sitter WASM. |
| `urlSafety.ts` | Normalisation d'hôte, fetch HTTP sans SSRF. |
| `webApiSandbox.ts` | Sondes Web exécutées dans le sandbox. |
| `webRouteExtractor.ts` | Détection des routes Web dans le code source. |
| `workerManager.ts` | Jeton worker, recommandations, dispatch, fusion des résultats. |
| `xrefSurfaceAnalyzer.ts` | Surface d'attaque par xrefs et flux de teinte source→sink. |
| `apiToken.ts` | Résolution du jeton API (variable d'environnement ou fichier `api-token` 0600) et génération sûre. |
| `benchmarkMetrics.ts` | Métriques du benchmark (précision/rappel/F1, faux positifs, temps jusqu'au premier crash, IQR). |
| `blackboard.ts` | Blackboard typé : nœuds/arêtes validés, provenance, persistance SQLite, export/import, résumé. |
| `crashClusterer.ts` | Regroupement des crashs par cause racine normalisée (instruction fautive, type d'erreur, origine). |
| `replayVerifier.ts` | Manifeste scellé d'une preuve et comparaison à froid (E1→E2, E3/E4 justifiés). |
| `semgrepAdapter.ts` | Adaptateur Semgrep optionnel (JSON borné) avec repli explicite sur le scanner regex. |
| `skillRetrievalEval.ts` | Évaluation hors-ligne de la récupération des skills (BM25, frontmatter, noms, hybride ; Recall@k, MRR). |
| `structuralDiff.ts` | Delta de contrôles de sécurité entre deux versions de fonction (ajout/retrait de vérifications). |

**Les 19 modules du dossier `src/`** (analyse pure, réutilisable) :

| Module | Rôle |
|---|---|
| `architectureIndex.ts` | Index de graphe : recherche de symboles, sous-graphe k-hops, chemins. |
| `auditLogic.ts` | Validation d'entrée, détection de langage, fusion de couverture, contexte d'architecture, métriques, patch. |
| `binaryUnpacker.ts` | Détection de packers et dépaquetage (UPX, IAT reconstruite…). |
| `carteAdapter.ts` | Conversion du JSON Carte en projet d'architecture. |
| `cfgDeobfuscator.ts` | Récupération de switch, plages de code, analyse CFG. |
| `codebaseAnalyzer.ts` | Cycles Tarjan, métriques de nœuds, rayon d'impact, projet depuis fichiers. |
| `cpuEmulator.ts` | Émulation CPU bornée de PE/ELF avec résolution d'API. |
| `depackCodecs.ts` | Décompresseurs TypeScript purs (LZMA1, aplib, LZMAT) et dé-filtres x86. |
| `dynamicTraceCorrelator.ts` | Parsing et corrélation de traces dynamiques. |
| `elfAnalyzer.ts` | Analyse ELF complète (désassemblage x86/x64, segments, imports…). |
| `exportFormats.ts` | Exports SARIF 2.1.0, JUnit XML, Markdown, script de reproduction. |
| `peAnalyzer.ts` | Analyse PE Windows : sections, entropie, overlay, signature, ressources. |
| `symbolParser.ts` | Symboles PDB 7.0 (MSF) et fichiers texte. |
| `universalBinaryCartographer.ts` | Détection et cartographie WASM, Mach-O, APK/JAR, firmware brut. |
| `workspaceBridge.ts` | Conversion d'un projet Atlas en contexte d'architecture Jedi. |
| `x86Decoder.ts` | Décodeur de longueur x86-32/64 et désassembleur orienté flot de contrôle. |
| `llmProviders.ts` | Catalogue des fournisseurs et modèles LLM. |
| `types/architecture.ts` | Types du graphe d'architecture. |
| `types/audit.ts` | Types des audits, workers, rapports, sessions de triage. |

---

## 16. Les données conservées

Par défaut dans `JEDI_STORE_DIR` (ici `~/.local/share/jedi-opencode`) :

**Les 17 tables créées par `storage.ts`** : `audit_runs` (campagnes), `binary_artifacts`
(fichiers binaires), `cas_objects` et `fuzz_corpus` (corpus de fuzzing adressé par contenu),
`mcp_evidence` (preuves), `worker_nodes` et `worker_jobs` (workers et tâches),
`triage_sessions`, `triage_logs`, `triage_fp_fn`, `triage_clean_closures` (méthode A/B/C),
`atlas_projects`, `atlas_node_codes`, `atlas_display_graphs`, `atlas_ai_renames` (projets Atlas),
`jedi_settings` (préférences), plus `re_knowledge`, son index FTS5 `re_knowledge_fts` et
`re_skill_manifests` (base de connaissances et manifestes déclaratifs des skills), et les tables
propres au Blackboard `blackboard_nodes` / `blackboard_edges` (nœuds et arêtes typés avec provenance).

Ailleurs : `.jedi-store/artifacts/` (binaires téléversés, 0444), `.jedi-store/cas/` (objets
adressés par contenu), `.jedi-store/cyber-skills/` (clone du dépôt de skills),
`.jedi-store/skill-bundles/` (bundles Markdown), `.jedi-store/re-corpus/` (cache du corpus RE).

Rien n'est envoyé à l'extérieur par Jedi lui-même ; les seuls appels externes sont ceux que
vous configurez (fournisseurs LLM pour l'agent, Firecrawl pour la recherche web, dépôt Git pour
les skills, workers distants si `JEDI_CONTROL_URL` pointe ailleurs).

---

## 17. Tests et qualité

| Suite | Commande | État au 25/12/2026 |
|---|---|---|
| Moteurs/outils | `npm test` | **183/183** |
| Serveur MCP (sécurité, protocole, e2e, agents, KB, playbooks, preuve/rejeu, Blackboard, jeton) | `npm run test:mcp` | **16/16** |
| Typage TypeScript | `npx tsc --noEmit` (`npm run lint`) | OK |
| Isolation Docker statique | `npm run test:isolation:static` | **34 OK, 0 échec, 2 skip** (compose de base neutre ; le mode hôte local vit dans un override ignoré) |
| CI GitHub Actions | `.github/workflows/ci.yml` | typecheck + tests + build + validation Compose + rapport d'isolation |

**Ce qui est réellement testé** : confinement des chemins et fichiers sensibles, registre de
preuves (refus d'un extrait inventé), bornes de sortie, cycle de vie des tâches, protocole MCP
de bout en bout, permissions des agents (lecture seule), verrouillage RAG et garde-fous
`close_clean` (dont la règle `unknowns` explicites quand la couverture n'est pas mesurée),
import de la base de connaissances (frontmatter, filtres, bundles, prune), manifestes typés,
Blackboard (validation, déduplication, voisinage, export/import), jeton API par fichier,
rejeu de preuve (E1→E2 déterministe, maintien E1 si non déterministe), environnement enfant
assaini, réseau coupé par défaut, injection de prompt dans un SKILL.md piégé, alignement des
validations serveur/worker, playbooks, SAST et delta structurel.

**Ce qui n'est pas mesuré** : la qualité des réponses du modèle (aucun benchmark de triage
avant/après), l'efficacité réelle des skills sélectionnés, l'exploitabilité des cibles auditées
(ce sont des tests unitaires, pas des exploits réels), et l'interface graphique (il n'y en a pas).

---

## 18. Limites connues et choix assumés (à lire avant de juger)

C'est la liste honnête de ce qui manque ou de ce qui est imparfait aujourd'hui :

1. **Pas de Windows/macOS natif** : tout repose sur Linux. Un PE s'analyse statiquement ou s'émule
   (CPU virtuelle bornée) ou s'exécute sous Wine, mais ce n'est pas un vrai Windows.
2. **Wine n'est pas Windows** : beaucoup d'installeurs fonctionnent avec `/extract`, d'autres non.
   Il faut un écran virtuel (Xvfb), un préfixe 32 bits (~580 Mo) et un timeout généreux.
3. **L'overlay principal de certains installeurs (Advanced Installer, `ADVINSTSFX`) n'est pas
   décodé statiquement** : l'extraction passe par Wine `/extract`. `pe_extract` journalise
   honnêtement chaque tentative infructueuse au lieu de faire semblant.
4. **Ghidra est lent** : 10 minutes de timeout par défaut pour un gros PE ; l'analyse initiale
   d'un binaire de 100 Mo peut rester longue. Le cache par empreinte évite de recommencer.
5. **La méthode A/B/C n'est pas prouvée supérieure** à un triage libre : B et C ne diffèrent pas
   côté serveur, et aucun benchmark avant/après n'existe.
6. **L'efficacité des 88 skills n'est pas mesurée** : on attend un gain de découverte
   d'outils/méthodes et de structuration, pas de capacité d'exécution. Un modèle plus faible
   profite moins d'un catalogue qu'il n'interroge pas.
7. **Les sorties MCP sont plafonnées** (48 KiB par défaut) : c'est voulu pour préserver le
   contexte, mais on ne « charge » jamais tout le catalogue en corps.
8. **Le contexte des sous-agents repart de zéro** : sans la cible en métadonnées et la phase A/B/C
   dans leur consigne, un scout ne sert à rien. La délégation coûte 2 tours de modèle.
9. **Sur cet hôte**, les services Firecrawl ne démarrent pas (`setpriv: setresuid failed` dans
   l'image `redis:7-alpine`) et 2 tests d'isolation statique échouent à cause du
   `network_mode: host` local. Ce sont des problèmes d'environnement préexistants, pas des
   régressions récentes.
10. **Le rejeu à froid (E2) n'est automatique que pour `jedi_run_binary` et `jedi_sandbox_command`** :
    les campagnes de fuzzing, diff-test et crash-offset restent au niveau E1 (observation), et
    E3/E4 exigent une justification manuelle. Un binaire non déterministe (ASLR, horloge, PID)
    restera volontairement E1.
11. **`opencode.json` contient des réglages personnels** (modèle par défaut, chemins absolus,
    `JEDI_SANDBOX_NETWORK=full`, profils pwn activés) : ce ne sont pas des valeurs par défaut sûres
    pour un autre utilisateur. Le dépôt public devrait probablement garder un exemple neutre.
12. **Le nom de package npm reste historique** (`react-example`) même si `metadata.json` a été
    nettoyé : le renommer changerait le lockfile et les scripts qui le référencent.
13. **Deux copies du projet existent sur la machine** (`~/Projets/JEDI-OPENCODE` et
    `~/Projets/Jedi`) : seule la première a été modifiée récemment ; ne pas confondre.
14. **Pas d'interface graphique** : l'usage est OpenCode, le CLI ou l'API HTTP.
15. **Pas d'audit de sécurité externe formel** de Jedi lui-même : le dépôt contient ses propres
    rapports et tests, ce qui ne remplace pas une revue indépendante.

---

## 19. Où votre regard extérieur est le plus utile

Si vous devez critiquer ou prioriser, voici les questions ouvertes où une vue neuve a le plus de valeur :

1. **Méthode** : A/B/C apporte-t-il quelque chose de mesurable par rapport à un triage libre ?
   Faut-il différencier réellement B et C (ex. : parcours entrées d'abord vs fonctions critiques
   d'abord côté serveur), ou supprimer les distinctions artificielles ?
2. **Compétences** : 88 skills importés sans benchmark. Comment mesurer leur apport sans
   surcoût ? Faut-il un test comparatif (même scénario, avec/sans skills, 2 modèles) ?
3. **Contexte** : quel est le bon équilibre entre tout charger (grandes fenêtres) et chercher ?
   Les bundles par sous-domaine sont-ils le bon grain ?
4. **Sécurité** : la politique par défaut est-elle réellement sûre (`JEDI_SANDBOX_NETWORK=full`,
   workers en réseau hôte, jeton API optionnel) ? Le modèle de menace est-il documenté assez
   tôt pour un utilisateur pressé ?
5. **Pédagogie** : ce guide est-il compréhensible sans le code ? Qu'est-ce qui reste obscur ?
6. **Taille du dépôt** : ~60 000 lignes, 48 modules serveur : qu'est-ce qui pourrait être
   simplifié ou regroupé sans perdre de capacité ?
7. **Cohérence** : 18 ou 19 outils ? `opencode.json` personnel ou exemple ? Les deux copies du
   dépôt ?
8. **Utilité réelle** : pour quel utilisateur ce projet est-il le meilleur choix today, et pour
   qui serait-il trop complexe ?

---

## 20. Glossaire complet

**A/B/C** : les trois ordres de travail du triage (confiance d'abord, bruit d'abord, impact d'abord).
**AFL++** : fuzzer guidé par couverture, rapide et robuste.
**agentskills.io** : standard ouvert de fiches de compétences pour agents.
**angr** : framework d'exécution symbolique en Python.
**APK** : paquet d'application Android.
**Artefact / artifactId** : fichier binaire stocké et identifié par Jedi.
**ASan / UBSan** : détecteurs d'erreurs mémoire et de comportement indéfini à la compilation.
**AST** : arbre syntaxique abstrait d'un programme.
**Atlas** : sous-système de projets et de graphes d'architecture de code de Jedi.
**Authenticode** : signature de code Microsoft pour les exécutables Windows.
**Binary diffing** : comparaison de deux versions d'un exécutable pour isoler les changements.
**BM25** : formule de classement des résultats d'une recherche plein texte.
**Bounded emulation (émulation bornée)** : exécution dans un CPU virtuel limité en nombre d'étapes, sans lancer le vrai code sur l'hôte.
**Bundles** : fichiers Markdown concaténant tous les skills d'un sous-domaine.
**Capacité (capability)** : compétence déclarée par un worker (`wine`, `ghidra`, `pwn_tools`…).
**CAS** : stockage adressé par contenu (le nom d'un objet est son empreinte).
**CFG** : graphe de flot de contrôle d'une fonction.
**Checksec** : détection des protections d'un binaire.
**Claim** : réservation d'une tâche dans la file par un worker.
**Clôture « cible saine » (`close_clean`)** : déclaration formelle et contrôlée qu'aucune faille n'a été trouvée dans les zones couvertes.
**Corpus** : ensemble d'entrées de test conservées pour le fuzzing.
**CSRF** : attaque poussant un navigateur authentifié à effectuer une action involontaire.
**Cycle de De Bruijn (motif cyclique)** : motif dont chaque fenêtre est unique, utilisé pour localiser l'offset d'un dépassement.
**Défense en profondeur** : superposition de protections dont aucune n'est supposée parfaite.
**Différentiel (test)** : comparer deux implémentations sur les mêmes entrées pour révéler des divergences.
**Docker** : isolation légère par conteneurs.
**Dump mémoire** : image de la mémoire d'un processus, analysable ensuite.
**Déduplication (dédup)** : regroupement des crashs identiques.
**DWARF** : informations de débogage contenues dans un binaire ELF.
**ELF** : format exécutable Linux.
**Entropie** : mesure du désordre ; proche de 8, elle indique des données compressées ou chiffrées.
**evidenceId** : identifiant d'une preuve réelle enregistrée en base.
**Fail-closed** : en cas de doute ou d'absence de protection, refuser plutôt que continuer.
**Faux positif / faux négatif (FP/FN)** : signalement à tort / faille manquée.
**Firecrawl** : service de recherche et d'exploration web profonde.
**Firmware** : logiciel embarqué d'un appareil.
**Fuzzing** : envoi massif d'entrées mutées pour provoquer et observer des plantages.
**GEF** : extension gdb dédiée à l'exploitation.
**Ghidra** : décompilateur open source de la NSA.
**glibc** : bibliothèque C standard de Linux (`malloc`, `tcache`…).
**GPS** : exploration ponctuelle du graphe d'architecture (`geminiAnalyzer.ts`).
**Harnais (harness)** : petit programme qui alimente une cible en entrées pour le fuzzing.
**Heartbeat** : signal périodique d'un worker pour rester « en ligne ».
**Heap** : mémoire allouée dynamiquement.
**Hook** : point d'interception dans une bibliothèque (`__malloc_hook`…).
**Hot reload** : rechargement de la configuration sans redémarrage.
**IAT** : table d'imports d'un fichier PE.
**Image Docker** : modèle figé à partir duquel on crée un conteneur.
**Imports** : fonctions et services externes utilisés par un binaire.
**Injection de prompt** : instruction malveillante cachée dans des données qu'un agent lit.
**IPC** : communication inter-processus.
**JAR** : archive Java.
**Jeton worker** : secret partagé par les conteneurs worker et le plan de contrôle.
**JSON-RPC** : protocole d'appel à distance en JSON, utilisé par MCP.
**JUnit XML / SARIF** : formats normalisés de rapports de tests / de résultats d'analyse de sécurité.
**K-hop** : voisinage d'un nœud du graphe à distance k.
**Kernel (noyau)** : cœur du système d'exploitation ; ses modules (`.ko`) sont analysables.
**Lease (bail)** : durée pendant laquelle une tâche est réservée à un worker.
**libFuzzer** : fuzzer intégré à LLVM.
**LPE** : élévation de privilèges locale.
**LZMA / XZ / 7z** : formats de compression fréquents dans les installeurs.
**maxBuffer** : plafond de sortie d'un processus enfant (une source de blocages corrigée).
**MCP** : Model Context Protocol, le standard d'outils pour agents.
**MSI** : base d'installation Windows.
**Mutation testing** : vérifier que les tests détectent des erreurs introduites volontairement.
**Namespace** : cloisonnement Linux (montage, réseau, processus, IPC…).
**NIST CSF / MITRE ATT&CK / D3FEND / ATLAS** : référentiels de sécurité, de contre-mesures et de menaces IA.
**objdump** : désassembleur de la suite GNU binutils.
**Offset** : décalage en octets depuis le début d'un fichier ou d'une zone.
**OpenCode** : harnais agentique utilisé dans ce projet.
**osslsigncode** : outil de vérification de signatures de code Windows.
**Overlay** : données ajoutées après les sections d'un PE (archive, installeur, signature).
**Packer** : compresseur / obfuscateur d'exécutables.
**Passe A / B / C** : étapes de la méthode A/B/C.
**PE** : Portable Executable, le format des exécutables Windows.
**PIE / NX / RELRO / canary** : protections binaires (adresse aléatoire, pile non exécutable, table de liaison en lecture seule, valeur sentinelle de pile).
**Playbook** : guide de méthode interne à Jedi (9 guides).
**PoC** : preuve de concept d'exploitation.
**Préfixe Wine** : faux système de fichiers Windows créé par Wine (~580 Mo en 32 bits).
**Preuve (evidence)** : sortie réelle enregistrée, identifiée par `evidenceId`.
**Profil pwn** : ensemble de services Docker dédiés à l'exploitation et au fuzzing.
**Prune** : suppression des entrées devenues obsolètes lors d'un réimport.
**pwntools** : bibliothèque Python d'exploitation binaire.
**QEMU-user / QEMU-system** : émulation d'un binaire d'une autre architecture / d'un système complet.
**RAG** : recherche documentaire pour enrichir la réponse d'un modèle.
**Rapport Verdict** : rapport final structuré produit par `jedi_save_report`.
**rawOutcome** : sortie brute journalisée d'un constat de triage.
**RE (reverse engineering)** : comprendre un binaire à partir de son code machine.
**Read-only (RO)** : non modifiable.
**reKnowledgeBase** : la base SQLite de connaissances de Jedi.
**Rlimit** : limite de ressources imposée à un processus.
**ROP / gadget** : réutilisation d'instructions existantes pour détourner l'exécution.
**Sandbox** : environnement d'exécution confiné.
**SAST** : analyse statique de sécurité, sans exécution.
**Scanner indépendant** : scan SAST par motifs, sans LLM, exigé avant une clôture.
**Seccomp** : filtre d'appels système.
**Session de triage** : état persistant de la méthode A/B/C.
**Shell** : interpréteur de commandes (interdit à l'agent principal dans ce dépôt).
**Shrinking** : réduction d'une entrée qui provoque un crash.
**Signature** : empreinte d'un fichier (ici SHA-256) ou signature cryptographique de code.
**Skill** : fiche de compétence au format agentskills.io.
**SLSA / Sigstore** : chaîne de provenance de build (couverte par un skill importé).
**Source → sink** : chemin d'une entrée non fiable vers une opération dangereuse.
**SQLite WAL** : mode journal de la base locale, permettant des lectures concurrentes.
**Stack (pile)** : zone mémoire d'exécution.
**Staging** : préparation temporaire d'une URL ou de fichiers avant exécution.
**Streaming** : traitement par morceaux, sans tout charger en mémoire.
**Sous-agent (subagent)** : agent secondaire lancé par l'agent principal.
**Symbolique** : raisonnement sur des contraintes plutôt que sur des valeurs concrètes (z3, angr).
**Taint (teinte)** : suivi de l'origine d'une donnée à travers le code.
**tcache / safe-linking** : caches d'allocation de glibc et leur protection des pointeurs.
**Thunk** : petit relais de code vers une fonction importée.
**Timeout** : limite de durée.
**Tool install** : installation d'outils utilisateur dans un volume persistant, sans root.
**Triage** : première analyse rapide et structurée.
**trust_mapping** : phase initiale de la méthode A (cartographie de confiance), où le RAG est verrouillé.
**Typescript / JavaScript / Python / C** : langages sources supportés par les moteurs.
**UAF** : usage après libération (*use-after-free*).
**Unshare** : appel Linux créant les namespaces.
**UPX** : compresseur d'exécutables très répandu.
**URL allowlist** : liste d'hôtes autorisés pour les connexions distantes.
**Verdict** : conclusion d'un audit (Vulnérable / Saine / Inconclusif).
**Volume** : stockage persistant d'un conteneur.
**WAL** : *write-ahead log* de SQLite.
**Wine** : couche de compatibilité Windows sur Linux.
**Worker** : conteneur Docker d'analyse.
**Writeup** : compte rendu d'une recherche.
**W^X / RWX** : mémoire à la fois inscriptible et exécutable (risquée).
**X11 / Xvfb** : serveur d'affichage Linux et sa version virtuelle (nécessaire aux installeurs GUI sous Wine).
**x86 / x86-64** : architectures Intel/AMD.
**Xref (référence croisée)** : qui appelle ou référence quoi.
**XSS / SSRF / SSTI / SQLi / JWT / CORS** : familles de vulnérabilités Web sondées par `web-probe`.
**YARA** : règles de détection par motifs.
**YAML** : format de l'en-tête des skills.
**Z3** : solveur de contraintes.
**ZIP / CAB** : formats d'archives.
**Zone** : module ou partie de cible couverte par un constat de triage.
**7z / LZMA2 / BCJ2** : codecs de compression utilisés par les installeurs.

## 21. Ce qui a changé récemment (pour situer le dépôt)

Quatre commits publiés les 24–25 décembre 2026 :
1. `2f428b6` **fix(worker)** : déblocage de l'audit des gros PE (extraction statique `pe_extract`,
   Wine/Xvfb, plafonds unifiés 1024 Mio, Ghidra 600 s / 64 Mio, objdump streamé).
2. `4cc7ccf` **feat(knowledge)** : compétences cybersécurité (88 skills purement RE, 2 090 entrées),
   catalogue et filtres exacts, durcissement `close_clean`.
3. `4f1cedc` **docs** : rapport de corrections des limites.
4. `f22e82b` **feat** : recentrage RE-only, docs générées, compose neutre, manifestes typés
   (voir le détail ci-dessous).

Travail récent non commité (nuit du 25 décembre 2026) :
- sélection de skills restreinte aux sous-domaines purement RE (**88 skills**, 2 090 entrées) ;
- preuve E0–E4 et `replay_evidence` (manifeste scellé, rejeu à froid) ;
- certificat borné de non-détection pour `close_clean` et planification par score (`plan`) ;
- Blackboard typé (`blackboard_nodes` / `blackboard_edges`, CLI `blackboard`) ;
- SAST Semgrep optionnel, clustering de crashs, delta structurel de patch ;
- benchmark 10 cibles + découverte aveugle (3 oui / 1 partiel / 1 non, 0 faux positif)
  et évaluation de la récupération des skills (Recall@3 frontmatter 0,73 sur 30 requêtes réelles) ;
- jeton API local par défaut et configuration personnelle sortie du suivi Git ;
- rôles `jedi-recon`, `jedi-dynamic`, `jedi-verifier` ;
- corpus réels vérifiés : Juliet/SARD (347 cibles validées : 152 vulnérables + 195 corrigées),
  Linux B (15/15, 15 CVE), Linux A (5/15, 10 skips motivés), Windows/Wine (13 CVE, 2 reproduites,
  10 skips), LAVA-M (4 binaires, 2 265 bugs documentés, 44/44 triggers base64 atteints par AFL++).
  Les preuves sont dans `artifacts/` et les manifestes `bench/real/*/manifest.json` ;
  le détail des limites est dans `docs/RAPPORT-LIMITES.md`.

---

## Annexe A. Les 6 raccourcis OpenCode et les 9 playbooks

**6 commandes** (`.opencode/commands/`, chacune cible l'agent `jedi`) :

| Commande | Ce qu'elle lance |
|---|---|
| `/triage <binaire>` | Triage rapide : protections, risques, outils disponibles. |
| `/audit <fichier> [fonction]` | Audit ciblé hors-ligne dans le sandbox. |
| `/diff <ancien> <nouveau>` | Comparaison de deux versions d'un binaire. |
| `/fuzz <cible> [fonction]` | Campagne bornée de recherche de plantages. |
| `/crash <binaire>` | Reproduction d'un plantage avec preuve vérifiée. |
| `/verif <cible>` | Vérifie qu'un correctif résout réellement le problème (avant/après). |

**9 playbooks** (`.opencode/skills/jedi-re/playbooks/`, v2.0.0) :

| Playbook | Sujet |
|---|---|
| `triage.md` | Triage structuré A/B/C. |
| `protections.md` | Protections et packers (lecture seule). |
| `decompile.md` | Décompilation ciblée. |
| `xrefs.md` | Surface d'attaque par xrefs (sources vers fonctions risquées). |
| `patch_diff.md` | Comparaison de deux versions. |
| `harness_fuzz.md` | Fuzzing guidé par couverture. |
| `differential.md` | Test différentiel entre deux implémentations. |
| `exploit_poc.md` | Rejeu de crash et preuve vérifiée. |
| `report.md` | Vérification, rapport Verdict et clôture « cible saine ». |
