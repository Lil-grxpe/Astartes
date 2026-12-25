# Guide Jedi — comprendre et utiliser Jedi sans ouvrir le code

Jedi est une **boîte à outils de sécurité pour agent IA**. Il s'installe dans
**OpenCode** et lui donne accès à des moteurs d'analyse de code source et de
binaires, à un **bac à sable Linux** pour exécuter du code suspect, à des
**workers Docker** pour les analyses lourdes, et à une **base de connaissances
locale**.

Il sert aux audits autorisés, à la recherche en sécurité, à l'analyse de
malwares, au fuzzing et à la vérification de correctifs. Il ne contourne jamais
de licence, de DRM ou de protection commerciale.

Trois principes guident le projet :

| Principe | En clair |
| --- | --- |
| **Isolation par défaut** | Le code suspect tourne dans un environnement confiné ; si le confinement Linux manque, Jedi refuse d'exécuter (sauf autorisation explicite). |
| **Preuve avant conclusion** | Un rapport ne peut citer une faille qu'avec un identifiant de preuve (`evidenceId`) et un extrait exact d'une exécution réelle. |
| **Tout reste local** | Les audits ne transmettent pas votre code à un service externe ; base, preuves et rapports restent dans une base SQLite sur votre machine. |

Ce que Jedi n'est **pas** : un antivirus en temps réel, un outil de crack ou de
keygen, un système d'exploitation, ni un service en ligne.

## 1. Les trois façons d'utiliser Jedi

### 1.1 Dans OpenCode (usage principal)

OpenCode charge l'agent `jedi`, les raccourcis (`/triage`, `/audit`, `/diff`,
`/fuzz`, `/crash`, `/verif`), le skill `jedi-re` et le serveur MCP Jedi. Le
modèle réfléchit et choisit les outils ; les outils `jedi_*` agissent dans le
sandbox et enregistrent les preuves.

L'agent `jedi` n'a pas de shell direct : il passe par les outils MCP et par la
lecture des fichiers autorisés.

### 1.2 En ligne de commande (sans LLM)

Les mêmes moteurs sont accessibles directement :

```bash
npm run cli -- help
npm run cli -- <commande> [options]
```

Jedi expose 35 commandes CLI (triage, sandbox, fuzzing, comparaison, base de
connaissances, historique…). La liste complète et à jour est dans
[`REFERENCE.md`](REFERENCE.md).

### 1.3 Via l'API locale et les workers Docker

`server.ts` démarre un serveur HTTP optionnel (par défaut sur
`127.0.0.1:3000`) qui sert de **plan de contrôle** : artefacts binaires, file de
tâches, workers, projets Atlas, réglages. Les analyses lourdes (Ghidra, QEMU,
Wine, AFL++, outils pwn, Playwright…) peuvent être déléguées à des conteneurs
Docker appelés **workers**.

```text
OpenCode ──MCP stdio──► serveur MCP Jedi (19 outils)
                              ├── moteurs locaux + sandbox Linux
                              ├── base SQLite locale
                              └── HTTP ──► server.ts ──► workers Docker
```

Les workers sont **optionnels** : sans Docker, les outils locaux et le sandbox
restent utilisables.

## 2. Les 19 outils MCP en un coup d'œil

| Outil | Ce qu'il fait | Exécute du code ? |
| --- | --- | --- |
| `jedi_health` | État du sandbox, des outils, de la politique de sécurité et de la base. | Non |
| `jedi_triage_binary` | Triage statique ELF/PE : protections, imports risqués, packers, indices. | Non |
| `jedi_inspect_source` | Tranche AST d'une fonction ou interrogation d'un graphe d'architecture. | Non |
| `jedi_run_binary` | Exécute un ELF dans le sandbox et retourne un `evidenceId`. | Oui, confiné |
| `jedi_sandbox_command` | Exécute un outil de diagnostic confiné (cible en lecture seule). | Oui, confiné |
| `jedi_find_crash_offset` | Lance la cible sous gdb avec un motif cyclique pour trouver l'offset de contrôle. | Oui, confiné |
| `jedi_list_gadgets` | Énumère les gadgets ROP d'un binaire ELF. | Non |
| `jedi_analyze_ghidra` | Décompilation Ghidra ciblée avec cache persistant. | Non |
| `jedi_xref_surface` | Cartographie des références croisées et de l'atteignabilité source→sink. | Non |
| `jedi_diff_binaries` | Compare deux versions d'un binaire (patch diffing). | Non |
| `jedi_fuzz` | Fuzzing guidé par couverture : détection, harnais, source, AFL++, libFuzzer. | Oui, confiné |
| `jedi_diff_test` | Test différentiel de deux implémentations sur un même corpus. | Oui, confiné |
| `jedi_symbolic_and_pwn` | Outils groupés : Z3/angr, heap, noyau QEMU, pwntools, rejeu distant. | Selon le mode |
| `jedi_audit_and_verify` | Audit complet hors-ligne, vérification de correctif, mutation testing, sondes Web. | Oui, confiné |
| `jedi_knowledge` | Recherche et catalogue de la base de connaissances, imports, exports. | Non |
| `jedi_save_report` | Enregistre un rapport vérifié et produit Markdown, SARIF et JUnit XML. | Non |
| `jedi_job` | Gère les tâches de fond (`async: true`) : liste, statut, annulation. | Non |
| `jedi_worker` | Délègue aux conteneurs Docker et gère l'installation d'outils. | Sur worker |
| `jedi_triage_session` | Pilote la méthode A/B/C : journal, budget, scan indépendant, clôture. | Non |

`jedi_save_report` **exige** un `evidenceId` et un extrait exact présent dans la
sortie réelle enregistrée. Les descriptions complètes sont générées dans
[`REFERENCE.md`](REFERENCE.md).

## 3. La méthode A/B/C en bref

Un audit sans méthode dérive. La méthode A/B/C impose un ordre de travail, des
lots bornés et un journal.

| Méthode | Ordre de travail | Quand l'utiliser |
| --- | --- | --- |
| **A — Confiance d'abord** (défaut) | Frontière de confiance, puis fonction et entrée en parallèle. | Code lisible, API structurée, documentation disponible. |
| **B — Bruit d'abord** | Entrée, puis fonction, puis confiance : chercher ce qui plante avant de remonter. | Binaire obfusqué ou code natif opaque. |
| **C — Impact d'abord** | Fonction critique, puis confiance, puis entrée. | Cible métier connue (paiement, admin, export), budget réduit. |

Points clés :

- Les points d'entrée sont traités **par lots de 5 maximum**.
- Une session démarre avec `jedi_triage_session(action: "start")`, méthode A et
  budget par défaut de 15 minutes.
- En méthode A, pendant la phase `trust_mapping`, la recherche générale dans la
  base et le registre FP/FN sont **verrouillés** pour éviter l'ancrage précoce.
  Exception : le catalogue des compétences et la recherche limitée à
  `category: "cyber-skill"` restent ouverts.
- `advance` valide un lot et débloque le reste du RAG ; en cas de budget dépassé
  ou de blocage, `advance` peut basculer en méthode B ou C avec une raison.
- `log` journalise chaque constat (zone, entrée, résultat, notes, preuve).
- `sast_scan` lance un scan indépendant par motifs, sans LLM.
- `close_clean` (clôture « cible saine ») est refusé si la session est encore en
  `trust_mapping`, si rien n'a été journalisé ou couvert, ou si le scan
  indépendant n'a pas tourné.
- Le registre FP/FN (`record_fp_fn`, `list_fp_fn`) garde la trace des faux
  positifs et faux négatifs.

Limites assumées : les méthodes B et C ne diffèrent pas côté serveur (même phase
d'analyse, mêmes contrôles) et aucun benchmark ne prouve encore que A/B/C fait
mieux qu'un triage libre. C'est une discipline de raisonnement.

## 4. La base de connaissances

Jedi embarque une base locale **SQLite FTS5** (recherche plein texte, sans
embeddings ni service externe). Elle combine :

- des **fiches curatées** internes (RE, exploitation, fuzzing, patch diffing,
  Z3/angr, Ghidra, pwntools, ABI…) ;
- un **corpus RE public optionnel**, téléchargé par `./scripts/fetch-re-corpus.sh`
  et mis en cache hors dépôt ;
- des **compétences cybersécurité** au format agentskills.io, importées depuis
  un dépôt public par `./scripts/import-cyber-skills.sh`. La sélection se fait
  par sous-domaine et suit les mises à jour du dépôt ; les scripts contenus
  dans les skills sont traités comme des **données** et ne sont jamais exécutés.

Accès :

- côté agent : `jedi_knowledge` (`search`, `catalog`, `import_md`, etc.) ;
- côté CLI : `npm run cli -- re-kb "requête"`, `--catalog`, `--subdomain`,
  `--tags`, `--cat`, `--import`, `--import-dir`, `--export-skills`… ;
- les résultats sont bornés (limite par défaut 4, maximum 12 en recherche
  générale, catalogue jusqu'à 300) et les sorties MCP sont plafonnées à 48 KiB
  par défaut (`JEDI_MCP_MAX_OUTPUT_BYTES`).

Le clone du dépôt de skills vit dans `.jedi-store/cyber-skills` (hors Git). Le
script d'import régénère aussi des **bundles Markdown par sous-domaine** dans
`.jedi-store/skill-bundles/`, lisibles directement par les sous-agents dédiés.

## 5. Installation minimale

Prérequis : Linux avec `unshare` (sandbox local), Node.js 22 ou plus récent.
Optionnels : Docker + Compose v2 (workers), gdb (tests de crash), Java/Ghidra
(sinon le worker Docker fournit Ghidra).

```bash
cd ~/Projets/JEDI-OPENCODE
npm install
npm run build        # vérifie TypeScript et compile le serveur MCP
```

Intégration globale dans OpenCode :

```bash
opencode mcp add jedi --global \
  --env JEDI_MCP_MAX_OUTPUT_BYTES=49152 -- node "$PWD/mcp/launch.mjs"

mkdir -p ~/.config/opencode/agents ~/.config/opencode/commands ~/.config/opencode/skills
ln -sfn "$PWD/.opencode/agents/jedi.md" ~/.config/opencode/agents/jedi.md
ln -sfn "$PWD/.opencode/commands/"*.md ~/.config/opencode/commands/
ln -sfn "$PWD/.opencode/skills/jedi-re" ~/.config/opencode/skills/jedi-re

opencode mcp list    # doit afficher : jedi connected
```

Dans l'interface OpenCode, choisir l'agent avec `/agents` → **Jedi** ou
`Shift+Tab`. En ligne de commande : `opencode run --agent jedi "..."`.

Workers Docker (facultatifs) :

```bash
npm run docker:up          # API locale + worker standard
npm run docker:up:pwn      # ajoute le worker pwn (profil isolé)
npm run docker:doctor      # diagnostic
npm run docker:down        # arrêt
```

Configuration : copier `.env.example` vers `.env` (`chmod 600`), puis adapter
les valeurs. Ne jamais mettre de vraie clé dans le dépôt.

Réglages importants :

- `JEDI_MCP_ALLOWED_ROOTS` : vide = accès limité au dossier de travail courant.
- `JEDI_MCP_MAX_OUTPUT_BYTES` : plafond des sorties MCP (défaut 49152 octets).
- `JEDI_ALLOW_UNISOLATED_EXEC` : laisser vide (refus sans isolation Linux).
- `JEDI_SANDBOX_NETWORK` : `isolated` par défaut (réseau coupé) ; `full` ouvre
  le réseau de l'hôte tout en gardant les autres protections.
- `JEDI_ALLOWED_REMOTE_HOSTS` : vide = adresses locales uniquement.
- `JEDI_WORKER_TOKEN` : jeton partagé entre le plan de contrôle et les workers.

## 6. Commandes utiles

```bash
# Vérifications et documentation générée
npm run lint
npm run build
npm run reference:generate   # régénère REFERENCE.md depuis les sources
npm run reference:check      # échoue si REFERENCE.md est obsolète
npm run cli -- health

# CLI : exemples représentatifs (35 commandes au total)
npm run cli -- triage <binaire>
npm run cli -- audit <fichier> --fn <fonction>
npm run cli -- fuzz <fichier> --fn <fonction>
npm run cli -- sandbox-exec <fichier> --cmd <outil>
npm run cli -- crash <binaire> --cyclic
npm run cli -- gadgets <binaire>
npm run cli -- ghidra <binaire> --fn <fonction>
npm run cli -- re-kb "ghidra"
npm run cli -- re-kb --catalog --subdomain malware-analysis
npm run cli -- runs
npm run cli -- corpus

# Base de connaissances
./scripts/import-cyber-skills.sh --list
./scripts/import-cyber-skills.sh
./scripts/fetch-re-corpus.sh

# Tests et exploitation
npm test
npm run test:mcp
npm run test:isolation:static
./scripts/doctor.sh
```

Les commandes OpenCode prêtes à l'emploi : `/triage <binaire>`,
`/audit <fichier> [fonction]`, `/diff <ancien> <nouveau>`,
`/fuzz <cible> [fonction]`, `/crash <binaire>`, `/verif <cible>`.

## 7. Où vont les données

- Base SQLite locale (`JEDI_STORE_DIR`, par défaut
  `~/.local/share/jedi-opencode`) : campagnes, preuves, workers, sessions de
  triage, projets Atlas, réglages et base de connaissances.
- `.jedi-store/` : artefacts binaires, corpus, clone des skills et bundles.
- Les seuls appels externes sont ceux que vous configurez : fournisseur LLM de
  l'agent, Firecrawl pour la recherche web, dépôt Git des skills, ou un serveur
  de contrôle distant si `JEDI_CONTROL_URL` est renseigné.

## 8. Limites honnêtes

1. **Linux uniquement** : pas de support natif Windows/macOS. Un PE s'analyse
   statiquement, s'émule en CPU virtuelle bornée ou s'exécute sous Wine.
2. **Le sandbox n'est pas une machine virtuelle** : c'est une défense en
   profondeur (namespaces, montage lecture seule, réseau coupé par défaut,
   rlimits, environnement assaini). Une faille du noyau reste théoriquement
   exploitable.
3. **Wine n'est pas Windows** : certains installeurs fonctionnent avec
   `/extract`, d'autres non ; il faut parfois Xvfb et un délai généreux.
4. **Ghidra est lent** : le timeout par défaut est de 10 minutes par gros
   binaire ; le cache par empreinte évite de recommencer.
5. **La méthode A/B/C n'est pas benchmarkée** : B et C partagent les mêmes
   contrôles serveur ; aucune mesure ne prouve un gain face à un triage libre.
6. **L'apport des compétences n'est pas mesuré** : le catalogue aide à trouver
   méthodes et outils, mais aucun benchmark avant/après n'existe.
7. **Les sorties MCP sont plafonnées** (48 KiB par défaut) : c'est volontaire
   pour préserver le contexte, mais un catalogue entier ne tient pas en une
   réponse.
8. **Accès fichiers verrouillé par défaut** : seul le dossier de travail courant
   est autorisé tant que `JEDI_MCP_ALLOWED_ROOTS` n'est pas élargi.
9. **Les workers demandent Docker** : sans eux, Ghidra, QEMU, Wine, Playwright
   et les toolchains lourdes peuvent manquer sur l'hôte.
10. **Pas d'interface graphique** ni d'audit de sécurité externe formel de Jedi
    lui-même : l'usage passe par OpenCode, le CLI ou l'API HTTP.
11. **Documentation à surveiller** : `REFERENCE.md` est généré et contrôlé en
    CI ; les autres documents (dont `README.md`) sont rédigés à la main et
    peuvent retarder sur les compteurs (par exemple 18 au lieu des 19 outils).

## 9. Pour aller plus loin

- [`README.md`](README.md) — démarrage rapide technique.
- [`README-COMPLET.md`](README-COMPLET.md) — vue d'ensemble détaillée, glossaire,
  architecture et limites.
- [`REFERENCE.md`](REFERENCE.md) — liste générée des 19 outils MCP, des 35
  commandes CLI et des routes HTTP.
- `.opencode/skills/jedi-re/` — méthode et 9 playbooks d'analyse.
