# Jedi — Serveur d’outils MCP pour OpenCode (avec sandbox isolé)

Jedi expose ses moteurs d’analyse de code et de binaires, son bac à sable isolé et ses workers Docker directement à **OpenCode**, sans application de bureau.

## Intégration directe dans OpenCode (obligatoire)

L’agent Jedi doit être **intégré directement dans OpenCode au niveau global** (`~/.config/opencode/`), et pas seulement chargé depuis le dossier du dépôt. Depuis n’importe quel projet, OpenCode doit voir l’agent `jedi`, les commandes `/triage`, `/audit`, etc., le skill `jedi-re` et le serveur MCP `jedi`.

```bash
npm install
npm run build      # Vérifie le code et prépare le démarrage rapide
```

1. Déclarer le serveur MCP dans la configuration globale d’OpenCode :

```bash
opencode mcp add jedi --global --env JEDI_MCP_MAX_OUTPUT_BYTES=49152 -- node "$PWD/mcp/launch.mjs"
```

2. Exposer globalement l’agent, les commandes et le skill (symlinks pour suivre les mises à jour du dépôt) :

```bash
mkdir -p ~/.config/opencode/agents ~/.config/opencode/commands ~/.config/opencode/skills
ln -sfn "$PWD/.opencode/agents/jedi.md" ~/.config/opencode/agents/jedi.md
ln -sfn "$PWD/.opencode/commands/"*.md ~/.config/opencode/commands/
ln -sfn "$PWD/.opencode/skills/jedi-re" ~/.config/opencode/skills/jedi-re
```

3. Vérifier l’intégration :

```bash
opencode mcp list                              # jedi connected
opencode run --agent jedi "Réponds exactement: JEDI OK"
```

Dans OpenCode (TUI), l’agent se choisit avec `/agents` → **Jedi** ou `Shift+Tab`. `opencode --agent jedi` n’est pas valide en OpenCode V2 : utiliser `/agents` dans l’interface ou `opencode run --agent jedi ...` en ligne de commande. Le `opencode.json` du dépôt charge aussi `default_agent: "jedi"` et le serveur MCP local quand OpenCode est lancé directement dans ce dossier.

OpenCode charge `opencode.json` (via `mcp/launch.mjs` pour un démarrage instantané), les **19 outils isolés**, le profil d’agent `jedi` et les guides de méthode.

Tes réglages personnels (modèle, chemins locaux, options sensibles) vivent dans `opencode.json`, ignoré par Git ; `opencode.example.json` fournit un modèle neutre à copier.

L’agent `jedi` peut aussi s’appuyer sur les **sous-agents OpenCode** (`explore`, `general`, etc.) pour l’exploration et les recherches ciblées : les sous-agents ne doivent jamais exécuter de cible hors du sandbox Jedi, et chaque faille rapportée par `jedi_save_report` exige toujours un `evidenceId` et un `pocExcerpt` issus d’une exécution réelle de la session via les outils `jedi_*`.

Il peut également **créer ses propres sous-agents** en écrivant un fichier Markdown V2 dans `.opencode/agents/<nom>.md` (ou `~/.config/opencode/agents/<nom>.md`), avec `description`, `mode: subagent` et des permissions restrictives (`shell`/`edit`/`browser`/`subagent` refusés par défaut), puis les lancer via l’outil `subagent` — OpenCode recharge la configuration à chaud.

## Commandes prêtes à l’emploi dans OpenCode

- `/triage <binaire>` — Analyse rapide (protections, risques, outils disponibles)
- `/audit <fichier> [fonction]` — Audit ciblé hors-ligne dans le bac à sable
- `/diff <ancien> <nouveau>` — Comparaison de deux versions d’un binaire
- `/fuzz <cible> [fonction]` — Campagne bornée de recherche de plantages
- `/crash <binaire>` — Reproduction d’un plantage avec preuve vérifiée
- `/verif <cible>` — Vérification avant/après qu’un correctif résout vraiment un problème

## Ce que contient ce dépôt

- `mcp/` — Serveur MCP Jedi (19 outils contrôlés, lanceur rapide, verrouillage des dossiers par défaut, bilan de démarrage complet, preuves conservées dans la base locale même après redémarrage, file de tâches longues, pont Docker local ou distant avec annulation et tests).
- `opencode.example.json` — Modèle neutre de configuration OpenCode (`default_agent: "jedi"`, serveur MCP local relatif, permissions des 19 outils) ; copiez-le vers `opencode.json` (ignoré par Git) pour vos réglages personnels.
- `.opencode/agents/jedi.md` — Profil d’agent Jedi (commandes directes bloquées : tout passe par les outils isolés) ; à lier/déclarer globalement dans `~/.config/opencode/agents/`.
- `.opencode/commands/` — Les 6 raccourcis décrits ci-dessus ; à lier globalement dans `~/.config/opencode/commands/`.
- `.opencode/skills/jedi-re/` — Index et **9 guides détaillés** (`playbooks/*.md`), vérifiés automatiquement par les tests ; à lier globalement dans `~/.config/opencode/skills/`.
- `server/` et `src/` — Moteurs d’analyse, sandbox isolé, base locale, fuzzing, comparaison de binaires, triage et pont Ghidra/pwn.
- `server.ts` — API serveur locale optionnelle pour les workers Docker distants.
- `cli/jedi.ts` — Outil en ligne de commande.
- `worker/` — Conteneurs Docker pour les analyses lourdes (Ghidra, QEMU, Wine, AFL++, pwn). Par défaut, `worker/docker-compose.yml` est neutre : pont `firecrawl_net`, API exposée sur `127.0.0.1:3002` et worker pwn isolé sur `pwn_net` interne. Sur cet hôte (Wi-Fi bloquant le trafic entre ponts Docker, TTL 1 côté routeur), le compromis `network_mode: host` vit uniquement dans les `docker-compose.override.yml` locaux ignorés par Git ; les scripts de lancement les chargent automatiquement s'ils existent.
- `scripts/` — Scripts de démarrage, arrêt, diagnostic (`doctor.sh`), téléchargement du corpus et tests d’isolation.

## Réglages importants (`.env`)

Ne mets jamais tes vraies clés dans le dépôt. Copie `.env.example` vers `.env` si besoin :

- `JEDI_MCP_ALLOWED_ROOTS=` — Si vide, Jedi est **verrouillé par défaut au seul dossier de travail courant**. Ajoute d’autres dossiers (séparés par des virgules) seulement si nécessaire.
- `JEDI_MCP_MAX_OUTPUT_BYTES=49152` — Évite qu’une grosse sortie ne sature OpenCode.
- `JEDI_API_TOKEN=` — Jeton API local prioritaire ; s’il est vide, Jedi lit `$JEDI_STORE_DIR/api-token` (défaut `.jedi-store/api-token`, fichier 0600 généré par `install.sh` et `scripts/jedi-up.sh`). `/api/health` n’expose que le booléen `apiTokenRequired`, jamais le jeton.
- `JEDI_ALLOW_UNISOLATED_EXEC=` — **Laisser vide** (refuse d’exécuter un binaire si l’isolation Linux n’est pas disponible).
- `JEDI_SANDBOX_NETWORK=` — `isolated` par défaut : le sandbox local coupe Internet via `unshare(CLONE_NEWNET)`. Mettre `full` pour donner au sandbox local l’accès Internet complet de l’hôte tout en conservant les namespaces user/pid/ipc/mount, le montage RO, l’environnement assaini et les rlimits. À réserver aux cibles de confiance : le code exécuté partage alors la pile réseau de l’hôte.
- `JEDI_PWN_NATIVE_EXEC=` — **Laisser vide** sauf dans un conteneur isolé dédié.
- `JEDI_WINE_PE_EXEC=` — Active uniquement `wine_pe` (Wine dans le conteneur worker isolé) sans débloquer les autres jobs natifs. Repli sur `JEDI_PWN_NATIVE_EXEC` si vide.
- `JEDI_MAX_ARTIFACT_MB=` (ou `JEDI_MAX_UPLOAD_MB=`) — Plafond unifié d’un artefact binaire (MCP, plan de contrôle, worker), défaut 1024 Mio. Les gros fichiers passent en streaming via `POST /api/artifacts/upload` puis `binaryArtifactId`, sans être encodés en base64 dans le JSON.
- `JEDI_GHIDRA_TIMEOUT_MS=` (défaut 600000, max 1800000) et `JEDI_GHIDRA_MAX_BUFFER_MB=` (défaut 64) — Bornes de `analyzeHeadless` sur les gros binaires.
- `JEDI_WINE_TIMEOUT_MS=` (défaut 120000), `JEDI_PE_EXTRACT_TIMEOUT_MS=` (défaut 300000), `JEDI_PE_EXTRACT_MAX_MB=` (défaut 1024) — Bornes des jobs `wine_pe` et `pe_extract`.
- `JEDI_OBJDUMP_TIMEOUT_MS=` (défaut 120000) — Timeout du fallback objdump (désormais streamé, sans plafond `maxBuffer`).
- `JEDI_ALLOWED_REMOTE_HOSTS=` — **Laisser vide** (adresse locale uniquement par défaut).
- `JEDI_CONTROL_URL=` — Optionnel : renseigne l’adresse d’un serveur Jedi distant pour y envoyer les tâches Docker.
- `JEDI_CYBER_SKILLS_REPO=` / `JEDI_CYBER_SKILLS_REF=` — Dépôt et branche/tag/commit de la base de compétences cybersécurité (défaut : `https://github.com/Lil-grxpe/Anthropic-Cybersecurity-Skills.git`, branche `main`). Voir « Base de connaissances cybersécurité » ci-dessous.

### Base de connaissances cybersécurité (skills agentskills.io)

Jedi peut indexer les compétences du dépôt public `Anthropic-Cybersecurity-Skills` (818 skills,
Apache-2.0 ; amont d'origine : `mukul975/Anthropic-Cybersecurity-Skills`, le dépôt configuré
pouvant être un fork) dans sa base SQLite FTS5 (`re_knowledge`, catégorie `cyber-skill`). **Aucune liste de
skills n’est figée** : la sélection se fait par sous-domaine
(`DEFAULT_CYBER_SKILL_SUBDOMAINS` dans `server/reKnowledgeBase.ts`), donc les mises à jour du
dépôt sont reprises à chaque exécution. Par défaut, seuls les sous-domaines **purement RE** sont
retenus : `malware-analysis`, `digital-forensics`, `hardware-firmware-security`,
`firmware-analysis`, `firmware-security`, `offensive-security` (88 skills aujourd’hui, soit
2 090 entrées FTS5). Les domaines périphériques (`red-teaming`, `penetration-testing`,
`endpoint-security`, `container-security`, `supply-chain-security`, `cryptography`,
`mobile-security`, `purple-team`…) sont exclus par défaut et restent importables à la demande
via `--subdomains`. Les scripts fournis par les skills ne sont jamais exécutés par Jedi : ce sont
des données de référence.

```bash
./scripts/import-cyber-skills.sh --list     # aperçu de la sélection (n’écrit rien)
./scripts/import-cyber-skills.sh            # clone/actualise le dépôt, importe et prune les entrées obsolètes
./scripts/import-cyber-skills.sh --all      # importe tous les sous-domaines
./scripts/import-cyber-skills.sh --subdomains malware-analysis,digital-forensics
./scripts/import-cyber-skills.sh --no-bundles        # sans régénérer les bundles Markdown
npm run cli -- re-kb --catalog --subdomain malware-analysis        # catalogue des skills indexés
npm run cli -- re-kb "ghidra" --cat cyber-skill --subdomain malware-analysis  # recherche filtrée
npm run cli -- re-kb --export-skills .jedi-store/cyber-skills/skills --bundle-dir .jedi-store/skill-bundles
```

Le script régénère aussi des **bundles Markdown par sous-domaine** dans `.jedi-store/skill-bundles/`
(`index.md` + `<sous-domaine>.md`) : un sous-agent à grand contexte (`jedi-skill-scout-deep`) peut
lire un sous-domaine entier (~400 Ko) en quelques lectures disque, sans passer par le plafond de
48 KiB des sorties MCP.

Côté agent : `jedi_knowledge(action: "catalog")` (index complet, accessible dès le début, même en Passe A) et
`jedi_knowledge(action: "search", category: "cyber-skill", tags: ["<sous-domaine>"], query: "…")`
(filtres exacts `tags`/`subdomain`, ET logique). Prendre tout le reste du RAG général reste verrouillé
pendant la Passe A (`trust_mapping`) afin d’éviter l’ancrage avant la cartographie de confiance.

Le clone local vit dans `.jedi-store/cyber-skills` (hors dépôt Git). Chaque entrée conserve
sa provenance (`source = <url>@<commit court>:skills/<nom>/SKILL.md`), ses tags (sous-domaine,
MITRE ATT&CK, NIST CSF) et sa licence.

Un skill peut aussi fournir un **manifeste déclaratif optionnel** dans son frontmatter YAML :
`required_capabilities`, `input_types`, `allowed_tools`, `success_oracle`, `known_failure_modes`.
Ces champs sont exposés par le catalogue (`action: "catalog"`, CLI `re-kb --catalog`) sous les clés
camelCase `requiredCapabilities`, `inputTypes`, `allowedTools`, `successOracle`,
`knownFailureModes`, et omis (`undefined`) quand le skill ne les déclare pas. Ce sont des
**métadonnées déclaratives fournies par le skill, jamais des instructions exécutées** : Jedi ne
déclenche aucun outil ni aucune exécution sur leur base, elles ne sont pas indexées dans le corps
FTS. `requiredCapabilities` est purement informatif : il indique des capacités worker/sandbox
souhaitables (ex. `wine`, `ghidra`, `pwn_tools`, `pe_extract`) que l’agent doit croiser avec
`jedi_health` pour vérifier ce qui est réellement disponible. Normalisation au parsing : listes
tronquées à 24 éléments, 200 caractères maximum par élément (les scalaires sont acceptés et
normalisés en tableau à un élément ; `successOracle` reste une chaîne courte).

## Commandes utiles

```bash
npm run build                 # Vérifie TypeScript et compile le lanceur rapide OpenCode
npm run build:mcp             # Compile uniquement le serveur MCP
npm run mcp                   # Démarre le serveur MCP Jedi (lancé automatiquement par OpenCode)
npm run test:mcp              # Lance les tests MCP, sécurités, persistance, commandes et guides
npm test                      # Lance les tests des moteurs Jedi (les tests gdb s’ignorent s’il est absent)
npm run lint                  # Vérifie la cohérence TypeScript
npm run test:isolation:static # Vérifie la configuration d’isolation Docker
```

### Workers Docker optionnels

```bash
npm run docker:up             # API locale + worker standard
npm run docker:up:pwn         # Ajoute le worker isolé avancé (nécessite GHIDRA_SHA256)
npm run docker:doctor         # Diagnostic Docker
npm run docker:down           # Arrêt des conteneurs
```

## Garanties de sécurité

- **Dossiers verrouillés par défaut** : sans réglage particulier, Jedi ne peut lire que le dossier de travail courant et bloque les fichiers sensibles (`.env`, clés SSH, base interne, liens symboliques détournés).
- **Isolation stricte** : toute exécution dynamique vérifie l’isolation Linux (namespaces) et refuse de démarrer sinon. Le sandbox local bloque Internet par défaut (`CLONE_NEWNET`) ; `JEDI_SANDBOX_NETWORK=full` ouvre explicitement le réseau hôte sans retirer les autres namespaces ni la cible RO.
- **Preuves vérifiées et conservées** : un rapport ne peut signaler un problème qu’avec un extrait exact issu d’une vraie exécution enregistrée dans la base locale (conservée même si OpenCode redémarre).
- **Hors-ligne par défaut** : les audits locaux ne transmettent pas ton code vers un service externe.
- **Tâches longues maîtrisées** : les analyses lourdes tournent en arrière-plan (`jedi_job`) ou sur les conteneurs Docker locaux/distants (`jedi_worker`, avec suivi et annulation).
- **Transparence** : le bilan de démarrage (`jedi_health`) liste clairement ce qui est prêt, ce qui manque et comment le corriger.
