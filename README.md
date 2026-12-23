# Jedi — Serveur d’outils MCP pour OpenCode (avec sandbox isolé)

Jedi expose ses moteurs d’analyse de code et de binaires, son bac à sable isolé et ses workers Docker directement à **OpenCode**, sans application de bureau.

## Démarrer avec OpenCode

```bash
npm install
npm run build      # Vérifie le code et prépare le démarrage rapide
opencode --agent jedi
```

OpenCode charge automatiquement `opencode.json` (via `mcp/launch.mjs` pour un démarrage instantané), les **18 outils isolés**, le profil d’agent `jedi` et les guides de méthode.

## Commandes prêtes à l’emploi dans OpenCode

- `/triage <binaire>` — Analyse rapide (protections, risques, outils disponibles)
- `/audit <fichier> [fonction]` — Audit ciblé hors-ligne dans le bac à sable
- `/diff <ancien> <nouveau>` — Comparaison de deux versions d’un binaire
- `/fuzz <cible> [fonction]` — Campagne bornée de recherche de plantages
- `/crash <binaire>` — Reproduction d’un plantage avec preuve vérifiée
- `/verif <cible>` — Vérification avant/après qu’un correctif résout vraiment un problème

## Ce que contient ce dépôt

- `mcp/` — Serveur MCP Jedi (18 outils contrôlés, lanceur rapide, verrouillage des dossiers par défaut, bilan de démarrage complet, preuves conservées dans la base locale même après redémarrage, file de tâches longues, pont Docker local ou distant avec annulation et tests).
- `opencode.json` — Configuration OpenCode avec une règle explicite pour chacun des 18 outils.
- `.opencode/agents/jedi.md` — Profil d’agent Jedi (commandes directes bloquées : tout passe par les outils isolés).
- `.opencode/commands/` — Les 6 raccourcis décrits ci-dessus.
- `.opencode/skills/jedi-re/` — Index et **9 guides détaillés** (`playbooks/*.md`), vérifiés automatiquement par les tests.
- `server/` et `src/` — Moteurs d’analyse, sandbox isolé, base locale, fuzzing, comparaison de binaires, triage et pont Ghidra/pwn.
- `server.ts` — API serveur locale optionnelle pour les workers Docker distants.
- `cli/jedi.ts` — Outil en ligne de commande.
- `worker/` — Conteneurs Docker isolés pour les analyses lourdes (`pwn_net` fermé, services internes Firecrawl hors du réseau hôte).
- `scripts/` — Scripts de démarrage, arrêt, diagnostic (`doctor.sh`), téléchargement du corpus et tests d’isolation.

## Réglages importants (`.env`)

Ne mets jamais tes vraies clés dans le dépôt. Copie `.env.example` vers `.env` si besoin :

- `JEDI_MCP_ALLOWED_ROOTS=` — Si vide, Jedi est **verrouillé par défaut au seul dossier de travail courant**. Ajoute d’autres dossiers (séparés par des virgules) seulement si nécessaire.
- `JEDI_MCP_MAX_OUTPUT_BYTES=49152` — Évite qu’une grosse sortie ne sature OpenCode.
- `JEDI_ALLOW_UNISOLATED_EXEC=` — **Laisser vide** (refuse d’exécuter un binaire si l’isolation Linux n’est pas disponible).
- `JEDI_PWN_NATIVE_EXEC=` — **Laisser vide** sauf dans un conteneur isolé dédié.
- `JEDI_ALLOWED_REMOTE_HOSTS=` — **Laisser vide** (adresse locale uniquement par défaut).
- `JEDI_CONTROL_URL=` — Optionnel : renseigne l’adresse d’un serveur Jedi distant pour y envoyer les tâches Docker.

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
- **Isolation stricte** : toute exécution dynamique vérifie l’isolation Linux et refuse de démarrer sinon.
- **Preuves vérifiées et conservées** : un rapport ne peut signaler un problème qu’avec un extrait exact issu d’une vraie exécution enregistrée dans la base locale (conservée même si OpenCode redémarre).
- **Hors-ligne par défaut** : les audits locaux ne transmettent pas ton code vers un service externe.
- **Tâches longues maîtrisées** : les analyses lourdes tournent en arrière-plan (`jedi_job`) ou sur les conteneurs Docker locaux/distants (`jedi_worker`, avec suivi et annulation).
- **Transparence** : le bilan de démarrage (`jedi_health`) liste clairement ce qui est prêt, ce qui manque et comment le corriger.
