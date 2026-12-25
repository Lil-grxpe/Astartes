# Suivi de la feuille de route d'allègement

> Source : `~/Documents/allegement.md` (hors dépôt). État au 25 décembre 2026.
> **Horizon 3 : différé** (décision utilisateur du 25/12/2026) — non poursuivi pour l'instant.

Légende : `[x]` fait et vérifié · `[~]` en cours / partiel · `[ ]` à faire · `[-]` différé.

## Horizon 1 — Assainir & mesurer

- [x] Documentation scindée : `GUIDE.md` (guide court) + `REFERENCE.md` **auto-généré** par
      `scripts/generate-reference.mjs` (`--check` en CI) couvrant les 19 outils MCP, 35 commandes
      CLI et 79 routes HTTP.
- [x] Défauts neutres : compose de base sans `network_mode: host`, `pwn_net` interne ;
      compromis local dans `docker-compose.override.yml` et `worker/docker-compose.override.yml`
      (ignorés par Git).
- [x] CI d'isolation verte : `npm run test:isolation:static` → 34 pass / 0 fail / 2 skip.
- [x] Nettoyage des noms historiques : `metadata.json` ne contient plus « SondeLab ».
- [x] Config personnelle hors du dépôt : `opencode.json` retiré du suivi Git (conservé sur disque,
      ignoré), `opencode.example.json` neutre fourni.
- [x] Jeton API local par défaut : `server/apiToken.ts` + `scripts/ensure-api-token.sh`,
      fichier `$JEDI_STORE_DIR/api-token` en 0600, lu par le serveur et le client MCP.
- [x] Compétences : attribution de l'amont `mukul975/Anthropic-Cybersecurity-Skills`,
      sélection par sous-domaine purement RE (88 skills), manifestes typés.
- [x] Mini-benchmark de 10 cibles (5 vulnérables contrôlées + 5 saines) : précision 1,00 /
      rappel 1,00 / F1 1,00 en combiné ; statique seul rappel 0,60 (rate UAF et overflow entier),
      dynamique rappel 1,00 ; rapport `artifacts/benchmark-report.json`.
- [x] Évaluation de la récupération des skills sur la vraie base (88 skills) :
      BM25 Recall@3 0,82 / MRR@10 0,78 ; frontmatter complet 0,97 / 0,97 ; hybride 0,88 / 0,89.
      Jeu de requêtes encore « seed à réviser par un humain ».

## Horizon 2 — Preuve & architecture

- [x] Taxonomie de preuve E0–E4 + `replay_verifier` indépendant (`server/replayVerifier.ts`) :
      manifeste scellé (cible, argv, stdin, env assaini, exit/signal, hashes stdout/stderr,
      sandbox, runtime), action `replay_evidence` (E2 si rejeu identique, E1 sinon), E3/E4
      refusés sans justification. Migration SQLite additive et idempotente.
- [x] Certificat borné pour `close_clean` (zones, couverture, budget, unknowns) : colonnes
      `unknowns_json` / `coverage_json` / `budget_spent_json`, export Markdown « Certificat borné
      de non-détection », METHODOLOGY v2.1.0.
- [x] Blackboard SQLite typé (nœuds/arêtes typés + provenance, validation stricte, API,
      export/import, CLI `blackboard`) : `server/blackboard.ts`, tables `blackboard_nodes` /
      `blackboard_edges`.
- [x] Rôles spécialisés : `jedi-recon` (statique), `jedi-dynamic` (exécution isolée),
      `jedi-verifier` (revue adversariale), orchestrateur `jedi`.
- [x] Planification par score unifiée (action `plan` : score pondéré, stratégie A/B/C,
      `pivotSuggested` conditionné au budget) en complément des heuristiques A/B/C.
- [x] SAST sémantique (adaptateur Semgrep avec repli regex explicite) : `server/semgrepAdapter.ts`.
- [~] Ablations complètes (A/B/C, skills, agents, modèle) : harnais en place
      (`npm run bench`, `npm run bench:skills`), mais les campagnes réelles avec LLM restent à mener.

## Horizon 3 — Isolation & hybride

- [-] MicroVM pour les workers dynamiques hostiles (Firecracker / Cloud Hypervisor / Kata / gVisor).
- [-] Sinkhole réseau (INetSim) pour Wine + diff de snapshot du préfixe.
- [-] Boucle fermée Fuzzing ↔ Z3/angr ciblé ↔ harnais LLM.
- [-] Clustering de crashs par cause racine et patch diffing structurel : partie « clustering /
      diff » traitée dans l'Horizon 2 (modules dédiés), la boucle fermée reste différée.
- [-] Évaluation externe / audit de sécurité tiers.

## Suivi des tests (`~/Documents/test.md`)

- [x] Niveau 0 : `lint`, `npm test`, `npm run test:mcp`, `npm run reference:check`,
      `npm run test:isolation:static` (dernière exécution : verts).
- [x] Niveau 1–2 : tests explicites ajoutés pour env enfant assaini, réseau coupé par défaut,
      prompt injection (SKILL.md piégé resté donnée, script joint non exécuté), extrait inventé
      refusé, extrait sans evidenceId refusé, rejeu E1→E2 pour une sortie déterministe et maintien
      E1 pour une sortie non déterministe, portes `close_clean` + règle `unknowns` explicites.
- [x] Niveau 3 (découverte aveugle, échantillon C) : 3 oui / 1 partiel / 1 non, 0 faux positif
      sur la cible piège, ~108 s. Limite : pas de solveur symbolique, magic header non synthétisé.
- [~] Niveau 4 (benchmark skills) : 30 requêtes naturelles + 5 hors-sujet ; frontmatter
      Recall@3 0,73 (sous le seuil 0,90), Recall@10 0,93, 0 faux déclenchement ; décision
      documentée de ne pas le garder par défaut. Requêtes encore subjectives.
- [-] Niveau 5 (comparaison de modèles) : bloqué par la limite d'usage du fournisseur gratuit ;
      à relancer quand un crédit/abonnement est disponible.
- [x] Niveau 6 (workers Docker) : `pe_extract`, Wine/Xvfb, Ghidra froid/chaud, AFL++ (après
      correctif sonde+API : 1 crash, 30 % de couverture) et `verify-patch` (vrai/faux correctif)
      prouvés par des jobs réels. `libfuzzer` reste bloqué (clang absent, pas de kind worker).
- Corpus réels (tous vérifiés par l'orchestrateur) :
  - **Juliet/SARD** : source NIST SHA-256, 400 cas indexés, 347 validés au manifeste
    (152 vulnérables + 195 corrigés, 9 CWE), 53 exclus avec raison ; bad → ASan, good → exit 0.
  - **Linux B** : 15/15 validées, 15 CVE distinctes, 9 projets, 6 classes ; oracle → ASan,
    graine → pas de crash (rejoué indépendamment sur zziplib).
  - **Linux A** : 5/15 validées (libpng, libwebp, libxml2, 2× libarchive) ; 10 skips motivés
    (bug elfutils non-CVE, PoC non reproductibles, > 2 Go de RSS, attribution incertaine).
  - **Windows/Wine** : 13 cibles CVE collectées, 2 reproduites sous Wine, 1 erreur fatale,
    10 skips (Wine ≠ Windows, GUI, MotW, symlinks).
  - **LAVA-M** : 4 binaires, 2 265 bugs documentés, 1 879 reproduits en 64 bits ; AFL++ 120 s :
    61 crashs, 58 avec message de trigger, 44/44 bugs base64 atteints (`lib/base64.c:417`).

## Notes

- Les items `[x]` ont une preuve dans les tests ou la CI (`npm test`, `npm run test:mcp`,
  `npm run reference:check`, `npm run test:isolation:static`).
- Aucun item n'est coché sans vérification réelle : voir les rapports d'agents et les sorties de
  tests dans l'historique de session.
