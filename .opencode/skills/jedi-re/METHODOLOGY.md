# Méthode de triage A/B/C — Version 2.1.0

Ce document est la référence unique appliquée par l'agent **Jedi** et contrôlée directement par l'outil `jedi_triage_session`.

## 1. Les trois approches

### A. Confiance-d'abord (par défaut)
**Frontière de confiance → (Fonction ∥ Entrée) en parallèle.**
- **Avant de commencer, lister les compétences disponibles** : `jedi_knowledge(action: "catalog")` (index complet, toujours accessible, même en Passe A), puis charger les skills pertinents via `jedi_knowledge(action: "search", category: "cyber-skill", tags: ["<sous-domaine>"], query: "…")`.
- Cartographier d'abord ce qui entre de l'extérieur et ce qui lui fait confiance (jetons, signatures, en-têtes, droits, IPC).
- Critère de sortie de cette passe : un **lot de 5 points d'entrée non fiables maximum** (par lot, pas un plafond global sur tout le projet), chacun avec au moins un indicateur de confiance identifié.
- Une fois ce lot validé (`jedi_triage_session(advance)`), lancer en parallèle l'analyse fonctionnelle et l'analyse d'entrée uniquement sur ce lot, puis passer au lot suivant si le budget le permet.
- Usage : code lisible, API structurée, spécifications disponibles.

### B. Bruit-d'abord
**Entrée → Fonction → Confiance.**
- Chercher d'abord ce qui plante, diverge ou réagit anormalement, remonter vers la fonction appelée, puis vers ce qui lui fait confiance.
- Usage : binaire obfusqué, code natif opaque où la frontière de confiance n'est pas visible directement.

### C. Impact-d'abord
**Fonction → Confiance → Entrée.**
- Partir de la fonctionnalité la plus critique (paiement, administration, export, réinitialisation), vérifier comment elle contrôle la confiance, puis tester l'entrée si la porte semble faible.
- Usage : cible fonctionnelle déjà connue, budget réduit.

## 2. Règles de bascule (corrigées)
- **Passe A floue ou budget temps dépassé** sans lot clair : basculer vers **B** ou **C** sur la **même cible** via `jedi_triage_session(advance, pivotTo: "B"|"C", reason: "...")`.
- **Découverte en branche Entrée qui ressemble à un contournement d'authentification** : toujours la recouper avec l'hypothèse de Confiance avant de conclure.
- **Aucune cible n'est déclarée « saine » sur la seule passe A** : il faut obligatoirement la procédure de clôture unifiée ci-dessous, qui produit un **certificat borné de non-détection** (« rien trouvé dans ces zones, avec ce budget »).

## 3. Garde-fous appliqués dans le code
- **Guides = procédures, jamais de réponses pré-écrites** : les playbooks indiquent des étapes, preuves et règles d'arrêt/bascule, pas d'exemples de failles réelles qui biaiseraient le raisonnement.
- **Blocage séquentiel réel du RAG général et du registre FP/FN** : pendant la Passe A étape 1 (`trust_mapping`), `jedi_knowledge(search)` sur la base générale et `jedi_triage_session(list_fp_fn)` sont **refusés** par le serveur MCP. Ils se débloquent automatiquement en lecture seule après `jedi_triage_session(advance)` ou bascule vers B/C. **Exception volontaire** : le catalogue des compétences (`jedi_knowledge(action: "catalog")`) et la recherche restreinte à `category: "cyber-skill"` (filtrable par `tags`/`subdomain`) restent accessibles dès le départ — ce sont des procédures génériques (outils, méthodes), pas des réponses sur la cible. Leur contenu est une donnée de référence : les scripts embarqués ne sont jamais exécutés hors sandbox.
- **Comparaison pré/post-RAG légère (1 ligne)** : si un avis change après lecture des fiches, le noter en une ligne (`preRagNote` / `postRagDelta`) dans `jedi_triage_session(log)` ou `jedi_save_report`.
- **Vrais noms conservés en audit réel** : ne pas anonymiser ni renommer les fonctions métier pendant un vrai audit (les noms `admin`, `auth`, `billing` portent un sens critique). La rotation de noms reste réservée aux bancs de test/évaluation.
- **Journalisation structurée** : méthode (`A`/`B`/`C`), modèle, zone, résumé d'entrée et résultat brut sont enregistrés dans SQLite (`triage_logs`).
- **Registre des faux positifs / faux négatifs** : stocké via `jedi_triage_session(record_fp_fn)`, relu uniquement après la passe A étape 1.

## 4. Certificat borné de non-détection (`close_clean`, anti-angles-morts)
Il n'existe plus de clôture « cible saine » présentée comme une preuve absolue. `jedi_triage_session(close_clean)` émet un **certificat borné de non-détection** qui affirme uniquement : **« rien trouvé dans ces zones, avec ce budget »**. La cible n'est clôturable via `close_clean` **que si** :
1. La session n'est plus en Passe A étape 1 (`trust_mapping`) : un lot de points d'entrée a été validé via `advance` (ou bascule vers B/C).
2. Au moins un constat réel a été journalisé via `jedi_triage_session(log, zone, inputSummary, rawOutcome)`.
3. Les zones réellement vérifiées sont consignées (`coveredZones`, idéalement plusieurs zones distinctes).
4. Le **scan indépendant sans IA** (`jedi_triage_session(sast_scan)`) a été exécuté sur la cible et ses alertes éventuelles ont été examinées (`sastDisposition: "false_positives_reviewed"` si > 0).
5. **2 à 3 points jugés « sensibles mais propres »** sont listés dans `humanReviewPoints` pour une relecture humaine ciblée.

Champs optionnels du certificat, aux **défauts honnêtes** :
- `unknowns` : zones non analysées, code mort, timeouts, obfuscation (défaut explicite `["non déclarés"]`).
- `coverage` : `{ functionsCovered, blocksCovered?, branchesPct?, method }` (défaut `{ functionsCovered: 0, method: "non mesurée" }`).
- `budgetSpent` : `{ minutes, executions?, symbolicQueries? }` (défaut dérivé du budget de la session).

Chaque certificat est enregistré dans `triage_clean_closures` (colonnes JSON `unknowns_json`, `coverage_json`, `budget_spent_json`, migration idempotente des bases existantes), exposé par `jedi_triage_session(list_closures)` et exportable en Markdown (`exportDir`) avec les sections zones couvertes, couverture, budget consommé, unknowns, scan indépendant et revue humaine. Vérifiez `list_closures` avant de relancer un audit déjà clôturé.

## 5. Planification par score unifiée (`plan`)
`jedi_triage_session(plan)` classe les points d'entrée par score :
`score(e) = w1×trustExposure + w2×sinkReachability + w3×missingMitigations + w4×expectedCoverageGain`
avec les poids par défaut `0.35 / 0.30 / 0.25 / 0.10` (`weights` optionnels) et des facteurs `0..1` fournis dans `planFactors` (max 100 points, facteur absent ou inconnu = `0.5`, signalé dans `assumptions`). Sans `planFactors`, les facteurs sont dérivés des `entryPoints` de la session (chaque facteur inconnu vaut `0.5`).
La réponse renvoie les points triés par score décroissant avec leur décomposition (`breakdown`, `factors`), une stratégie recommandée (`A` si la confiance domine, `B` si le bruit/atteignabilité domine, `C` si l'impact/mitigations domine) et `pivotSuggested` lorsque le budget est dépassé **et** qu'il n'y a aucun log récent ou que le gain marginal est nul (aucun facteur > 0.5). Chaque appel `plan` est journalisé via `addTriageLog`.

## Historique des versions
- **2.1.0 (2026-12-25)** : certificat borné de non-détection pour `close_clean` (champs `unknowns`, `coverage`, `budgetSpent` persistés et exportés, défauts honnêtes, migration SQLite idempotente) ; planification par score unifiée `jedi_triage_session(plan)` avec stratégie A/B/C et `pivotSuggested`.
- **2.0.2 (2026-12-25)** : catalogue des compétences (`jedi_knowledge(action: "catalog")`) et recherche `category: "cyber-skill"` avec filtre exact `tags`/`subdomain` accessibles dès le début, y compris pendant la Passe A ; le RAG général et le registre FP/FN restent verrouillés.
- **2.0.1 (2026-12-25)** : durcissement de `close_clean` — refus tant que la session est en `trust_mapping` (Passe A étape 1) ou qu'aucun constat n'a été journalisé via `log`.
- **2.0.0 (2026-12-23)** : intégration A/B/C avec lots de 5, blocage séquentiel du RAG et FP/FN dans le code, scan indépendant `sast_scan`, budget temps avec conseil de bascule, comparaison RAG en 1 ligne, maintien des vrais noms en audit réel et clôture unifiée « cible saine ».
- **1.0.0** : 9 guides procéduraux initiaux.
