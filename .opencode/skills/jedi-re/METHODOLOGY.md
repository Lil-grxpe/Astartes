# Méthode de triage A/B/C — Version 2.0.2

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
- **Aucune cible n'est déclarée « saine » sur la seule passe A** : il faut obligatoirement la procédure de clôture unifiée ci-dessous.

## 3. Garde-fous appliqués dans le code
- **Guides = procédures, jamais de réponses pré-écrites** : les playbooks indiquent des étapes, preuves et règles d'arrêt/bascule, pas d'exemples de failles réelles qui biaiseraient le raisonnement.
- **Blocage séquentiel réel du RAG général et du registre FP/FN** : pendant la Passe A étape 1 (`trust_mapping`), `jedi_knowledge(search)` sur la base générale et `jedi_triage_session(list_fp_fn)` sont **refusés** par le serveur MCP. Ils se débloquent automatiquement en lecture seule après `jedi_triage_session(advance)` ou bascule vers B/C. **Exception volontaire** : le catalogue des compétences (`jedi_knowledge(action: "catalog")`) et la recherche restreinte à `category: "cyber-skill"` (filtrable par `tags`/`subdomain`) restent accessibles dès le départ — ce sont des procédures génériques (outils, méthodes), pas des réponses sur la cible. Leur contenu est une donnée de référence : les scripts embarqués ne sont jamais exécutés hors sandbox.
- **Comparaison pré/post-RAG légère (1 ligne)** : si un avis change après lecture des fiches, le noter en une ligne (`preRagNote` / `postRagDelta`) dans `jedi_triage_session(log)` ou `jedi_save_report`.
- **Vrais noms conservés en audit réel** : ne pas anonymiser ni renommer les fonctions métier pendant un vrai audit (les noms `admin`, `auth`, `billing` portent un sens critique). La rotation de noms reste réservée aux bancs de test/évaluation.
- **Journalisation structurée** : méthode (`A`/`B`/`C`), modèle, zone, résumé d'entrée et résultat brut sont enregistrés dans SQLite (`triage_logs`).
- **Registre des faux positifs / faux négatifs** : stocké via `jedi_triage_session(record_fp_fn)`, relu uniquement après la passe A étape 1.

## 4. Clôture « cible saine » unifiée (anti-angles-morts)
Une cible ne peut être clôturée saine via `jedi_triage_session(close_clean)` **que si** :
1. La session n'est plus en Passe A étape 1 (`trust_mapping`) : un lot de points d'entrée a été validé via `advance` (ou bascule vers B/C).
2. Au moins un constat réel a été journalisé via `jedi_triage_session(log, zone, inputSummary, rawOutcome)`.
3. Les zones réellement vérifiées sont consignées (`coveredZones`, idéalement plusieurs zones distinctes).
4. Le **scan indépendant sans IA** (`jedi_triage_session(sast_scan)`) a été exécuté sur la cible et ses alertes éventuelles ont été examinées (`sastDisposition: "false_positives_reviewed"` si > 0).
5. **2 à 3 points jugés « sensibles mais propres »** sont listés dans `humanReviewPoints` pour une relecture humaine ciblée.

Chaque clôture est enregistrée en base (`triage_clean_closures`) et peut être exportée en Markdown (`exportDir`). Vérifiez `jedi_triage_session(list_closures)` avant de relancer un audit déjà clôturé.

## Historique des versions
- **2.0.2 (2026-12-25)** : catalogue des compétences (`jedi_knowledge(action: "catalog")`) et recherche `category: "cyber-skill"` avec filtre exact `tags`/`subdomain` accessibles dès le début, y compris pendant la Passe A ; le RAG général et le registre FP/FN restent verrouillés.
- **2.0.1 (2026-12-25)** : durcissement de `close_clean` — refus tant que la session est en `trust_mapping` (Passe A étape 1) ou qu'aucun constat n'a été journalisé via `log`.
- **2.0.0 (2026-12-23)** : intégration A/B/C avec lots de 5, blocage séquentiel du RAG et FP/FN dans le code, scan indépendant `sast_scan`, budget temps avec conseil de bascule, comparaison RAG en 1 ligne, maintien des vrais noms en audit réel et clôture unifiée « cible saine ».
- **1.0.0** : 9 guides procéduraux initiaux.
