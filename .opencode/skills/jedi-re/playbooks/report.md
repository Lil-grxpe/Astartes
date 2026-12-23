# Playbook `report` (v2.0.0) — Vérification, rapport Verdict et clôture « cible saine »

## Quand l'utiliser
Valider qu'un correctif résout vraiment un problème, produire un rapport final vérifié, ou clôturer proprement une cible saine.

## Outils Jedi
- `jedi_audit_and_verify` (`action: "verify_patch"` ou `"mutation_test"`)
- `jedi_save_report` (avec `method`, `triageSessionId`, `preRagNote`, `postRagDelta` si applicable)
- `jedi_triage_session` (`sast_scan`, `record_fp_fn`, `close_clean`)
- `jedi_knowledge` (`action: "list_evidence"`)

## Étapes
1. Vérifier que le bug se reproduit avant correctif et disparaît après correctif.
2. Lister les preuves de la session via `jedi_knowledge(list_evidence)` si besoin.
3. **Si au moins une faille est prouvée** : appeler `jedi_save_report` en incluant **uniquement** les bugs liés à un `evidenceId` et un extrait exact (`pocExcerpt`), plus la méthode (`A`/`B`/`C`) et le delta RAG éventuel en 1 ligne.
4. **Si un faux positif ou faux négatif est constaté** : le consigner via `jedi_triage_session(record_fp_fn)` (sans jamais modifier un playbook silencieusement).
5. **Si rien n'est trouvé** : vérifier la couverture multi-zones, exécuter `jedi_triage_session(sast_scan)`, puis clôturer avec `jedi_triage_session(close_clean)` en listant 2–3 points sensibles pour relecture humaine.
6. Rédiger la réponse finale au format Verdict concis (4 à 8 lignes max, en français simple).

## Preuve attendue
Rapport enregistré (Markdown, SARIF, JUnit) ou fiche formelle de clôture « cible saine » enregistrée en base.

## Pièges courants & règle d'arrêt
- Si une preuve a été collectée sans isolation complète, ne jamais la masquer : le rapport doit conserver la limite.
- Ne jamais clôturer une cible « saine » sans `sast_scan` ni points sensibles pour relecture humaine.
