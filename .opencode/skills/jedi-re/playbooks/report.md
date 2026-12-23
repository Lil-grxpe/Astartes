# Playbook `report` — Vérification de correctif et rapport Verdict

## Quand l'utiliser
Valider qu'un correctif résout vraiment un problème et produire un rapport final propre et exportable.

## Outils Jedi
- `jedi_audit_and_verify` (`action: "verify_patch"` ou `"mutation_test"`)
- `jedi_save_report`
- `jedi_knowledge` (`action: "list_evidence"`)

## Étapes
1. Vérifier que le bug se reproduit avant correctif et disparaît après correctif.
2. Lister les preuves de la session via `jedi_knowledge(list_evidence)` si besoin.
3. Appeler `jedi_save_report` en incluant **uniquement** les bugs liés à un `evidenceId` et un extrait exact (`pocExcerpt`).
4. Rédiger la réponse finale au format Verdict concis (4 à 8 lignes max, en français simple).

## Preuve attendue
Rapport enregistré dans la base locale et fichiers exportés (Markdown, SARIF, JUnit) si `exportDir` est fourni.

## Pièges courants & règle d'arrêt
- Si une preuve a été collectée sans isolation complète, ne jamais la masquer : le rapport doit conserver la limite.
- Si aucun bug n'est prouvé, rendre honnêtement un Verdict « Sûr » ou « Inconclusif » avec les limites de test.
