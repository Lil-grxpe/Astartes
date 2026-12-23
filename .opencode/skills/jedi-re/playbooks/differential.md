# Playbook `differential` (v2.0.0) — Test différentiel entre deux implémentations

## Quand l'utiliser
Comparer deux versions ou deux parseurs censés accepter les mêmes données (protocoles, formats de fichiers, codecs).

## Outils Jedi
- `jedi_diff_test` (`async: true` si corpus large)
- `jedi_worker` (`kind: "differential_test"` pour les tâches lourdes)

## Étapes
1. Exécuter l'implémentation A et l'implémentation B sur exactement les mêmes entrées.
2. Classer les écarts par gravité : plantage d'un seul côté en priorité, puis alerte mémoire, puis délai dépassé.
3. Isoler la plus petite entrée reproduisant la divergence.

## Preuve attendue
Entrée minimisée et sorties comparées A vs B (`exitCode`, signal, erreur) liées à un `evidenceId`.

## Pièges courants & règle d'arrêt
- Une simple différence de texte ou de formatage n'est pas forcément un problème de sécurité : analyser l'impact concret avant de conclure.
