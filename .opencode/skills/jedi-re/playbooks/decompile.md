# Playbook `decompile` (v2.0.0) — Décompilation ciblée

## Quand l'utiliser
Comprendre une fonction précise sans noyer le contexte avec tout le binaire.

## Outils Jedi
- `jedi_analyze_ghidra` (`async: true` sur gros binaire)
- `jedi_worker` (`kind: "ghidra_decompile"` si Ghidra est absent localement mais dispo côté Docker)

## Étapes
1. Cibler uniquement les fonctions identifiées par le triage ou `xrefs`.
2. Relever la structure de pile, les appelants/appelés et les chaînes référencées.
3. Conserver des noms métier fidèles (ne pas anonymiser pendant un audit réel ; la rotation de noms est réservée aux évaluations).
4. Suivre les tâches longues avec `jedi_job` ou `jedi_worker(wait)`.

## Preuve attendue
Pseudo-code de la fonction cible avec ses appelants/appelés et zones mémoire manipulées.

## Pièges courants & règle d'arrêt
- Ne jamais demander la décompilation complète d'un binaire volumineux d'un seul coup.
- Si Ghidra est absent en local et qu'aucun worker Docker n'est en ligne, basculer sur un résumé statique limité et signaler l'absence de Ghidra.
