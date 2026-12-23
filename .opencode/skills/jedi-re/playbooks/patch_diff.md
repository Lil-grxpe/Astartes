# Playbook `patch_diff` (v2.0.0) — Comparaison de deux versions

## Quand l'utiliser
Analyser ce qui a changé entre une version v1 et une version v2 (recherche de régression ou étude de correctif).

## Outils Jedi
- `jedi_diff_binaries` (`async: true` si binaires lourds)
- `jedi_worker` (`kind: "diff_binaries"` si besoin d'un worker Docker)

## Étapes
1. Comparer v1 et v2 pour extraire les fonctions ajoutées, supprimées ou modifiées.
2. Prioriser celles qui ajoutent ou retirent des contrôles de bornes ou des appels sensibles.
3. Passer chaque fonction suspecte au playbook `harness_fuzz` ou `exploit_poc` pour confirmer l'impact réel.

## Preuve attendue
Diff structuré mettant en évidence les fonctions modifiées et les changements d'appels sensibles.

## Pièges courants & règle d'arrêt
- Ne jamais déclarer une vulnérabilité sur la seule base d'une différence entre deux binaires : exiger une reproduction réelle.
