# Playbook `xrefs` — Surface d'attaque (sources vers fonctions risquées)

## Quand l'utiliser
Prioriser les zones à auditer ou à fuzzer en reliant les entrées externes aux opérations sensibles.

## Outils Jedi
- `jedi_xref_surface` (`async: true` si gros binaire)
- `jedi_inspect_source` (mode tranche AST ou requête d'architecture `arch_query`)
- `jedi_knowledge` (`action: "search"`)

## Étapes
1. Identifier les points d'entrée externes (`read`, `recv`, `fread`, `fgets`, `main`, routes HTTP, parseurs).
2. Tracer les chemins vers les opérations mémoire ou d'exécution risquées.
3. Classer les cibles prioritaires par score de risque et proximité de l'entrée utilisateur.

## Preuve attendue
Au moins un chemin concret entrée → opération sensible (liste des fonctions et distance).

## Pièges courants & règle d'arrêt
- Les appels indirects (pointeurs de fonction, callbacks, réflexion) peuvent échapper à l'analyse statique : le mentionner explicitement.
- Un chemin statique sert à prioriser les tests, pas à déclarer une faille confirmée.
