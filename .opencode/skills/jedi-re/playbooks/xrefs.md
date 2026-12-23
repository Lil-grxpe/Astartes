# Playbook `xrefs` (v2.0.0) — Surface d'attaque (sources vers fonctions risquées)

## Quand l'utiliser
Prioriser les zones à auditer ou à fuzzer en reliant les entrées externes aux opérations sensibles.

## Outils Jedi
- `jedi_xref_surface` (`async: true` si gros binaire)
- `jedi_inspect_source` (mode tranche AST ou requête d'architecture `arch_query`)
- `jedi_triage_session` (`sast_scan`, `log`)
- `jedi_knowledge` (`action: "search"` — **uniquement après validation de la passe A étape 1**)

## Étapes
1. Identifier les points d'entrée externes (`read`, `recv`, `fread`, `fgets`, `main`, routes HTTP, parseurs) **par lots de 5**.
2. Tracer les chemins vers les opérations mémoire, de contrôle d'accès ou d'exécution risquées.
3. Lancer le scan indépendant `jedi_triage_session(sast_scan)` comme filet anti-angles-morts.
4. Classer les cibles prioritaires et, seulement après `jedi_triage_session(advance)`, recouper avec `jedi_knowledge(search)`.

## Preuve attendue
Au moins un chemin concret entrée → opération sensible (liste des fonctions et distance) et sortie du scan indépendant.

## Pièges courants & règle d'arrêt
- Les appels indirects (pointeurs de fonction, callbacks, réflexion) peuvent échapper à l'analyse statique : le mentionner explicitement.
- Toute anomalie en branche Entrée qui ressemble à un contournement d'authentification doit être recoupée avec l'hypothèse de Confiance avant clôture.
- Un chemin statique ou une alerte `sast_scan` sert à prioriser les tests, jamais à déclarer une faille confirmée.
