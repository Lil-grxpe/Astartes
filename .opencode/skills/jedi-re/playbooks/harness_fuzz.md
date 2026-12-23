# Playbook `harness_fuzz` (v2.0.0) — Fuzzing guidé par couverture

## Quand l'utiliser
Tester massivement un parseur, une fonction métier ou un binaire avec des entrées mutées automatiquement.

## Outils Jedi
- `jedi_fuzz` (`detect`, `harness`, `source_greybox`, `afl`, `libfuzzer`)
- `jedi_symbolic_and_pwn` (`sym_seed` si une vérification d'en-tête ou de somme de contrôle bloque l'exploration)
- `jedi_knowledge` (`action: "search"`)
- `jedi_worker` (`kind: "afl_fuzz"` si AFL++ tourne sur le worker isolé)

## Étapes
1. Détecter les fuzzeurs présents avec `jedi_fuzz(detect)`.
2. Créer ou adapter un harness ciblé sur la fonction choisie.
3. Lancer une campagne bornée (`async: true` si longue) et suivre son avancement via `jedi_job`.
4. Conserver précieusement le `evidenceId` retourné pour chaque plantage ou blocage trouvé.

## Preuve attendue
Entrée minimale déclenchant un plantage, un dépassement ou un blocage, accompagnée de son `evidenceId` et des statistiques d'exécution.

## Pièges courants & règle d'arrêt
- Si AFL++ ou libFuzzer sont absents localement, utiliser `source_greybox` ou déléguer via `jedi_worker(afl_fuzz)` et signaler honnêtement la limite.
- Éviter les campagnes sans limite de temps ou de budget.
