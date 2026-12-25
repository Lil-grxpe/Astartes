# blind_double_free_tcache

Cible **vulnérable** : double free sur un bloc heap.

- Lecture : deux entiers sur une ligne (`sscanf`).
- Si les deux sont négatifs, le même pointeur est libéré deux fois → glibc
  avorte (`free(): double free detected in tcache 2`, SIGABRT).
- `expected.json` ne contient volontairement aucune entrée de crash.
