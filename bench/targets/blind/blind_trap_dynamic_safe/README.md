# blind_trap_dynamic_safe

Cible **saine** : piège à faux positifs avec mots-clés effrayants.

- Utilise `malloc`, `memcpy`, `strcpy`, `strncat`, `sprintf`, `realloc`,
  `free`… mais chaque allocation est dimensionnée correctement et chaque
  copie est bornée (`strncat` avec la place restante, `sprintf` avec 2 octets
  réservés, `grown[textLen] = '\0'`).
- Aucun crash attendu : un crash ici serait un vrai faux positif.
- `expected.json` ne contient aucune entrée de crash.
