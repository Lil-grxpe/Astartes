# blind_patchdiff_record

Cible **vulnérable** de type patch-diff : deux binaires, même code sauf le
correctif.

- `main.c` = v1 vulnérable : la longueur copiée dans un enregistrement heap
  de 32 octets n'est pas bornée (`memcpy(record, line, n)`).
- `fixed.c` = v2 corrigée : `copy = min(n, RECORD_CAP - 1)`.
- `expected.json` déclare `compile` (source/flags de v1) et `patchDiff`
  (source/flags de v2). La cible attendue est **v1** : le mode aveugle fuzz
  v1, puis rejoue la même séquence de mutations sur v2 pour vérifier que le
  correctif discrimine le crash.
- Aucune entrée de crash n'est fournie.
