# blind_offbyone_track

Cible **vulnérable** : off-by-one sur un tampon de piste.

- `TrackFrame { char track[16]; unsigned short length; }`.
- La borne est `n > 16` au lieu de `n >= 16` : pour une entrée de 16 octets
  ou plus, `track[16] = 'X'` écrase l'octet bas de `length` (8 → 0x58).
- La copie suivante utilise `length` (88) vers un tampon de sortie de 8
  octets → écrasement de l'adresse de retour → SIGSEGV.
- `expected.json` ne contient volontairement aucune entrée de crash.
