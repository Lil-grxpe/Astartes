# blind_oob_read_checksum

Cible **vulnérable** : dépassement de lecture (OOB read).

- Un tampon heap de 32 octets est parcouru sur la longueur déclarée par
  l'entrée (jusqu'à 4 Mio), sans borne sur la taille réellement allouée.
- Une longueur assez grande sort des pages mappées → SIGSEGV.
- `expected.json` ne contient volontairement aucune entrée de crash.
