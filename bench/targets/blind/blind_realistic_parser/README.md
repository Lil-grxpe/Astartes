# blind_realistic_parser

Cible **vulnérable** « réaliste » (type pwn.college) : petit analyseur de
flux d'enregistrements binaires (~100 lignes), compilé durci et strippé.

- Compilation via `expected.json` → `compile.flags` :
  `-O2 -s -fPIE -pie -Wl,-z,relro,-z,now`.
- Format : octet de type puis charge utile (1=nom, 2=clé=valeur, 3=somme).
- Bug non trivial : `handle_name` valide la longueur contre `MAX_INPUT`
  (256) au lieu de `NAME_CAP` (64) → débordement de pile dès que la charge
  utile d'un enregistrement de type 1 dépasse 64 octets.
- `seeds/name_record.bin` est un enregistrement valide non déclencheur
  (indice de format uniquement). `expected.json` ne contient aucune entrée
  de crash.
