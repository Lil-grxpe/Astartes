# blind_format_string_arg

Cible **vulnérable** : format string avec argument contrôlé.

- La ligne lue sert de format à `printf` et son préfixe numérique sert
  d'argument (converti en pointeur).
- `%s` déréférence cet entier comme une adresse, `%n` y écrit → SIGSEGV.
- `expected.json` ne contient volontairement aucune entrée de crash.
