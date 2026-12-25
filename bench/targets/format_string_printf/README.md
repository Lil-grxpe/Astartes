# format_string_printf

Cible vulnérable contrôlée : `log_message` passe l'entrée utilisateur directement
comme chaîne de format à `printf`. Des spécificateurs `%s` répétés font lire des
pointeurs arbitraires sur la pile jusqu'au SIGSEGV.

- Bug injecté : chaîne de format contrôlée par l'attaquant.
- Entrée de référence : douze `%s` suivis d'un saut de ligne.
- Compilation : `gcc -O0 -g -std=gnu11 -o target main.c`.
