# use_after_free

Cible vulnérable contrôlée : `task` est libérée puis `run_task` appelle le
pointeur de fonction contenu dans le bloc libéré. Le pointeur est écrasé par les
métadonnées tcache de glibc, ce qui provoque un saut vers une adresse invalide
(SIGSEGV).

- Bug injecté : utilisation après libération (`free` puis appel indirect).
- Entrée de référence : vide (la cible n'utilise pas stdin).
- Compilation : `gcc -O0 -g -std=gnu11 -o target main.c`.
