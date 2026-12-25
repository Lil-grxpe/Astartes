# integer_overflow_alloc

Cible vulnérable contrôlée : `allocate_and_fill` calcule `n * sizeof(int)` en
entier 32 bits signé avant `malloc`. Avec `n = 1073741825` (2^30 + 1), le
produit déborde à 4 octets, `malloc(4)` réussit puis la boucle écrit `n` entiers
hors du tas alloué jusqu'au SIGSEGV.

- Bug injecté : débordement entier dans le calcul de taille d'allocation.
- Entrée de référence : `1073741825` suivi d'un saut de ligne.
- Compilation : `gcc -O0 -g -std=gnu11 -o target main.c`.
