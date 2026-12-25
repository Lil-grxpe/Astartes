# heap_overflow_strcpy

Cible vulnérable contrôlée : `store_line` alloue 16 octets sur le tas puis y
copie l'entrée stdin sans borne avec `strcpy`. Une entrée de 64 octets corrompt
les métadonnées du tas ; `free` avorte le processus (`SIGABRT`, glibc détecte
`malloc(): corrupted top size`).

- Bug injecté : dépassement de tampon sur le tas (`strcpy`).
- Entrée de référence : 64 `A` suivis d'un saut de ligne.
- Compilation : `gcc -O0 -g -std=gnu11 -o target main.c`.
