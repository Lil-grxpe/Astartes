# stack_overflow_strcpy

Cible vulnérable contrôlée : `copy_input` copie sans borne l'entrée stdin dans un
tampon pile de 32 octets via `strcpy`. Une entrée de 64 octets écrase le cadre
d'appel et provoque un SIGSEGV (ou un stack smashing avortant le processus).

- Bug injecté : dépassement de tampon sur la pile (`strcpy`).
- Entrée de référence : 64 `A` suivis d'un saut de ligne.
- Compilation : `gcc -O0 -g -std=gnu11 -o target main.c`.
