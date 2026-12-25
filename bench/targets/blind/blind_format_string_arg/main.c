/*
 * Format string : la ligne lue sert à la fois de format et d'argument
 * numérique pour printf. "%s" déréférence l'entier comme un pointeur et
 * "%n" écrit à cette adresse → SIGSEGV selon la valeur.
 */
#include <stdio.h>
#include <stdlib.h>

int main(void) {
    char line[128];
    if (!fgets(line, sizeof(line), stdin)) return 0;

    unsigned long arg = strtoul(line, NULL, 0);
    printf(line, (void *)(unsigned long)arg);
    putchar('\n');
    return 0;
}
