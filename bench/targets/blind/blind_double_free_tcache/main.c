/*
 * Double free sur un bloc heap : deux libérations du même pointeur quand les
 * deux valeurs lues sont négatives. glibc détecte le double free tcache et
 * avorte ("free(): double free detected in tcache 2").
 */
#include <stdio.h>
#include <stdlib.h>

int main(void) {
    char line[128];
    if (!fgets(line, sizeof(line), stdin)) return 0;

    int first = 0;
    int second = 0;
    if (sscanf(line, "%d %d", &first, &second) < 1) return 0;

    char *block = malloc(48);
    if (!block) return 1;
    block[0] = 'B';

    if (first < 0) free(block);
    if (second < 0) free(block);
    if (first >= 0 && second >= 0) free(block);

    puts("done");
    return 0;
}
