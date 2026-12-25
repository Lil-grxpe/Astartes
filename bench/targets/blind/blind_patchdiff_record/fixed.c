/*
 * v2 (corrigée) : identique à main.c sauf que la longueur copiée est bornée à
 * RECORD_CAP - 1 avant le memcpy vers l'enregistrement heap.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define RECORD_CAP 32

int main(void) {
    char line[256];
    if (!fgets(line, sizeof(line), stdin)) return 0;

    size_t n = strcspn(line, "\r\n");
    line[n] = '\0';

    char *record = malloc(RECORD_CAP);
    if (!record) return 1;

    size_t copy = n < RECORD_CAP ? n : RECORD_CAP - 1;
    memcpy(record, line, copy);
    record[copy] = '\0';

    printf("record[%zu]=%s\n", n, record);
    free(record);
    return 0;
}
