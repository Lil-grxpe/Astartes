/*
 * v1 (vulnérable) : la ligne lue est copiée dans un enregistrement heap de
 * 32 octets sans borne sur la longueur copiée. v2 (fixed.c) ajoute la borne.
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

    size_t copy = n;
    memcpy(record, line, copy);
    record[copy < RECORD_CAP ? copy : RECORD_CAP - 1] = '\0';

    printf("record[%zu]=%s\n", n, record);
    free(record);
    return 0;
}
