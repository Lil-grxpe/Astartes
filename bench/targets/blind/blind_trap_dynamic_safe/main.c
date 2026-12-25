/*
 * Piège à faux positifs : accumule les mots-clés « effrayants » (strcpy,
 * sprintf, realloc, free, memcpy, malloc) mais chaque allocation est
 * dimensionnée correctement et chaque copie est bornée.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static char *duplicate(const char *src, size_t len) {
    char *copy = malloc(len + 1);
    if (!copy) return NULL;
    memcpy(copy, src, len);
    copy[len] = '\0';
    return copy;
}

int main(void) {
    char line[512];
    if (!fgets(line, sizeof(line), stdin)) return 0;

    size_t len = strnlen(line, sizeof(line) - 1);
    char *heap = duplicate(line, len);
    if (!heap) return 1;

    char *grown = realloc(heap, len + 64);
    if (!grown) {
        free(heap);
        return 1;
    }

    char stackbuf[64];
    strcpy(stackbuf, "prefix:");
    size_t used = strlen(stackbuf);
    strncat(stackbuf, grown, sizeof(stackbuf) - used - 2);
    used = strlen(stackbuf);
    sprintf(stackbuf + used, "%zu", len % 10); /* used <= 62 : 2 octets restants */

    size_t textLen = strlen(stackbuf);
    memcpy(grown, stackbuf, textLen);
    grown[textLen] = '\0';

    printf("len=%zu text=%s\n", len, grown);
    free(grown);
    return 0;
}
