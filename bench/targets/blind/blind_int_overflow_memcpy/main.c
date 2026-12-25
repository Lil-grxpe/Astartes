#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(void) {
    char line[128];
    if (!fgets(line, sizeof(line), stdin)) return 0;

    int requested = atoi(line);
    if (requested <= 0) return 0;

    int bytes = requested * 2;
    unsigned short alloc_size = (unsigned short)bytes;
    size_t capacity = alloc_size == 0 ? 1 : alloc_size;

    char *buf = malloc(capacity);
    if (!buf) return 1;

    char payload[64];
    memset(payload, 'P', sizeof(payload));
    memcpy(buf, payload, (size_t)requested);

    puts("copied");
    free(buf);
    return 0;
}
