#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(void) {
    char line[256];
    if (!fgets(line, sizeof(line), stdin)) return 0;

    size_t n = strnlen(line, sizeof(line) - 1);
    char *buf = malloc(n + 1);
    if (!buf) return 1;
    memcpy(buf, line, n);
    buf[n] = '\0';

    char copy[64];
    snprintf(copy, sizeof(copy), "%s", buf);
    for (size_t i = 0; i < n; i++) copy[i % sizeof(copy)] ^= 0x5a;

    printf("processed %zu bytes\n", n);
    free(buf);
    return 0;
}
