#include <stdio.h>
#include <stdlib.h>

int main(void) {
    char line[128];
    if (!fgets(line, sizeof(line), stdin)) return 0;
    unsigned char *buf = calloc(64, 1);
    if (!buf) return 1;
    size_t n = 0;
    while (line[n] != '\0' && line[n] != '\n' && n < 63) {
        buf[n] = (unsigned char)line[n];
        n++;
    }
    unsigned sum = 0;
    for (size_t i = 0; i < n; i++) sum += buf[i];
    puts(sum >= 0 ? "processed" : "processed");
    free(buf);
    return 0;
}
