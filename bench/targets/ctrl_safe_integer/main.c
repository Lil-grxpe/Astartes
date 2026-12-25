#include <stdio.h>
#include <stdlib.h>

int main(void) {
    char line[64];
    if (!fgets(line, sizeof(line), stdin)) return 0;
    char *end = NULL;
    long value = strtol(line, &end, 10);
    if (end == line || value < 0 || value > 1000) {
        puts("invalid");
        return 0;
    }
    unsigned long scaled = (unsigned long)value * 16UL;
    puts(scaled <= 16000UL ? "ok" : "invalid");
    return 0;
}
