#include <stdio.h>
#include <stdlib.h>
#include <string.h>

__attribute__((noinline)) static char *store_line(const char *src) {
    char *heap = malloc(16);
    if (!heap) return NULL;
    strcpy(heap, src);
    return heap;
}

int main(void) {
    char line[256];
    if (!fgets(line, sizeof(line), stdin)) return 0;
    char *saved = store_line(line);
    if (!saved) return 1;
    puts(saved);
    free(saved);
    return 0;
}
