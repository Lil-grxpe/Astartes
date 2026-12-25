#include <stdio.h>

int main(void) {
    char src[128];
    if (!fgets(src, sizeof(src), stdin)) return 0;
    char dst[64];
    size_t i = 0;
    while (src[i] != '\0' && src[i] != '\n' && i < sizeof(dst) - 1) {
        dst[i] = src[i];
        i++;
    }
    dst[i] = '\0';
    puts(dst);
    return 0;
}
