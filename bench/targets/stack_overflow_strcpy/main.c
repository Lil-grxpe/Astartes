#include <stdio.h>
#include <string.h>

__attribute__((noinline)) static void copy_input(const char *src) {
    char dst[32];
    strcpy(dst, src);
    puts(dst);
}

int main(void) {
    char input[512];
    if (!fgets(input, sizeof(input), stdin)) return 0;
    copy_input(input);
    return 0;
}
