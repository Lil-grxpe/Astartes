#include <stdio.h>

__attribute__((noinline)) static void log_message(const char *msg) {
    printf(msg);
    putchar('\n');
}

int main(void) {
    char buf[256];
    if (!fgets(buf, sizeof(buf), stdin)) return 0;
    log_message(buf);
    return 0;
}
