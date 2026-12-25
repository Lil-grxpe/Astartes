#include <stdio.h>

int main(void) {
    char msg[128];
    if (!fgets(msg, sizeof(msg), stdin)) return 0;
    fputs("message: ", stdout);
    fputs(msg, stdout);
    return 0;
}
