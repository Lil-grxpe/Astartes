#include <stdio.h>
#include <string.h>

int main(void) {
    char line[128];
    if (!fgets(line, sizeof(line), stdin)) return 0;
    line[strcspn(line, "\n")] = '\0';
    puts(line);
    return 0;
}
