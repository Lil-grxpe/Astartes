#include <stdio.h>
#include <string.h>

__attribute__((noinline)) static void parse_record(const char *line) {
    char name[32];
    strcpy(name, line);
    printf("record: %s\n", name);
}

int main(void) {
    char line[256];
    if (!fgets(line, sizeof(line), stdin)) return 0;
    parse_record(line);
    return 0;
}
