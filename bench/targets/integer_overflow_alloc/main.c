#include <stdio.h>
#include <stdlib.h>

__attribute__((noinline)) static int *allocate_and_fill(int n) {
    int bytes = n * (int)sizeof(int);
    int *arr = malloc((size_t)bytes);
    if (!arr) return NULL;
    for (int i = 0; i < n; i++) arr[i] = i;
    return arr;
}

int main(void) {
    char line[64];
    if (!fgets(line, sizeof(line), stdin)) return 0;
    int n = atoi(line);
    int *arr = allocate_and_fill(n);
    if (!arr) return 1;
    puts("done");
    free(arr);
    return 0;
}
