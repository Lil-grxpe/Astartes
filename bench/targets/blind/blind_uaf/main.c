#include <stdio.h>
#include <stdlib.h>

typedef struct Task {
    void (*handler)(void);
    int id;
} Task;

static void execute(void) {
    puts("task done");
}

int main(void) {
    char line[128];
    if (!fgets(line, sizeof(line), stdin)) return 0;

    int size = 16;
    int free_now = 0;
    int use_now = 0;
    int fields = sscanf(line, "%d %d %d", &size, &free_now, &use_now);
    if (fields < 1) return 0;
    if (size <= 0 || size > 4096) size = 16;

    Task *task = malloc((size_t)size);
    if (!task) return 1;
    task->handler = execute;
    task->id = size;

    if (free_now) free(task);
    if (use_now) {
        task->handler();
    }
    if (!free_now) free(task);
    return 0;
}
