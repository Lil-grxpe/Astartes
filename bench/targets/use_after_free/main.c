#include <stdio.h>
#include <stdlib.h>

typedef struct Task {
    void (*run)(void);
    int id;
} Task;

static void execute(void) {
    puts("ok");
}

__attribute__((noinline)) static void run_task(Task *task) {
    task->run();
}

int main(void) {
    Task *task = malloc(sizeof(Task));
    if (!task) return 1;
    task->run = execute;
    task->id = 42;
    free(task);
    run_task(task);
    return 0;
}
