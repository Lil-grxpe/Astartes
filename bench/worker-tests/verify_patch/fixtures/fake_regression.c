#include <string.h>

struct name_box {
    char name[8];
    unsigned char guard;
};

/* FAUX correctif: rejette toujours, casse le comportement nominal. */
int copy_name(struct name_box *box, const char *src) {
    (void)box; (void)src;
    return -1;
}
