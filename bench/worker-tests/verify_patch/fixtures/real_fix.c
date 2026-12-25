#include <string.h>

struct name_box {
    char name[8];
    unsigned char guard;
};

int copy_name(struct name_box *box, const char *src) {
    if (box == 0 || src == 0) return -1;
    if (strlen(src) >= sizeof(box->name)) return -1;
    strcpy(box->name, src);
    return (int)strlen(box->name);
}
