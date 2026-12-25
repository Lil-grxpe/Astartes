#include <string.h>

struct name_box {
    char name[8];
    unsigned char guard;
};

/* FAUX correctif: commentaire ajoute, bug inchange. */
int copy_name(struct name_box *box, const char *src) {
    strcpy(box->name, src);
    return (int)strlen(box->name);
}
