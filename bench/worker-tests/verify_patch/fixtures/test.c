#include <stdio.h>
#include <string.h>
#include "target.c"

int main(void) {
    int failures = 0;

    struct name_box long_box;
    memset(&long_box, 0, sizeof(long_box));
    long_box.guard = 0x7f;
    int rc_long = copy_name(&long_box, "AAAAAAAAAAAAAAAAAAAA");
    int ok_long = (rc_long < 0) && (long_box.guard == 0x7f);
    printf("[JEDI_TEST] SC-01|%s|0.1|entree longue: rc=%d guard=%u\n",
           ok_long ? "PASS" : "FAIL", rc_long, (unsigned)long_box.guard);
    failures += ok_long ? 0 : 1;

    struct name_box short_box;
    memset(&short_box, 0, sizeof(short_box));
    short_box.guard = 0x7f;
    int rc_short = copy_name(&short_box, "abc");
    int ok_short = (rc_short == 3) && (strcmp(short_box.name, "abc") == 0)
                   && (short_box.guard == 0x7f);
    printf("[JEDI_TEST] SC-02|%s|0.1|entree nominale: rc=%d name=%s guard=%u\n",
           ok_short ? "PASS" : "FAIL", rc_short, short_box.name, (unsigned)short_box.guard);
    failures += ok_short ? 0 : 1;

    return failures ? 1 : 0;
}
