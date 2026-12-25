#include <stdint.h>
#include <stdio.h>
#include <string.h>

__attribute__((noinline)) static void handle_record(const unsigned char *payload, uint16_t len) {
    char record[16];
    memcpy(record, payload, len);
    record[15] = '\0';
    puts(record);
}

int main(void) {
    unsigned char in[256];
    size_t n = fread(in, 1, sizeof(in), stdin);
    if (n < 8) return 0;
    if (memcmp(in, "JFMT", 4) != 0) return 0;
    if (in[4] != 0x02) return 0;

    uint16_t len = (uint16_t)(in[5] | (in[6] << 8));
    handle_record(in + 8, len);
    return 0;
}
