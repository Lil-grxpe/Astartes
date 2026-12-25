/*
 * Dépassement de lecture : la longueur déclarée par l'entrée est utilisée pour
 * parcourir un tampon heap de 32 octets, sans borne sur la taille réellement
 * allouée. Une longueur suffisamment grande sort des pages mappées → SIGSEGV.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define PAYLOAD_CAP 32

int main(void) {
    char line[128];
    if (!fgets(line, sizeof(line), stdin)) return 0;

    long declared = atol(line);
    if (declared < 64) return 0;
    if (declared > 4L * 1024L * 1024L) declared = 4L * 1024L * 1024L;

    unsigned char *payload = malloc(PAYLOAD_CAP);
    if (!payload) return 1;
    memset(payload, 0x5a, PAYLOAD_CAP);

    volatile unsigned long sum = 0;
    for (long i = 0; i < declared; i++) {
        sum += payload[i];
    }

    printf("checksum %lu\n", sum);
    free(payload);
    return 0;
}
