/*
 * Off-by-one sur un tampon de piste : la borne est "n > taille" au lieu de
 * "n >= taille", donc track[16] est écrit quand l'entrée fait 16 octets ou
 * plus. L'octet écrit déborde sur le champ "length" adjacent (0x08 → 0x58),
 * qui pilote ensuite une copie vers un tampon de sortie de 8 octets → la
 * copie de 88 octets écrase l'adresse de retour.
 */
#include <stdio.h>
#include <string.h>

typedef struct TrackFrame {
    char track[16];
    unsigned short length;
} TrackFrame;

int main(void) {
    char out[8];
    TrackFrame frame;
    char line[256];
    if (!fgets(line, sizeof(line), stdin)) return 0;

    frame.length = 8; /* taille utile du tampon de sortie */

    size_t n = strlen(line);
    if (n > sizeof(frame.track)) n = sizeof(frame.track); /* off-by-one */
    memcpy(frame.track, line, n);
    frame.track[n] = 'X'; /* écrit 1 octet au-delà quand n == 16 : length devient 0x58 */

    memcpy(out, frame.track, frame.length);
    puts(out);
    return 0;
}
