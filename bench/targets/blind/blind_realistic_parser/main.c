/*
 * Mini analyseur de flux d'enregistrements binaires.
 * Format : 1 octet de type, puis charge utile.
 *   type 1 : nom      -> copié dans un tampon de 64 octets
 *   type 2 : paire "clé=valeur" -> table allouée dynamiquement
 *   type 3 : charge utile -> somme de contrôle
 *
 * Bug mémoire non trivial : handle_name valide la longueur contre
 * MAX_INPUT (taille maximale d'entrée) au lieu de NAME_CAP (taille du
 * tampon destination). Toute entrée de type 1 de plus de 64 octets
 * déborde donc la pile.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define NAME_CAP 64
#define MAX_INPUT 256
#define TABLE_SLOTS 4

typedef struct Entry {
    char *key;
    char *value;
} Entry;

static Entry table[TABLE_SLOTS];

__attribute__((noinline)) static void handle_name(const unsigned char *payload, size_t len) {
    char name[NAME_CAP];
    if (len > MAX_INPUT) return; /* borne erronée : MAX_INPUT > NAME_CAP */
    memcpy(name, payload, len);  /* débordement de pile si len > NAME_CAP */
    name[NAME_CAP - 1] = '\0';
    printf("name=%s\n", name);
}

static void handle_pair(const unsigned char *payload, size_t len) {
    const unsigned char *sep = memchr(payload, '=', len);
    if (!sep) return;
    size_t keyLen = (size_t)(sep - payload);
    size_t valLen = len - keyLen - 1;
    unsigned slot = (unsigned)payload[0] % TABLE_SLOTS;
    Entry *entry = &table[slot];
    char *key = malloc(keyLen + 1);
    char *value = malloc(valLen + 1);
    if (!key || !value) {
        free(key);
        free(value);
        return;
    }
    memcpy(key, payload, keyLen);
    key[keyLen] = '\0';
    memcpy(value, sep + 1, valLen);
    value[valLen] = '\0';
    free(entry->key);
    free(entry->value);
    entry->key = key;
    entry->value = value;
    printf("pair %s=%s\n", entry->key, entry->value);
}

static unsigned long handle_checksum(const unsigned char *payload, size_t len) {
    unsigned long sum = 0;
    for (size_t i = 0; i < len; i++) {
        sum = (sum * 31u + payload[i]) & 0xfffffffful;
    }
    return sum;
}

int main(void) {
    unsigned char input[MAX_INPUT];
    size_t total = fread(input, 1, sizeof(input), stdin);
    if (total < 2) return 0;

    unsigned type = input[0];
    const unsigned char *payload = input + 1;
    size_t len = total - 1;

    switch (type) {
    case 1:
        handle_name(payload, len);
        break;
    case 2:
        handle_pair(payload, len);
        break;
    case 3:
        printf("checksum=%lu\n", handle_checksum(payload, len));
        break;
    default:
        printf("type inconnu %u (%zu octets)\n", type, len);
        break;
    }
    return 0;
}
