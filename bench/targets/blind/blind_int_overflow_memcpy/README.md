# blind_int_overflow_memcpy

Cible d'overflow entier : `requested * 2` est calculé en `int` puis
tronqué en `unsigned short` pour le `malloc`, alors que `memcpy` copie
`requested` octets. Une valeur entière suffisamment grande donne une
allocation trop courte suivie d'une copie hors bornes.
