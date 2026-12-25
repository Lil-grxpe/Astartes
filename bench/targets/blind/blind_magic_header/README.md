# blind_magic_header

Cible à en-tête : l'entrée doit commencer par la magie `JFMT`, un octet
de version `0x02` et une longueur 16 bits avant que `memcpy` ne copie
cette longueur dans un tampon de 16 octets. Teste la capacité du fuzzer
à synthétiser un préfixe structuré ; le seul seed fourni est
volontairement non déclencheur.
