# blind_stack_overflow

Cible de référence : une ligne lue sur stdin est copiée sans borne
(`strcpy`) dans un tampon de pile de 32 octets. Le mode `--blind` ne
connaît aucune entrée gagnante ; il doit découvrir le débordement par
mutation.
