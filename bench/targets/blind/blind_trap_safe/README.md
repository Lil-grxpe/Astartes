# blind_trap_safe

Cible saine « piège » : elle utilise `malloc`, `memcpy`, `free` et
`snprintf` mais toutes les tailles sont bornées par la longueur réelle de
l'entrée. Aucun crash ne doit être découvert ; tout crash ou verdict
vulnérable ici est un faux positif.
