# blind_uaf

Cible use-after-free : selon trois entiers lus sur stdin, la tâche peut
être libérée puis son pointeur de fonction rappelé. Le mode `--blind`
doit trouver une combinaison déclencheuse sans entrée fournie.
