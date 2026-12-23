# Playbook `triage` — Triage binaire initial

## Quand l'utiliser
Première approche sur un binaire ELF, PE, Mach-O ou artefact noyau inconnu.

## Outils Jedi
- `jedi_health` (vérifier isolation, dossiers autorisés, outils locaux et workers Docker)
- `jedi_triage_binary` (`includeProtectionSurface: true`)
- `jedi_worker` (`action: "list"`, puis `dispatch` si l'architecture exige QEMU/Wine/APK)

## Étapes
1. Identifier le format, l'architecture et les protections (`PIE`, `NX`, `canary`, `RELRO`, `seccomp`).
2. Repérer la version glibc/tcache/safe-linking et les imports sensibles.
3. Vérifier si l'exécutable peut tourner dans le sandbox local ou s'il faut le déléguer à un worker Docker.
4. Choisir la suite logique (`protections`, `xrefs`, `patch_diff`, `decompile` ou `harness_fuzz`).

## Preuve attendue
Indicateurs de protection, architecture et imports risqués lus directement depuis le binaire réel.

## Pièges courants & règle d'arrêt
- Ne pas conclure qu'un import risqué (`strcpy`, `system`) est une faille exploitable sans chemin vérifié et test réel.
- Si le binaire vise un autre OS/architecture sans QEMU/Wine disponible, rester en lecture statique et annoncer clairement la limite.
