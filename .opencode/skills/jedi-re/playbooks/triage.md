# Playbook `triage` (v2.0.0) — Triage structuré A/B/C

## Quand l'utiliser
Première approche sur un binaire ELF, PE, Mach-O, artefact noyau ou code source inconnu.

## Outils Jedi
- `jedi_triage_session` (`start`, `status`, `advance`, `log`, `sast_scan`, `list_closures`)
- `jedi_health` (vérifier isolation, dossiers autorisés, outils locaux et workers Docker)
- `jedi_triage_binary` (`includeProtectionSurface: true`)
- `jedi_worker` (`action: "list"`, puis `dispatch` si l'architecture exige QEMU/Wine/APK)

## Étapes
1. Vérifier d'abord avec `jedi_triage_session(list_closures)` si la cible n'a pas déjà été clôturée « saine ».
2. Ouvrir une session via `jedi_triage_session(start)` en choisissant :
   - **A (`Confiance-d'abord`, défaut)** : cible lisible ou structurée.
   - **B (`Bruit-d'abord`)** : binaire obfusqué ou opaque.
   - **C (`Impact-d'abord`)** : fonction critique déjà connue (paiement, admin, reset).
3. En **passe A étape 1**, cartographier la frontière de confiance **sans** consulter le RAG ni le registre FP/FN (bloqués automatiquement), en constituant un **lot de 5 points d'entrée max** avec leur indicateur de confiance et leurs vrais noms métier.
4. Relever format, architecture, protections (`PIE`, `NX`, `canary`, `RELRO`, `seccomp`) et imports sensibles.
5. Valider le lot via `jedi_triage_session(advance)` pour débloquer le RAG en lecture seule et lancer en parallèle l'analyse fonctionnelle et l'analyse d'entrée.

## Preuve attendue
Indicateurs de protection, architecture et liste du lot d'entrées avec indicateur de confiance réel.

## Pièges courants, bascule & règle d'arrêt
- Ne pas conclure qu'un import risqué (`strcpy`, `system`) est une faille exploitable sans chemin vérifié et test réel.
- **Bascule** : si la passe A reste floue ou dépasse le budget temps (`status`), basculer vers **B** ou **C** sur la même cible (`advance` avec `pivotTo`).
- **Arrêt propre** : ne jamais déclarer une cible « saine » sur la seule passe A ; exiger couverture multi-zones, `sast_scan` et 2–3 points sensibles pour relecture humaine (`close_clean`).
