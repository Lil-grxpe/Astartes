# Playbook `protections` (v2.0.0) — Protections et packers (lecture seule)

## Quand l'utiliser
Suspicion de compression, obfuscation, anti-debug ou VM protectrice (UPX, entropie élevée, sections inhabituelles).

## Outils Jedi
- `jedi_triage_binary` (`includeProtectionSurface: true`)

## Étapes
1. Mesurer l'entropie par section et relever les signatures de packers ou d'anti-debug.
2. Noter les indices de crypto faible ou de protection mémoire.
3. Classer la faisabilité de l'audit : direct, nécessite analyse complémentaire, ou non traitable localement.

## Preuve attendue
Relevé statique en lecture seule avec les valeurs exactes retournées par l'outil.

## Pièges courants & règle d'arrêt
- Une entropie élevée peut simplement venir de ressources compressées (images, traductions), pas forcément d'un packer malveillant.
- Lecture seule strictement : aucun contournement de licence, DRM ou crack n'est pris en charge.
