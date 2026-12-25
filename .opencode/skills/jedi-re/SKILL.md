---
name: jedi-re
description: Méthodes et séquences de travail pour l'audit sécurité, la rétro-ingénierie, le fuzzing, le patch diffing et la validation de preuves avec les outils Jedi.
compatibility: opencode
---

## Quand charger ce skill

Charge ce skill dès que l'utilisateur demande un triage de binaire, une analyse de protections, une décompilation ciblée, une surface d'attaque, une comparaison de deux versions, une campagne de fuzzing, un test différentiel, une analyse de crash ou un rapport Verdict.

Vous pouvez aussi interroger les guides et leur historique de versions via `jedi_knowledge` (`action: "playbooks"`, `query: "..."`). La méthode complète de triage A/B/C est dans [METHODOLOGY.md](METHODOLOGY.md) (**v2.1.0**).

## Catalogue des 9 guides détaillés (v2.0.0)

| Id | Guide | Outils principaux |
| --- | --- | --- |
| `triage` | [playbooks/triage.md](playbooks/triage.md) | `jedi_triage_session`, `jedi_triage_binary`, `jedi_health`, `jedi_worker` |
| `protections` | [playbooks/protections.md](playbooks/protections.md) | `jedi_triage_binary` |
| `decompile` | [playbooks/decompile.md](playbooks/decompile.md) | `jedi_analyze_ghidra`, `jedi_worker` |
| `xrefs` | [playbooks/xrefs.md](playbooks/xrefs.md) | `jedi_xref_surface`, `jedi_inspect_source`, `jedi_triage_session`, `jedi_knowledge` |
| `patch_diff` | [playbooks/patch_diff.md](playbooks/patch_diff.md) | `jedi_diff_binaries` |
| `harness_fuzz` | [playbooks/harness_fuzz.md](playbooks/harness_fuzz.md) | `jedi_fuzz`, `jedi_symbolic_and_pwn`, `jedi_knowledge` |
| `differential` | [playbooks/differential.md](playbooks/differential.md) | `jedi_diff_test` |
| `exploit_poc` | [playbooks/exploit_poc.md](playbooks/exploit_poc.md) | `jedi_find_crash_offset`, `jedi_list_gadgets`, `jedi_run_binary`, `jedi_symbolic_and_pwn` |
| `report` | [playbooks/report.md](playbooks/report.md) | `jedi_audit_and_verify`, `jedi_save_report`, `jedi_triage_session` |

## Règles transverses

1. **Isolation avant tout** : si `jedi_health` indique une isolation absente localement, privilégiez les workers Docker via `jedi_worker` au lieu d'exécuter une cible hors sandbox.
2. **Méthode A/B/C et blocage RAG** : démarrez via `jedi_triage_session(start)` ; la passe A traite par lots de 5 points d'entrée max en conservant les vrais noms métier, sans accès au RAG ni au registre FP/FN avant `advance`.
3. **Preuves vérifiées** : aucune faille n'est enregistrée via `jedi_save_report` sans `evidenceId` et extrait exact de sortie réelle.
4. **Certificat borné de non-détection (v2.1.0)** : aucune cible n'est déclarée « saine » de façon absolue. `jedi_triage_session(close_clean)` exige d'être sorti de la Passe A étape 1 (`trust_mapping`), au moins un constat journalisé (`log`), `sast_scan`, des zones couvertes et 2–3 points sensibles à relire par un humain. Le certificat affirme seulement « rien trouvé dans ces zones, avec ce budget », avec `unknowns` (défaut `["non déclarés"]`), `coverage` (défaut `{ functionsCovered: 0, method: "non mesurée" }`) et `budgetSpent` (défaut dérivé du budget de session), persistés dans `triage_clean_closures`, exposés par `list_closures` et exportés en Markdown.
5. **Planification par score unifiée** : `jedi_triage_session(plan)` classe les points d'entrée par score pondéré (`trustExposure`, `sinkReachability`, `missingMitigations`, `expectedCoverageGain` ; défaut 0.35/0.30/0.25/0.10 ; facteur inconnu = 0.5 signalé), recommande A/B/C et signale `pivotSuggested` si le budget est dépassé et qu'il n'y a aucun log récent ou plus aucun facteur discriminant (> 0.5).
6. **Limites honnêtes** : signalez systématiquement tout outil absent (Ghidra, AFL++, gdb, z3, angr) ou cible non exécutable sur cet hôte.
