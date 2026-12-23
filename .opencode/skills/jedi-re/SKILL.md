---
name: jedi-re
description: Méthodes et séquences de travail pour l'audit sécurité, la rétro-ingénierie, le fuzzing, le patch diffing et la validation de preuves avec les outils Jedi.
compatibility: opencode
---

## Quand charger ce skill

Charge ce skill dès que l'utilisateur demande un triage de binaire, une analyse de protections, une décompilation ciblée, une surface d'attaque, une comparaison de deux versions, une campagne de fuzzing, un test différentiel, une analyse de crash ou un rapport Verdict.

Vous pouvez aussi interroger les guides dynamiquement via `jedi_knowledge` (`action: "playbooks"`, `query: "..."`).

## Catalogue des 9 guides détaillés

| Id | Guide | Outils principaux |
| --- | --- | --- |
| `triage` | [playbooks/triage.md](playbooks/triage.md) | `jedi_triage_binary`, `jedi_health`, `jedi_worker` |
| `protections` | [playbooks/protections.md](playbooks/protections.md) | `jedi_triage_binary` |
| `decompile` | [playbooks/decompile.md](playbooks/decompile.md) | `jedi_analyze_ghidra`, `jedi_worker` |
| `xrefs` | [playbooks/xrefs.md](playbooks/xrefs.md) | `jedi_xref_surface`, `jedi_inspect_source`, `jedi_knowledge` |
| `patch_diff` | [playbooks/patch_diff.md](playbooks/patch_diff.md) | `jedi_diff_binaries` |
| `harness_fuzz` | [playbooks/harness_fuzz.md](playbooks/harness_fuzz.md) | `jedi_fuzz`, `jedi_symbolic_and_pwn`, `jedi_knowledge` |
| `differential` | [playbooks/differential.md](playbooks/differential.md) | `jedi_diff_test` |
| `exploit_poc` | [playbooks/exploit_poc.md](playbooks/exploit_poc.md) | `jedi_find_crash_offset`, `jedi_list_gadgets`, `jedi_run_binary`, `jedi_symbolic_and_pwn` |
| `report` | [playbooks/report.md](playbooks/report.md) | `jedi_audit_and_verify`, `jedi_save_report` |

## Règles transverses

1. **Isolation avant tout** : si `jedi_health` indique une isolation absente localement, privilégiez les workers Docker via `jedi_worker` au lieu d'exécuter une cible hors sandbox.
2. **Preuves vérifiées** : aucune faille n'est enregistrée via `jedi_save_report` sans `evidenceId` et extrait exact de sortie réelle.
3. **Limites honnêtes** : signalez systématiquement tout outil absent (Ghidra, AFL++, gdb, z3, angr) ou cible non exécutable sur cet hôte.
