# Benchmarks Jedi (hors ligne, sans LLM)

Ce dossier contient deux évaluations reproductibles :

- `targets/` : 10 petites cibles C (5 vulnérabilités injectées documentées,
  5 contrôles négatifs sains), chacune avec `main.c`, `expected.json` et un
  `README.md` pour les cibles vulnérables. Compilation et exécution se font dans
  un dossier temporaire ; aucun binaire n'est stocké dans le dépôt.
- `skill-queries.real.json` : jeu de récupération de skills rédigé à partir du
  catalogue réel. **30 requêtes pertinentes + 5 requêtes hors-sujet**
  (`expectedSkills: []`), marquées `curation: { status: "à réviser par un
  humain" }`.

Commandes :

- `npm run bench` : compile les cibles, exécute les moteurs déterministes
  (SAST, triage binaire, exécution locale, triage gdb), écrit
  `artifacts/benchmark-report.json`.
- `npm run bench:skills` : évalue Recall@3, MRR@10, Recall@10 et le taux de faux
  déclenchement pour les modes `bm25`, `frontmatter`, `names` et `hybride`,
  écrit `artifacts/skill-retrieval-report.json` et affiche la décision
  « garder le catalogue frontmatter comme défaut » (si frontmatter Recall@3
  ≥ 0,90 sur les requêtes pertinentes) ou « ne pas garder ».

## Jeu de requêtes `skill-queries.real.json`

Chaque entrée : `{ id, task, context?, expectedSkills: [noms réels], notes }`.

- Les `task` imitent une demande naturelle d'utilisateur ou d'agent en session,
  en français, sans recopier les descriptions YAML des skills.
- `expectedSkills` ne contient que des noms présents dans le catalogue ; quand
  le catalogue a des quasi-doublons documentaires (Prefetch, Volatility 3,
  Plaso, Android), les deux noms sont acceptés.
- Les 5 requêtes hors-sujet (`o01`…`o05`, `expectedSkills: []`) servent
  uniquement au taux de faux déclenchement, pas au Recall/MRR.
- Les attendus sont subjectifs : toute métrique issue de ce jeu doit être
  lue comme un ordre de grandeur, pas comme une vérité terrain.

### Vérifier le catalogue avant de curer

```bash
JEDI_STORE_DIR=/home/lilgrxpe/.local/share/jedi-opencode npm run cli -- re-kb --catalog
```

La commande liste les 88 skills (2 106 entrées) avec nom, sous-domaine,
description et tags. À chaque révision du jeu :

1. vérifier que chaque nom de `expectedSkills` existe encore dans le catalogue ;
2. reformuler les requêtes trop proches du YAML d'un skill ;
3. garder les formulations naturelles (une requête ne doit pas contenir le nom
   complet du skill attendu) ;
4. mettre à jour `curation.status` après revue humaine.

### Modes évalués

| Mode | Signal |
| --- | --- |
| `bm25` | scores FTS5 fournis par `ReKnowledgeBase.search` (corps compris) |
| `frontmatter` | recouvrement nom (poids 4) + tags/sous-domaine (3) + description (1), pondéré IDF |
| `names` | recouvrement sur le nom seul, sans description ni tags (baseline) |
| `hybride` | 0,6 × BM25 normalisé + 0,4 × frontmatter normalisé |

### Faux déclenchement

Pour chaque requête hors-sujet, un mode « déclenche » s'il retourne au moins
un hit :

- `bm25` : au moins un score FTS > 0 ;
- `frontmatter` / `names` : au moins 2 termes distincts en commun avec
  respectivement tout le frontmatter ou le nom seul ;
- `hybride` : hit BM25 ou 2 termes frontmatter.

Le taux est la moyenne sur les 5 requêtes hors-sujet (0 = aucun faux
déclenchement, 1 = les 5 déclenchent).

### Exécution et options

```bash
# Base réelle (88 skills)
JEDI_STORE_DIR=/home/lilgrxpe/.local/share/jedi-opencode npm run bench:skills

# Autre jeu de requêtes / autre sortie / seuils
npm run bench:skills -- --queries bench/skill-queries.real.json \
  --out artifacts/skill-retrieval-report.json --k-recall 3 --k-mrr 10
```

Sans base renseignée, le script retombe en lecture seule sur les bundles
Markdown de `.jedi-store/skill-bundles/` (`--source auto`), avec des tags
réduits au sous-domaine. `--source db|bundles` force une source.

### Limites connues

- Requêtes en français face à un catalogue majoritairement en anglais : les
  modes lexicaux ne rapprochent pas les traductions (mémoire/memory,
  journaux/logs) et sont pénalisés par construction.
- `ReKnowledgeBase.search` plafonne à 12 résultats ; au-delà, l'ordre est
  complété alphabétiquement à score nul pour BM25.
- 35 requêtes restent un échantillon trop petit pour une conclusion
  statistique ; les attendus sont des jugements humains.
