# Corpus A - vrais binaires Linux vulnerables (verite terrain publique)

Ce dossier ne contient que du **petit texte** : `manifest.json`, `README.md`,
`harness.c`, `build.sh` et des `seeds/` de petite taille. Les sources, les
binaires ASan compiles, les PoC oracles et les caches vivent dans
`.jedi-store/real-corpus/a/<id>/` (ignore par Git). **Aucun PoC n'est stocke
dans `bench/`** : le runner de decouverte ne peut pas lire la reponse.

## Cibles validees (5)

| id | projet | version vulnerable | CVE | classe de bug | oracle |
| --- | --- | --- | --- | --- | --- |
| `libpng-cve-2026-46675` | libpng | 1.8.0.git @ `964b4135` | CVE-2026-46675 | heap-use-after-free | crasher de regression libpng `682e5fe8` |
| `libwebp-cve-2023-4863` | libwebp | 1.3.1 | CVE-2023-4863 | heap-buffer-overflow | `bad.webp` (`mistymntncop/CVE-2023-4863`) |
| `libxml2-cve-2016-1838` | libxml2 | 2.9.3 | CVE-2016-1838 | heap-buffer-overflow (read) | `exploit.txt` (benchmark ExtractFix/CPR) |
| `libarchive-cve-2016-10349` | libarchive | 3.2.2 | CVE-2016-10349 | heap-buffer-overflow (over-read) | asarubbo 00105 |
| `libarchive-cve-2016-10350` | libarchive | 3.2.2 | CVE-2016-10350 | heap-buffer-overflow (over-read) | asarubbo 00106 |

Chaque cible a ete validee : oracle -> crash ASan confirme, seeds -> pas de
crash. Les executions ASan sont bornees :
`ASAN_OPTIONS=allocator_may_return_null=1:hard_rss_limit_mb=2048:quarantine_size_mb=64`
et `timeout 120`.

### Attribution des CVE

Les CVE des cibles asarubbo ont ete attribuees uniquement quand la description
NVD cite la fonction observee dans la pile ASan et la version du projet, par
exemple `archive_le32dec` -> CVE-2016-10349 (libarchive 3.2.2),
`check_sysv_hash` -> CVE-2017-7612 (elfutils 0.168). Aucune CVE n'a ete
deduite par ressemblance.

## Cibles skippees (10) et raisons

- `elfutils` (CVE-2017-7610/7611/7612) : les PoCs crashent bien `eu-elflint`
  0.168 sous ASan, mais **toute graine ELF valide crashe aussi** dans
  `eblopenbackend` (ehdr NULL) : bug 0.168 non lie a la CVE, donc l'exigence
  seed->pas de crash est impossible sans patcher le projet.
- `freetype-cve-2020-15999` : PoC public (savannah #50021) ne reproduit pas
  avec un harnais `FT_Load_Glyph`/`FT_LOAD_COLOR` ; `ftview` et des flags non
  documentes sont necessaires.
- `libtiff-poc-00074` : le PoC public crashe libtiff 4.0.7 mais aucune CVE
  publique n'est attribuee a ce bug.
- `sqlite3-cve-2022-35737` : le PoC exige des allocations > 2 Go,
  incompatibles avec la limite RSS de 2048 Mo imposee.
- `pcre` : les crashes observes tombent dans `regcomp` de la glibc, pas dans
  PCRE ; aucune CVE PCRE attribuable.
- `binutils`, `libsndfile`, `zziplib`, `lame` : PoCs publics disponibles mais non traites dans le
  temps de session.
- `openjpeg` : OpenJPEG 2.2.0 ASan compile (cmake en venv), mais les PoCs
  asarubbo ne crashent ni `opj_compress` ni `opj_decompress`.

Aucune CVE, version ou PoC n'a ete invente : une cible non demontrable est
skippee.

## Commandes

Depuis la racine du depot :

```bash
bash scripts/fetch-real-corpus-a.sh --list
bash scripts/fetch-real-corpus-a.sh --build libarchive-cve-2016-10349
bash scripts/fetch-real-corpus-a.sh --validate all
```

Chaque `build.sh` est idempotent : il ne telecharge que si absent, compile dans
`.jedi-store/real-corpus/a/<id>/`, et affiche le chemin du binaire ASan.

Les cibles `libarchive-cve-2016-10350` et `elfutils-cve-2017-7612`/`7610`
reutilisent le build de leur cible soeur (`build.sh` delegue), pour eviter de
recompiler plusieurs fois le meme projet.

## Limites honnetes

- 5 cibles sur 15 sont validees ; les 10 autres sont skippees avec leur raison.
- `libpng-cve-2026-46675` utilise un commit de developpement (branche
  `libpng18`) : le correctif `6c7783b1` n'est pas dans la branche 1.6 et
  v1.6.59 ne reproduit pas le PoC ; pas d'autotools (`pnglibconf.h.prebuilt`).
- Les harnais ne sont pas des fuzzers : ils exercent l'API vulnerable de facon
  deterministe sur une entree fichier.
- Les seeds sont des entrees valides (suites de test des projets, ELF compiles,
  archives minimales) qui ne declenchent pas le bug.
