# LAVA-M réel (corpus de bugs injectés)

Corpus public **LAVA-M** de Lincoln et al., « LAVA: Large-scale Automated
Vulnerability Addition » (IEEE S&P 2016) : quatre utilitaires GNU coreutils
8.24 (`base64`, `md5sum`, `uniq`, `who`) dans lesquels des bugs ont été
injectés automatiquement, avec pour chacun une entrée déclenchante validée
par les auteurs et une trace gdb.

- Source canonique : `https://panda.moyix.net/~moyix/lava_corpus.tar.xz`
  (serveur injoignable en 2026 ; miroir Web Archive utilisé, provenance
  réelle écrite dans `.jedi-store/real-corpus/lava/provenance.json`).
- Tarball : 105 509 752 octets,
  sha256 `f490bd04f1dcef021ff2a4acc7d0cc42b2de84ab07c540608f935d4b0edd6a8a`.
- Licence : GPL-2.0 pour l'outillage LAVA (MIT Lincoln Laboratory) ; les
  sources coreutils dérivées sont GPL-3.0-or-later. Le corpus est distribué
  par les auteurs pour la recherche.

## Cibles

| Cible | Commande | Bugs documentés (`validated_bugs`) | Reproduits par le rebuild 64 bits | Seeds | Oracle |
| --- | --- | ---: | ---: | ---: | ---: |
| `lava-m/base64` | `base64 -d <input>` | 44 | 23 | 8 | 44 entrées |
| `lava-m/md5sum` | `md5sum -c <input>` | 57 | 49 | 7 | 57 entrées |
| `lava-m/uniq`   | `uniq <input>`        | 28 | 3  | 7 | 28 entrées |
| `lava-m/who`    | `who <input>`         | 2136 | 1804 | 6 | 2136 entrées |
| **Total** | | **2265** | **1879** | | |

`groundTruthBugs` du manifeste est le nombre réel de bugs injectés et
validés documentés par LAVA (44/57/28/2136, cf. l'article). La colonne
« reproduits » vient de `validated.txt` : sur un rebuild 64 bits avec gcc
moderne, une partie des accès hors bornes ne provoque plus de signal (même
critère que `validate.sh` : code de sortie > 128).

## Contenu

- `manifest.json` : description des 4 cibles (binaire, commande, seeds,
  oracle, index de bugs, nombre de bugs). Généré par le script.
- `seeds/<cible>/` : 3 à 10 entrées valides **vérifiées non déclenchantes**
  par exécution (entrée propre fournie par LAVA, `fuzzer_input/`, dérivés
  bornés et petites entrées synthétiques).
- `fuzz-validation-base64.json` : résultat de la campagne de fuzzing courte
  (AFL++ 120 s : 61 crashes, les 44 bugs indexés de base64 atteints).
- `validate-fuzz.sh` : campagne bornée optionnelle dans un conteneur
  éphémère de l'image worker pwn (sans fichier `.env`, supprimé à la fin).

Hors dépôt Git, dans `.jedi-store/real-corpus/lava/` : tarball, sources
extraites (`src/`), binaires compilés (`build/`), index de bugs
(`bugs/<cible>.json`), oracle (`oracle/<cible>/` = entrées déclenchantes
des auteurs) et crashes de la campagne (`fuzz-crashes/`).

## Utilisation

```bash
bash scripts/fetch-real-lava.sh --list     # état local
bash scripts/fetch-real-lava.sh --fetch    # télécharge + extrait
bash scripts/fetch-real-lava.sh --build    # compile, indexe, génère le manifeste
bash scripts/fetch-real-lava.sh --build --target base64 --jobs 2
bash bench/real/lava/validate-fuzz.sh --target base64 --seconds 120
```

`--build` compile chaque utilitaire via son `validate.sh` d'origine
(`gcc -O0 -g`, rustines glibc/gcc modernes, `--disable-acl` car
`libacl-devel` est absent de l'hôte), copie le binaire, génère l'index
(`id`, `fichier:ligne`, fonction, `lavaTriggerId`, code de sortie validé,
entrée déclenchante) depuis `backtraces/`, `inputs/` et `validated_bugs`,
puis réécrit `manifest.json`. Aucun binaire n'est stocké dans le dépôt.

## Preuve de fuzzing (base64)

Campagne AFL++ 4.09c avec cmplog, 120 s, image
`worker-jedi-pwn-worker:latest` : 61 crashes enregistrés, 58 portant le
message `Successfully triggered bug N`. Les 44 `lavaTriggerId` de l'index
ont tous été atteints. Exemple vérifiable : crash `id:000000` →
`Successfully triggered bug 1`, frame gdb `decode_4 ... at lib/base64.c:417`,
qui correspond exactement à l'entrée `id=1` de
`.jedi-store/real-corpus/lava/bugs/base64.json` (`lib/base64.c:417`).

## Limites honnêtes

- La source canonique est morte : le corpus vient d'un miroir Web Archive
  (2022), pas du serveur d'origine ; l'intégrité a été vérifiée par `xz -t`.
- LAVA-M publié ne contient que `base64`, `md5sum`, `uniq`, `who` : `ls`
  n'en fait pas partie (il apparaît dans certaines variantes/études LAVA,
  pas dans ce tarball).
- Le corpus d'origine a été validé en 32 bits ; notre rebuild 64 bits
  reproduit 1879/2265 bugs au sens du code de sortie. Le fuzzing peut
  néanmoins atteindre des bugs qui ne crashent pas à la validation.
- Les backtraces de `who` ne contiennent pas le message de trigger : pour
  `who`, l'attribution repose sur `fichier:ligne` uniquement.
- `md5sum` s'exécute en mode `-c` (vérification de sommes), comme dans
  l'article ; les entrées propres référencent des fichiers locaux.
- ACL désactivée dans les builds (aucun des quatre utilitaires n'en dépend
  fonctionnellement).
