# Journal des modifications

Format [Keep a Changelog](https://keepachangelog.com/fr/1.1.0/), versions
[SemVer](https://semver.org/lang/fr/).

## [Non publié]

## [0.3.0] - 2026-12-20

### Modifié
- L'analyse de `sshd_config` est prouvée entière : la liste des constats est
  exactement celle du modèle écrit dans la spécification, pour tout fichier.
- L'analyse de `sudoers` est prouvée entière : la liste des constats est
  exactement celle du modèle écrit dans la spécification, pour tout fichier.

## [0.2.0] - 2026-12-20

### Ajouté
- `-` lit l'entrée standard : `sshd -T | verifconf -` analyse la
  configuration effective.
- `--json` : les constats en tableau JSON.
- Binaire statique attesté joint à chaque version.

### Modifié
- La preuve couvre aussi ce que rendent les fonctions de lecture, et que
  l'analyse garde, comme sshd, la première valeur d'une option.

## [0.1.0] - 2026-12-20

### Ajouté
- Vérificateur de `sshd_config` (16 règles) et de `sudoers` (11 règles),
  inclusions suivies ; analyse prouvée `#![total]` par Rattle.

[0.3.0]: https://github.com/AVALON-NETWORK/verifconf/releases/tag/v0.3.0
[0.2.0]: https://github.com/AVALON-NETWORK/verifconf/releases/tag/v0.2.0
[0.1.0]: https://github.com/AVALON-NETWORK/verifconf/commit/400e52f
