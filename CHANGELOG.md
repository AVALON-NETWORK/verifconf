# Journal des modifications

Format [Keep a Changelog](https://keepachangelog.com/fr/1.1.0/), versions
[SemVer](https://semver.org/lang/fr/).

## [Non publié]

### Modifié
- README : installation du binaire en tête, anglais dans son propre fichier,
  détail des preuves dans `docs/preuves.md`.

## [0.3.1] - 2026-12-20

### Corrigé
- SSH14 signale aussi `LogLevel SILENT`.
- SSH11 lit une liste d'algorithmes entre guillemets comme sshd :
  `Ciphers "-3des-cbc"` est un retrait, et n'est plus signalé.
- SUD03 signale un motif d'`env_keep` qui garde une variable dangereuse
  (`LD_*`, `*`).
- SUD05 et SUD11 : après `:`, une autre liste d'hôtes repart sans étiquette,
  comme dans sudo.

### Ajouté
- Confrontation des modèles au vrai sshd (`sshd -T`) et au vrai sudo
  (`cvtsudoers`) sur des fichiers aléatoires, à chaque commit.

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

[0.3.1]: https://github.com/AVALON-NETWORK/verifconf/releases/tag/v0.3.1
[0.3.0]: https://github.com/AVALON-NETWORK/verifconf/releases/tag/v0.3.0
[0.2.0]: https://github.com/AVALON-NETWORK/verifconf/releases/tag/v0.2.0
[0.1.0]: https://github.com/AVALON-NETWORK/verifconf/commit/400e52f
