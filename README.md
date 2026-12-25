# verifconf

[![CI](https://github.com/AVALON-NETWORK/verifconf/actions/workflows/ci.yml/badge.svg)](https://github.com/AVALON-NETWORK/verifconf/actions/workflows/ci.yml)

**Français** · [English](README.en.md)

Vérifie `sshd_config` et `sudoers`, et signale les réglages dangereux : root
par mot de passe, algorithmes faibles, `NOPASSWD: ALL`, commandes qui ouvrent
un shell root… Un binaire statique de 300 Ko, sans dépendance. Son analyse est
prouvée par [Rattle](https://github.com/anthropics/rattle) et confrontée, à
chaque changement, au vrai sshd et au vrai sudo.

![verifconf lancé sur un serveur : sept constats, du transfert X11 à une règle sudo qui ouvre un shell root, chacun avec son fichier, sa ligne, sa gravité et son code](docs/captures/verifconf.png)

## Installer

Sur x86-64 Linux, le binaire de la
[dernière version](https://github.com/AVALON-NETWORK/verifconf/releases/latest) :

```sh
v=0.3.1
curl -fsSLO "https://github.com/AVALON-NETWORK/verifconf/releases/download/v$v/verifconf-$v-x86_64-linux"
curl -fsSLO "https://github.com/AVALON-NETWORK/verifconf/releases/download/v$v/SHA256SUMS"
sha256sum -c SHA256SUMS
sudo install -m 755 "verifconf-$v-x86_64-linux" /usr/local/bin/verifconf
```

Sa provenance se vérifie aussi :
`gh attestation verify "verifconf-$v-x86_64-linux" --repo AVALON-NETWORK/verifconf`.
Pour le compiler soi-même, voir [Construire](#construire).

## Utilisation

```sh
sudo verifconf                          # /etc/ssh/sshd_config et /etc/sudoers, inclusions comprises
verifconf sshd ./sshd_config            # un fichier, genre imposé
verifconf sudoers ./sudoers.d/deploy
sudo sshd -T | verifconf -              # la configuration que sshd applique vraiment
sudo sshd -T -C user=alice,host=poste,addr=192.0.2.10 | verifconf -   # avec les blocs Match
verifconf --json /etc/ssh/sshd_config   # sortie JSON, pour une CI ou un script
```

Code de sortie : 0 sans constat moyen ni élevé, 1 sinon, 2 sur une erreur de
lecture. Sans genre imposé, un chemin qui contient `sudoers` est lu comme sudoers, tout autre comme sshd. Un constat sur le fichier entier (SSH03) n'a pas de numéro de ligne.

`-` lit l'entrée standard. Avec `sshd -T`, l'analyse porte sur la
configuration effective : valeurs par défaut de la version installée,
inclusions résolues et, avec `-C`, blocs `Match` appliqués. Elle montre donc
aussi les algorithmes faibles qu'OpenSSH garde par défaut et qu'aucune ligne du
fichier ne nomme.

`--json` écrit un tableau d'objets
`{"fichier", "ligne", "code", "gravite", "message", "extrait"}` ; `gravite`
vaut `info`, `faible`, `moyenne` ou `elevee`, `ligne` vaut 0 pour un constat
sur le fichier entier. Le code de sortie ne change pas.

## Ce qu'il contrôle

| Code | Gravité | Constat |
|---|---|---|
| SSH01 | élevée | `PermitRootLogin yes` : root par mot de passe |
| SSH02 | moyenne | `PasswordAuthentication yes` |
| SSH03 | moyenne | `PasswordAuthentication` absent (sshd autorise alors les mots de passe) |
| SSH04 | élevée | `PermitEmptyPasswords yes` |
| SSH05 | moyenne | mots de passe coupés, mais rouverts par PAM et l'authentification interactive |
| SSH06 | élevée | `PermitUserEnvironment` (`LD_PRELOAD` posé par l'utilisateur) |
| SSH07 | moyenne | `StrictModes no` |
| SSH08 | moyenne | authentification par hôte |
| SSH09 | moyenne | `IgnoreRhosts no` |
| SSH10 | élevée | protocole SSH 1 |
| SSH11 | moyenne | algorithme faible (CBC, RC4, 3DES, MD5, SHA-1, DSA…), un constat par algorithme |
| SSH12 | faible | `MaxAuthTries` au-dessus de 6 |
| SSH13 | faible | `X11Forwarding yes` |
| SSH14 | moyenne | `LogLevel QUIET` ou `SILENT` |
| SSH15 | faible | `GatewayPorts` |
| SSH16 | info | option répétée : sshd garde la première valeur |
| SUD01 | élevée | `Defaults !authenticate` |
| SUD02 | élevée | `Defaults !env_reset` |
| SUD03 | élevée | `env_keep` garde `LD_PRELOAD`, `PYTHONPATH`, `BASH_ENV`, `PS4`…, nommément ou par un motif (`LD_*`, `*`) |
| SUD04 | moyenne | `Defaults visiblepw` |
| SUD05 | élevée | `NOPASSWD: ALL` |
| SUD06 | élevée | `ALL` pour tous les utilisateurs |
| SUD07 | élevée | commande qui ouvre un shell root : éditeurs, pagers, interpréteurs, `find`, `tar`, `systemctl`… |
| SUD08 | moyenne | joker dans une commande |
| SUD09 | moyenne | commande sans chemin absolu |
| SUD10 | moyenne | commande interdite par négation (`!/bin/su`), contournable |
| SUD11 | moyenne | `SETENV` |
| GEN01 | info | inclusion non suivie (fichier illisible, cycle ou plus de 16 niveaux) : à vérifier à part |

L'analyse suit la sémantique des deux démons : pour sshd, la première valeur
d'une option gagne, un bloc `Match` court jusqu'à la fin du fichier, et
`Include` (relatif à `/etc/ssh`, motifs triés) est suivi ; pour sudo, une
ligne se prolonge par `\`, `#1000` est un uid et non un commentaire, les
étiquettes valent pour les commandes suivantes de la ligne, et `@include`,
`@includedir` et `#includedir` sont suivis.

## Pourquoi s'y fier

Un vérificateur lit des fichiers écrits par d'autres : s'il les lit mal, il
rassure à tort. Trois garde-fous, chacun pour ce que les autres ne voient pas :

- **Une preuve.** L'analyse (`analyse/`) est prouvée par Rattle pour toute
  suite d'octets : elle se termine, ne panique pas, ne déborde pas, ne lit rien
  hors du texte, et la liste de constats qu'elle rend est exactement celle du
  modèle écrit dans la spécification.
- **Le vrai sshd et le vrai sudo.** Une preuve ne vaut que si le modèle décrit
  le vrai programme : à chaque commit, la CI compare les constats à ce que
  lisent `sshd -T` et `cvtsudoers` sur des fichiers aléatoires.
- **Une seconde implémentation.** La même analyse, écrite à part en Rust
  ordinaire (`reference/`), doit rendre la même sortie sur des fichiers
  aléatoires.

Les limites : Rattle est une préversion de recherche non auditée, et sa preuve
porte sur un modèle de x86 et de Linux ; la couche `cli/` (lecture des
fichiers, inclusions, affichage, JSON) n'est pas prouvée ; un fichier propre ne
veut pas dire un serveur sûr. Le détail, fonction par fonction :
[docs/preuves.md](docs/preuves.md).

## Construire

Il faut Bazel par bazelisk, Git et curl, sur x86-64 Linux.
`scripts/rattle.sh` clone [Rattle](https://github.com/anthropics/rattle) au
commit épinglé et y pose le compilateur amorcé après avoir vérifié son
empreinte. Rattle ne publie pas de binaire : celui-ci est joint à la version
[`outillage-rattle-3237c14`](https://github.com/AVALON-NETWORK/verifconf/releases/tag/outillage-rattle-3237c14).
Pour ne pas lui faire confiance, amorcez Rattle vous-même au même commit
(`./bootstrap.sh`, plusieurs heures) et donnez le résultat par
`RATTLE_BINAIRE=build/rattle` ; le script exige la même empreinte.

```sh
scripts/rattle.sh ../rattle               # écrit user.bazelrc
bazel build //analyse //cli:verifconf     # vérifie les preuves et construit
bazel test //analyse:analyse_test
bazel run //analyse:analyse.dev           # itération rapide sur les preuves
```

La référence se construit avec Cargo :

```sh
cargo build --release --manifest-path reference/Cargo.toml
scripts/differentiel.py reference/target/release/verifconf-reference bazel-bin/cli/verifconf 20000
scripts/fidelite_sshd.py bazel-bin/cli/verifconf 2000      # sshd et ssh requis
scripts/fidelite_sudoers.py bazel-bin/cli/verifconf 2000   # visudo et cvtsudoers requis
```

## Arborescence

| Dossier | Contenu |
|---|---|
| `analyse/` | l'analyse, prouvée `#![total]` : octets, sshd, sudoers, tests |
| `analyse/proofs/` | invariants, mesures et tactique |
| `analyse/specs/` | définitions des spécifications fonctionnelles |
| `cli/` | le programme : arguments, fichiers, inclusions, affichage |
| `reference/` | la même analyse en Rust ordinaire, oracle du test différentiel |
| `scripts/` | test différentiel, confrontation à sshd et à sudo, préparation de Rattle |
| `docs/` | détail des preuves, captures |
| `.github/workflows/` | CI (preuves, tests, référence, différentiel, fidélité) et publication attestée |

## Licence

MIT, voir [LICENSE](LICENSE).
