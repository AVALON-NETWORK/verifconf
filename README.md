# verifconf

[![CI](https://github.com/AVALON-NETWORK/verifconf/actions/workflows/ci.yml/badge.svg)](https://github.com/AVALON-NETWORK/verifconf/actions/workflows/ci.yml)

Un vérificateur de `sshd_config` et de `sudoers` dont l'analyse est prouvée
par [Rattle](https://github.com/anthropics/rattle) : elle se termine sur
n'importe quel fichier, sans panique, débordement ni accès hors bornes, et
ses fonctions de lecture font exactement ce que dit leur spécification.
· [English below](#english)

```text
$ sudo verifconf
/etc/ssh/sshd_config: moyenne SSH03 PasswordAuthentication absent : sshd autorise les mots de passe par défaut
/etc/sudoers.d/90-deploy:4: élevée SUD05 toutes les commandes sans mot de passe (NOPASSWD: ALL) : « ALL »
/etc/sudoers.d/90-deploy:6: élevée SUD07 commande qui permet d'ouvrir un shell en root : « /usr/bin/vim »
```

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

## Ce qui est prouvé, et ce qui ne l'est pas

Le crate `analyse/` porte `#![total]`. Rattle prouve, pour **toute** suite
d'octets en entrée, que chacune de ses fonctions :

- se termine (chaque boucle a une mesure qui décroît) ;
- ne panique pas ;
- ne déborde sur aucune opération entière ;
- ne lit aucun octet hors du texte, et rend des positions qui y restent.

Les fonctions de lecture ont en plus une spécification fonctionnelle
(`ensures`), prouvée elle aussi, sur les définitions de `analyse/specs/Lib.antt` :

| Fonction | Ce qui est prouvé |
|---|---|
| `fin_de_ligne` | rend la position du premier `\n` à partir de `debut`, ou la fin du texte |
| `chercher` | rend la position du premier octet cherché avant `fin`, ou `fin` ; aucun avant |
| `egal`, `egal_sans_casse` | vrai **si et seulement si** la portion vaut le mot, octet pour octet (casse ASCII ignorée pour la seconde) |
| `commence_par` | vrai si et seulement si le mot tient avant `fin` et commence à la position donnée |
| `position`, `position_sans_casse` | rend la **première** occurrence du mot dans la portion, ou signale qu'il n'y en a aucune |
| `contient`, `contient_sans_casse` | vrai si et seulement si le mot apparaît dans la portion |
| `nombre` | rend la valeur décimale des chiffres en tête de la portion, plafonnée au plus grand `u64` |
| `minuscule` | égale la conversion ASCII de la spécification |
| `sshd::retenir` | une option déjà vue garde sa valeur : sshd retient la première, l'analyse aussi |
| `sshd::reconnaitre` | chacune des 21 options est rendue si et seulement si le mot-clé vaut son nom (ou un alias), casse ignorée ; aucune pour un autre mot |
| `sshd::lire_ligne` | le découpage d'une ligne comme sshd : ligne vide ou commentaire, mot-clé jusqu'au premier blanc ou `=`, valeur après un `=` éventuel et sans blancs finaux, premier argument entre guillemets ou jusqu'au premier blanc |
| `sshd::controler` | pour chaque option, le constat exact de chaque règle d'une ligne (SSH01, SSH02, SSH04, SSH06 à SSH15, GEN01) : règle, ligne et portion, ajouté si et seulement si la valeur le demande (`yes`, `no`, `quiet`, `clientspecified`, un `1` dans `Protocol`, plus de 6 essais) ; rien pour les autres options |
| `sshd::algorithmes` | SSH11 : un constat par algorithme de la liste (séparée par virgules ou blancs, préfixe `+` ou `^`) qui contient un fragment faible de la liste écrite dans la spécification, aucun pour un retrait (`-`) |
| `sshd::analyser` | **le résultat entier** : la liste des constats est exactement celle du modèle `Sshd` de la spécification (prouvé n'en admettre qu'une, `proofs/Unicite.antt`), qui lit le fichier ligne par ligne, ouvre un bloc à `Match`, retient la première occurrence de chaque option, signale les répétitions (SSH16, sauf `Include`) et applique pour finir les règles globales (SSH03, SSH05) |
| `sudoers::analyser` | **le résultat entier** : la liste des constats est exactement celle du modèle `Sudoers` (prouvé n'en admettre qu'une), qui lit les lignes logiques (continuations comprises, numéro de ligne exact), retire commentaires et blancs, signale les inclusions (GEN01) et décrit chaque règle : `Defaults` (SUD01 à SUD04, virgules hors guillemets, `env_keep`), alias de commandes, règles utilisateur avec utilisateur cible, étiquettes, options et listes d'hôtes (SUD05 à SUD11) |

Les invariants et les mesures sont dans `analyse/proofs/Invariants.antt`. Une
construction (`bazel build`) qui réussit vaut preuve ; un défaut planté la fait
échouer : une boucle qui ne progresse plus, une lecture après la fin, une
comparaison qui saute le premier octet, une conversion de casse décalée, une
ligne coupée sur `\r`, une option déjà vue qu'on écrase, une règle qui teste le
mauvais mot ou rend la mauvaise portion, un fragment faible oublié, un
séparateur ignoré, une étiquette `NOPASSWD` sans effet, une liste d'hôtes mal
reprise après `:`, un numéro de ligne qui oublie une continuation.

Ce que la preuve ne dit pas :

- que les modèles sont fidèles au vrai sshd et au vrai sudo : ils sont écrits
  pour être lus, une règle après l'autre (`analyse/specs/Lib.antt`), et les
  tests (`analyse/src/tests.rt`) en vérifient des cas connus. Une seconde
  implémentation, écrite en Rust ordinaire (`reference/`), est confrontée à
  l'analyse sur des fichiers aléatoires par `scripts/differentiel.py` : elles
  doivent rendre exactement la même sortie. Enfin, `scripts/fidelite_sshd.py`
  et `scripts/fidelite_sudoers.py` confrontent les modèles aux vrais
  programmes : sur des fichiers aléatoires que `sshd -T` ou `visudo` acceptent,
  les constats doivent être ceux que commande la lecture de `sshd -T` ou de
  `cvtsudoers -f json`. La CI les lance à chaque commit ;
- rien sur `cli/` : la lecture des fichiers, le suivi des inclusions,
  l'affichage et la sortie JSON sont en dialecte Rust, non prouvés, et
  volontairement minces. Le test différentiel les compare quand même à la
  référence, par chemin, en JSON et sur l'entrée standard.

Un fichier propre ne veut pas dire un serveur sûr : `verifconf` lit la
configuration, pas l'état du système (`sshd -T` donne la configuration
effective).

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
| `scripts/` | test différentiel, préparation de Rattle |
| `.github/workflows/` | CI (preuves, tests, référence, différentiel) et publication attestée |

## Licence

MIT, voir [LICENSE](LICENSE).

---

## English

A `sshd_config` and `sudoers` checker whose analysis is proved by
[Rattle](https://github.com/anthropics/rattle): for any input bytes, it
terminates with no panic, no integer overflow and no out-of-bounds access, and
its parsing primitives meet a functional specification.

It reports 16 sshd rules (root login by password, password authentication
left on or reopened through PAM, user environment, weak algorithms, SSH 1,
duplicate options…) and 11 sudoers rules (`!authenticate`, `!env_reset`,
dangerous `env_keep` variables, `NOPASSWD: ALL`, commands that spawn a root
shell, wildcards, relative paths, negations, `SETENV`). It follows each
daemon's semantics: first value wins and `Match` blocks for sshd, line
continuations, uids and tag inheritance for sudo, and includes for both.
Messages are in French; codes are stable.

```sh
sudo verifconf                 # /etc/ssh/sshd_config and /etc/sudoers, with includes
verifconf sshd ./sshd_config
sudo sshd -T | verifconf -     # the effective configuration, defaults included
verifconf --json /etc/ssh/sshd_config
```

Exit status: 0 with no medium or high finding, 1 otherwise, 2 on a read error.
`-` reads standard input; `sshd -T -C user=…,host=…,addr=…` applies `Match`
blocks. `--json` prints an array of
`{"fichier", "ligne", "code", "gravite", "message", "extrait"}` objects.

**What is proved.** The `analyse/` crate is `#![total]`: Rattle proves that
every function terminates, never panics, never overflows and never reads
outside the input. The parsing primitives also have proved `ensures`: line end
and byte search return the first match, comparisons are true exactly when the
bytes match, a returned position is a real occurrence, an sshd option
already seen keeps its first value. For sshd_config, the whole result is
proved: `analyser` returns exactly the findings of the `Sshd` model in the
specification (proved to admit a single result), which splits lines like sshd, opens a block at `Match`, keeps
each option's first occurrence, reports repeats (SSH16) and applies every
single-line rule and the whole-file rules (SSH03, SSH05). For sudoers,
`analyser` returns exactly the findings of the `Sudoers` model (also proved to
admit a single result): logical lines
with continuations, comments, inclusions, `Defaults`, command aliases and
user rules with run-as users, tags, options and host lists. Loop invariants and measures are in
`analyse/proofs/Invariants.antt`; specifications in `analyse/specs/Lib.antt`.

**What is not.** That the models are faithful to the real sshd and sudo (they
are written to be read, rule by rule): unit tests check known cases, and a
differential test compares the analysis with an independent plain-Rust
implementation (`reference/`, `scripts/differentiel.py`), and
`scripts/fidelite_sshd.py` and `scripts/fidelite_sudoers.py` check the
findings against what the real `sshd -T` and `cvtsudoers -f json` read from
random files, on every commit. The
`cli/` layer (file reading, includes, text and JSON output) is plain Rust and
not proved.

**Build.** `scripts/rattle.sh ../rattle` clones Rattle at the pinned commit,
installs the bootstrapped compiler after checking its SHA-256 (attached to the
`outillage-rattle-3237c14` release, or your own bootstrap through
`RATTLE_BINAIRE`) and writes `user.bazelrc`; then
`bazel build //analyse //cli:verifconf` and
`bazel test //analyse:analyse_test`. CI rechecks every proof on each commit,
and each release carries a static binary with a build provenance attestation.

License: MIT.
