# Preuves de verifconf

Le détail de ce que Rattle prouve sur l'analyse, et de ce qui reste hors
preuve. Résumé dans le [README](../README.md).

## Ce qui est prouvé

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

## Ce que la preuve ne dit pas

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
