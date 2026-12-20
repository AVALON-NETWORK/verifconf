// SPDX-License-Identifier: MIT

//! Analyse de `sudoers` (sudoers(5), sudo 1.9).
//!
//! Une ligne logique se prolonge par une barre oblique inverse en fin de ligne.
//! `#` ouvre un commentaire, sauf devant un chiffre (`#1000` est un uid) et dans
//! `#include` ou `#includedir`. Les étiquettes (`NOPASSWD:`…) et l'utilisateur
//! cible (`(root)`) valent pour les commandes suivantes de la même ligne.

use crate::commun::{egal, est_blanc, Constat, Regle};

const ETIQUETTES: [&[u8]; 16] = [
    b"NOPASSWD",
    b"PASSWD",
    b"NOEXEC",
    b"EXEC",
    b"SETENV",
    b"NOSETENV",
    b"LOG_INPUT",
    b"NOLOG_INPUT",
    b"LOG_OUTPUT",
    b"NOLOG_OUTPUT",
    b"MAIL",
    b"NOMAIL",
    b"FOLLOW",
    b"NOFOLLOW",
    b"INTERCEPT",
    b"NOINTERCEPT",
];

/// Programmes qui ouvrent un shell, lisent ou écrivent n'importe quel fichier,
/// ou exécutent une commande donnée en argument (voir GTFOBins).
const ECHAPPEMENTS: [&[u8]; 72] = [
    b"sh",
    b"bash",
    b"dash",
    b"zsh",
    b"ksh",
    b"csh",
    b"tcsh",
    b"fish",
    b"busybox",
    b"env",
    b"vi",
    b"vim",
    b"view",
    b"vimdiff",
    b"rvim",
    b"nvim",
    b"ex",
    b"ed",
    b"nano",
    b"pico",
    b"emacs",
    b"less",
    b"more",
    b"most",
    b"man",
    b"pg",
    b"find",
    b"awk",
    b"gawk",
    b"mawk",
    b"nawk",
    b"tclsh",
    b"wish",
    b"expect",
    b"gdb",
    b"strace",
    b"ltrace",
    b"tar",
    b"zip",
    b"rsync",
    b"scp",
    b"sftp",
    b"ftp",
    b"git",
    b"ssh",
    b"nmap",
    b"tee",
    b"cp",
    b"mv",
    b"dd",
    b"chmod",
    b"chown",
    b"install",
    b"ln",
    b"journalctl",
    b"systemctl",
    b"docker",
    b"podman",
    b"apt",
    b"apt-get",
    b"dpkg",
    b"rpm",
    b"yum",
    b"dnf",
    b"pacman",
    b"make",
    b"script",
    b"socat",
    b"crontab",
    b"mount",
    b"sed",
    b"xargs",
];

/// Interpréteurs, avec ou sans numéro de version (`python3.12`).
const INTERPRETES: [&[u8]; 7] = [b"python", b"perl", b"ruby", b"php", b"lua", b"node", b"pip"];

/// Variables qui font exécuter du code au programme lancé.
const VARIABLES: [&[u8]; 14] = [
    b"LD_PRELOAD",
    b"LD_LIBRARY_PATH",
    b"LD_AUDIT",
    b"PYTHONPATH",
    b"PYTHONSTARTUP",
    b"PERL5LIB",
    b"PERL5OPT",
    b"RUBYLIB",
    b"RUBYOPT",
    b"NODE_OPTIONS",
    b"BASH_ENV",
    b"ENV",
    b"SHELLOPTS",
    b"PS4",
];

/// Un blanc, un saut de ligne (dans une ligne logique, il suit toujours une
/// barre oblique inverse) ou la barre oblique inverse qui le précède.
fn blanc(texte: &[u8], i: usize) -> bool {
    let b = texte[i];
    est_blanc(b) || b == b'\n' || (b == b'\\' && i + 1 < texte.len() && texte[i + 1] == b'\n')
}

fn sauter(texte: &[u8], mut i: usize, fin: usize) -> usize {
    while i < fin && blanc(texte, i) {
        i += 1;
    }
    i
}

fn rogner(texte: &[u8], debut: usize, mut fin: usize) -> usize {
    while fin > debut && blanc(texte, fin - 1) {
        fin -= 1;
    }
    fin
}

/// Fin de la ligne logique qui commence à `debut`, et nombre de sauts de ligne
/// qu'elle contient.
fn fin_logique(texte: &[u8], debut: usize) -> (usize, usize) {
    let mut i = debut;
    let mut sauts = 0;
    while i < texte.len() {
        if texte[i] == b'\n' {
            if i > debut && texte[i - 1] == b'\\' {
                sauts += 1;
            } else {
                break;
            }
        }
        i += 1;
    }
    (i, sauts)
}

fn commence_par(texte: &[u8], i: usize, fin: usize, mot: &[u8]) -> bool {
    i + mot.len() <= fin && egal(texte, i, i + mot.len(), mot)
}

/// Début du commentaire de `texte[debut..fin]`, ou `fin`.
fn debut_commentaire(texte: &[u8], debut: usize, fin: usize) -> usize {
    let mut guillemets = false;
    let mut i = debut;
    while i < fin {
        let b = texte[i];
        if b == b'"' {
            guillemets = !guillemets;
        } else if b == b'#' && !guillemets && !(i + 1 < fin && texte[i + 1].is_ascii_digit()) {
            return i;
        }
        i += 1;
    }
    fin
}

fn est_mot(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Fin du mot (lettres, chiffres, `_`) qui commence à `i`.
fn fin_mot(texte: &[u8], mut i: usize, fin: usize) -> usize {
    while i < fin && est_mot(texte[i]) {
        i += 1;
    }
    i
}

pub fn analyser(texte: &[u8]) -> Vec<Constat> {
    let mut constats = Vec::new();
    let mut debut = 0;
    let mut numero = 1;
    while debut < texte.len() {
        let (fin, sauts) = fin_logique(texte, debut);
        let i = sauter(texte, debut, fin);
        if commence_par(texte, i, fin, b"#include") || commence_par(texte, i, fin, b"@include") {
            let r = rogner(texte, i, fin);
            constats.push(Constat {
                regle: Regle::InclusionNonSuivie,
                ligne: numero,
                debut: i,
                fin: r,
            });
        } else {
            let fin_utile = rogner(texte, i, debut_commentaire(texte, i, fin));
            if i < fin_utile {
                ligne(texte, numero, i, fin_utile, &mut constats);
            }
        }
        numero += 1 + sauts;
        debut = fin + 1;
    }
    constats
}

fn ligne(texte: &[u8], numero: usize, debut: usize, fin: usize, constats: &mut Vec<Constat>) {
    let j = fin_mot(texte, debut, fin);
    if egal(texte, debut, j, b"Defaults") {
        // Une portée éventuelle (`Defaults:alice`, `Defaults!/bin/ls`…) va jusqu'au blanc.
        let mut k = j;
        while k < fin && !blanc(texte, k) {
            k += 1;
        }
        reglages(texte, numero, k, fin, constats);
    } else if egal(texte, debut, j, b"Cmnd_Alias") || egal(texte, debut, j, b"Cmd_Alias") {
        alias_de_commandes(texte, numero, j, fin, constats);
    } else if egal(texte, debut, j, b"User_Alias")
        || egal(texte, debut, j, b"Runas_Alias")
        || egal(texte, debut, j, b"Host_Alias")
    {
    } else {
        regle_utilisateur(texte, numero, debut, fin, constats);
    }
}

/// Les éléments d'une ligne `Defaults`, séparés par des virgules hors guillemets.
fn reglages(texte: &[u8], numero: usize, mut i: usize, fin: usize, constats: &mut Vec<Constat>) {
    while i < fin {
        let mut j = i;
        let mut guillemets = false;
        while j < fin && (guillemets || texte[j] != b',') {
            if texte[j] == b'"' {
                guillemets = !guillemets;
            }
            j += 1;
        }
        reglage(texte, numero, sauter(texte, i, j), rogner(texte, i, j), constats);
        i = j + 1;
    }
}

fn reglage(texte: &[u8], numero: usize, debut: usize, fin: usize, constats: &mut Vec<Constat>) {
    if debut >= fin {
        return;
    }
    let mut signaler = |regle| {
        constats.push(Constat {
            regle,
            ligne: numero,
            debut,
            fin,
        })
    };
    if texte[debut] == b'!' {
        let a = sauter(texte, debut + 1, fin);
        let b = fin_mot(texte, a, fin);
        if egal(texte, a, b, b"authenticate") {
            signaler(Regle::SansAuthentification);
        } else if egal(texte, a, b, b"env_reset") {
            signaler(Regle::EnvironnementGarde);
        }
        return;
    }
    let b = fin_mot(texte, debut, fin);
    if egal(texte, debut, b, b"visiblepw") && sauter(texte, b, fin) == fin {
        signaler(Regle::MotDePasseVisible);
    } else if egal(texte, debut, b, b"env_keep") {
        let mut v = sauter(texte, b, fin);
        if v < fin && texte[v] == b'+' {
            v += 1;
        }
        if v < fin && texte[v] == b'=' {
            variables(texte, numero, v + 1, fin, constats);
        }
    }
}

/// Les variables dangereuses d'une liste `env_keep`, chacune entière ; un nom
/// suivi de `*` (ou `*` seul) garde toutes les variables qui commencent ainsi.
fn variables(texte: &[u8], numero: usize, debut: usize, fin: usize, constats: &mut Vec<Constat>) {
    let mut i = debut;
    while i < fin {
        let j = if est_mot(texte[i]) { fin_mot(texte, i, fin) } else { i };
        let joker = j < fin && texte[j] == b'*';
        if j == i && !joker {
            i += 1;
            continue;
        }
        let nom = &texte[i..j];
        let dangereuse = VARIABLES
            .iter()
            .any(|v| if joker { v.starts_with(nom) } else { *v == nom });
        let fin_nom = if joker { j + 1 } else { j };
        if dangereuse {
            constats.push(Constat {
                regle: Regle::VariableDangereuse,
                ligne: numero,
                debut: i,
                fin: fin_nom,
            });
        }
        i = fin_nom;
    }
}

/// `Cmnd_Alias NOM = cmd, cmd : NOM2 = cmd` : chaque commande est contrôlée
/// comme dans une règle, sans étiquette.
fn alias_de_commandes(texte: &[u8], numero: usize, mut i: usize, fin: usize, constats: &mut Vec<Constat>) {
    while i < fin {
        let mut j = i;
        while j < fin && texte[j] != b':' {
            j += 1;
        }
        let mut egal_ = i;
        while egal_ < j && texte[egal_] != b'=' {
            egal_ += 1;
        }
        if egal_ < j {
            let mut etat = Etat {
                tous: false,
                sans_mot_de_passe: false,
                setenv: false,
                setenv_signale: false,
            };
            commandes(texte, numero, egal_ + 1, j, &mut etat, constats);
        }
        i = j + 1;
    }
}

struct Etat {
    tous: bool,
    sans_mot_de_passe: bool,
    setenv: bool,
    setenv_signale: bool,
}

/// `utilisateurs hôtes = (cible) ÉTIQUETTES: commande, …`.
fn regle_utilisateur(texte: &[u8], numero: usize, debut: usize, fin: usize, constats: &mut Vec<Constat>) {
    let mut egal_ = debut;
    while egal_ < fin && texte[egal_] != b'=' {
        egal_ += 1;
    }
    if egal_ == fin {
        return;
    }
    let u = fin_mot(texte, debut, fin);
    let tous = egal(texte, debut, u, b"ALL") && (u == fin || blanc(texte, u));
    let mut etat = Etat {
        tous,
        sans_mot_de_passe: false,
        setenv: false,
        setenv_signale: false,
    };
    commandes(texte, numero, egal_ + 1, fin, &mut etat, constats);
}

/// Les commandes séparées par des virgules ; un `:` qui ne suit pas une
/// étiquette ouvre une autre liste d'hôtes (`hôte = commandes`).
fn commandes(texte: &[u8], numero: usize, mut i: usize, fin: usize, etat: &mut Etat, constats: &mut Vec<Constat>) {
    while i < fin {
        let (j, suite) = fin_commande(texte, i, fin);
        commande(texte, numero, i, j, etat, constats);
        if j < fin && texte[j] == b':' {
            // Une autre liste d'hôtes repart sans étiquette.
            etat.sans_mot_de_passe = false;
            etat.setenv = false;
        }
        i = suite;
    }
}

/// Fin de la commande qui commence à `i`, et début de la suivante.
fn fin_commande(texte: &[u8], i: usize, fin: usize) -> (usize, usize) {
    let mut j = i;
    let mut parentheses = 0usize;
    while j < fin {
        let b = texte[j];
        if b == b'(' {
            parentheses += 1;
        } else if b == b')' {
            parentheses = parentheses.saturating_sub(1);
        } else if parentheses == 0 && b == b',' {
            return (j, j + 1);
        } else if parentheses == 0 && b == b':' && !apres_etiquette(texte, i, j) {
            // Autre liste d'hôtes : on reprend après son `=`.
            let mut k = j + 1;
            while k < fin && texte[k] != b'=' {
                k += 1;
            }
            return (j, if k < fin { k + 1 } else { fin });
        }
        j += 1;
    }
    (j, fin)
}

/// Le mot qui finit juste avant `j` est une étiquette connue.
fn apres_etiquette(texte: &[u8], debut: usize, j: usize) -> bool {
    let mut a = j;
    while a > debut && est_mot(texte[a - 1]) {
        a -= 1;
    }
    etiquette(texte, a, j)
}

fn etiquette(texte: &[u8], a: usize, b: usize) -> bool {
    let mut k = 0;
    while k < ETIQUETTES.len() {
        if egal(texte, a, b, ETIQUETTES[k]) {
            return true;
        }
        k += 1;
    }
    false
}

fn commande(texte: &[u8], numero: usize, debut: usize, fin: usize, etat: &mut Etat, constats: &mut Vec<Constat>) {
    let mut i = sauter(texte, debut, fin);
    let fin = rogner(texte, i, fin);
    // Utilisateur cible.
    if i < fin && texte[i] == b'(' {
        while i < fin && texte[i] != b')' {
            i += 1;
        }
        i = sauter(texte, (i + 1).min(fin), fin);
    }
    // Étiquettes (`NOPASSWD:`) et options (`CWD=*`, `TIMEOUT=10`).
    loop {
        let j = fin_mot(texte, i, fin);
        if j > i && j < fin && texte[j] == b':' && etiquette(texte, i, j) {
            if egal(texte, i, j, b"NOPASSWD") {
                etat.sans_mot_de_passe = true;
            } else if egal(texte, i, j, b"PASSWD") {
                etat.sans_mot_de_passe = false;
            } else if egal(texte, i, j, b"SETENV") {
                etat.setenv = true;
            } else if egal(texte, i, j, b"NOSETENV") {
                etat.setenv = false;
            }
            i = sauter(texte, j + 1, fin);
        } else if j > i && j < fin && texte[j] == b'=' && majuscules(texte, i, j) {
            let mut k = j;
            while k < fin && !blanc(texte, k) {
                k += 1;
            }
            i = sauter(texte, k, fin);
        } else {
            break;
        }
    }
    if i >= fin {
        return;
    }
    let mut signaler = |regle, debut, fin| {
        constats.push(Constat {
            regle,
            ligne: numero,
            debut,
            fin,
        })
    };
    if texte[i] == b'!' {
        signaler(Regle::Negation, i, fin);
        return;
    }
    let mut c = i;
    while c < fin && !blanc(texte, c) {
        c += 1;
    }
    if etat.setenv && !etat.setenv_signale {
        etat.setenv_signale = true;
        signaler(Regle::SetenvAutorise, i, fin);
    }
    if egal(texte, i, c, b"ALL") {
        if etat.tous {
            signaler(Regle::ToutPourTous, i, c);
        }
        if etat.sans_mot_de_passe {
            signaler(Regle::ToutSansMotDePasse, i, c);
        }
        return;
    }
    if majuscules(texte, i, c) || egal(texte, i, c, b"sudoedit") {
        // Alias de commandes (contrôlé à sa définition) ou sudoedit.
        return;
    }
    if texte[i] != b'/' {
        signaler(Regle::CheminRelatif, i, c);
    }
    let mut base = c;
    while base > i && texte[base - 1] != b'/' {
        base -= 1;
    }
    if echappement(texte, base, c) {
        signaler(Regle::EchappementShell, i, c);
    }
    let mut k = i;
    while k < fin {
        if texte[k] == b'*' || texte[k] == b'?' || texte[k] == b'[' {
            signaler(Regle::Joker, i, fin);
            break;
        }
        k += 1;
    }
}

fn majuscules(texte: &[u8], a: usize, b: usize) -> bool {
    if a >= b || !texte[a].is_ascii_uppercase() {
        return false;
    }
    let mut i = a;
    while i < b {
        let x = texte[i];
        if !(x.is_ascii_uppercase() || x.is_ascii_digit() || x == b'_') {
            return false;
        }
        i += 1;
    }
    true
}

fn echappement(texte: &[u8], a: usize, b: usize) -> bool {
    let mut k = 0;
    while k < ECHAPPEMENTS.len() {
        if egal(texte, a, b, ECHAPPEMENTS[k]) {
            return true;
        }
        k += 1;
    }
    k = 0;
    while k < INTERPRETES.len() {
        let n = INTERPRETES[k].len();
        if a + n <= b && egal(texte, a, a + n, INTERPRETES[k]) {
            let mut i = a + n;
            while i < b && (texte[i].is_ascii_digit() || texte[i] == b'.') {
                i += 1;
            }
            if i == b {
                return true;
            }
        }
        k += 1;
    }
    false
}
