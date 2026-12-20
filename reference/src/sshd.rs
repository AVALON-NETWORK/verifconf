// SPDX-License-Identifier: MIT

//! Analyse de `sshd_config` (sshd_config(5), OpenSSH 9).
//!
//! sshd garde la **première** valeur d'une option ; un bloc `Match` court
//! jusqu'à la fin du fichier et ne s'applique qu'aux connexions qu'il désigne.
//! Les options vues avant le premier `Match` forment la configuration globale ;
//! celles d'un bloc `Match` sont contrôlées une à une.

use crate::commun::{
    contient, egal_sans_casse, est_blanc, fin_de_ligne, minuscule, retirer_blancs_finaux, sauter_blancs, Constat, Regle,
};

/// Les options que l'analyse connaît, dans l'ordre de `MOTS`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Option_ {
    PermitRootLogin,
    PasswordAuthentication,
    PermitEmptyPasswords,
    KbdInteractiveAuthentication,
    UsePam,
    PermitUserEnvironment,
    StrictModes,
    HostbasedAuthentication,
    IgnoreRhosts,
    Protocol,
    Ciphers,
    Macs,
    KexAlgorithms,
    HostKeyAlgorithms,
    PubkeyAcceptedAlgorithms,
    MaxAuthTries,
    X11Forwarding,
    LogLevel,
    GatewayPorts,
    Include,
    Match,
}

const NOMBRE: usize = 21;

/// Les mots-clés, sans casse ; un alias renvoie à la même option.
const MOTS: [(&[u8], Option_); 23] = [
    (b"permitrootlogin", Option_::PermitRootLogin),
    (b"passwordauthentication", Option_::PasswordAuthentication),
    (b"permitemptypasswords", Option_::PermitEmptyPasswords),
    (b"kbdinteractiveauthentication", Option_::KbdInteractiveAuthentication),
    (
        b"challengeresponseauthentication",
        Option_::KbdInteractiveAuthentication,
    ),
    (b"usepam", Option_::UsePam),
    (b"permituserenvironment", Option_::PermitUserEnvironment),
    (b"strictmodes", Option_::StrictModes),
    (b"hostbasedauthentication", Option_::HostbasedAuthentication),
    (b"ignorerhosts", Option_::IgnoreRhosts),
    (b"protocol", Option_::Protocol),
    (b"ciphers", Option_::Ciphers),
    (b"macs", Option_::Macs),
    (b"kexalgorithms", Option_::KexAlgorithms),
    (b"hostkeyalgorithms", Option_::HostKeyAlgorithms),
    (b"pubkeyacceptedalgorithms", Option_::PubkeyAcceptedAlgorithms),
    (b"pubkeyacceptedkeytypes", Option_::PubkeyAcceptedAlgorithms),
    (b"maxauthtries", Option_::MaxAuthTries),
    (b"x11forwarding", Option_::X11Forwarding),
    (b"loglevel", Option_::LogLevel),
    (b"gatewayports", Option_::GatewayPorts),
    (b"include", Option_::Include),
    (b"match", Option_::Match),
];

/// Fragments d'algorithmes faibles ou obsolètes (chiffrement, MAC, échange
/// de clés, signatures SHA-1).
const FAIBLES: [&[u8]; 14] = [
    b"-cbc",
    b"arcfour",
    b"3des",
    b"blowfish",
    b"cast128",
    b"hmac-md5",
    b"hmac-sha1",
    b"umac-64",
    b"hmac-ripemd160",
    b"diffie-hellman-group1-sha1",
    b"diffie-hellman-group14-sha1",
    b"diffie-hellman-group-exchange-sha1",
    b"ssh-dss",
    b"rijndael-cbc",
];

/// Une ligne d'option : le mot-clé, puis la valeur entière et son premier argument.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ligne {
    pub option: Option<Option_>,
    pub valeur: (usize, usize),
    pub argument: (usize, usize),
}

/// Découpe la ligne `texte[debut..fin]` : `None` pour une ligne vide ou un
/// commentaire. Le séparateur est un blanc ou un `=` entouré de blancs.
pub fn lire_ligne(texte: &[u8], debut: usize, fin: usize) -> Option<Ligne> {
    let i = sauter_blancs(texte, debut, fin);
    if i == fin || texte[i] == b'#' {
        return None;
    }
    let mut j = i;
    while j < fin && !est_blanc(texte[j]) && texte[j] != b'=' {
        j += 1;
    }
    let mut v = sauter_blancs(texte, j, fin);
    if v < fin && texte[v] == b'=' {
        v = sauter_blancs(texte, v + 1, fin);
    }
    let fin_valeur = retirer_blancs_finaux(texte, v, fin);
    // Premier argument, guillemets retirés.
    let (mut a, mut b) = (v, v);
    if v < fin_valeur && texte[v] == b'"' {
        a = v + 1;
        b = a;
        while b < fin_valeur && texte[b] != b'"' {
            b += 1;
        }
    } else {
        while b < fin_valeur && !est_blanc(texte[b]) {
            b += 1;
        }
    }
    Some(Ligne {
        option: reconnaitre(texte, i, j),
        valeur: (v, fin_valeur),
        argument: (a, b),
    })
}

fn reconnaitre(texte: &[u8], debut: usize, fin: usize) -> Option<Option_> {
    let mut k = 0;
    while k < MOTS.len() {
        if egal_sans_casse(texte, debut, fin, MOTS[k].0) {
            return Some(MOTS[k].1);
        }
        k += 1;
    }
    None
}

fn indice(o: Option_) -> usize {
    o as usize
}

fn vaut(texte: &[u8], arg: (usize, usize), mot: &[u8]) -> bool {
    egal_sans_casse(texte, arg.0, arg.1, mot)
}

/// Les règles qui ne dépendent que d'une ligne.
fn controler(texte: &[u8], numero: usize, l: &Ligne, constats: &mut Vec<Constat>) {
    let Some(option) = l.option else { return };
    let arg = l.argument;
    let mut signaler = |regle: Regle, (debut, fin): (usize, usize)| {
        constats.push(Constat {
            regle,
            ligne: numero,
            debut,
            fin,
        });
    };
    match option {
        Option_::PermitRootLogin if vaut(texte, arg, b"yes") => signaler(Regle::RootParMotDePasse, arg),
        Option_::PasswordAuthentication if vaut(texte, arg, b"yes") => signaler(Regle::MotDePasseAutorise, arg),
        Option_::PermitEmptyPasswords if vaut(texte, arg, b"yes") => signaler(Regle::MotDePasseVide, arg),
        Option_::PermitUserEnvironment if !vaut(texte, arg, b"no") => signaler(Regle::EnvironnementUtilisateur, arg),
        Option_::StrictModes if vaut(texte, arg, b"no") => signaler(Regle::StrictModesCoupe, arg),
        Option_::HostbasedAuthentication if vaut(texte, arg, b"yes") => signaler(Regle::HostbasedAutorise, arg),
        Option_::IgnoreRhosts if vaut(texte, arg, b"no") => signaler(Regle::RhostsLus, arg),
        Option_::Protocol if contient(texte, l.valeur.0, l.valeur.1, b"1") => signaler(Regle::ProtocoleUn, l.valeur),
        Option_::MaxAuthTries if nombre(texte, arg) > 6 => signaler(Regle::EssaisNombreux, arg),
        Option_::X11Forwarding if vaut(texte, arg, b"yes") => signaler(Regle::X11Autorise, arg),
        Option_::LogLevel if vaut(texte, arg, b"quiet") || vaut(texte, arg, b"silent") => {
            signaler(Regle::JournalMuet, arg)
        }
        Option_::GatewayPorts if vaut(texte, arg, b"yes") || vaut(texte, arg, b"clientspecified") => {
            signaler(Regle::PortsPasserelle, arg)
        }
        Option_::Include => signaler(Regle::InclusionNonSuivie, l.valeur),
        Option_::Ciphers
        | Option_::Macs
        | Option_::KexAlgorithms
        | Option_::HostKeyAlgorithms
        | Option_::PubkeyAcceptedAlgorithms => algorithmes(texte, numero, arg, constats),
        _ => {}
    }
}

/// Une liste d'algorithmes séparés par des virgules, préfixe `+`, `-` ou `^`
/// compris : un constat par algorithme faible. Un retrait (`-`) n'en est pas un.
fn algorithmes(texte: &[u8], numero: usize, (debut, fin): (usize, usize), constats: &mut Vec<Constat>) {
    let mut i = debut;
    let retrait = i < fin && texte[i] == b'-';
    if i < fin && (texte[i] == b'+' || texte[i] == b'-' || texte[i] == b'^') {
        i += 1;
    }
    if retrait {
        return;
    }
    while i < fin {
        let mut j = i;
        while j < fin && texte[j] != b',' && !est_blanc(texte[j]) {
            j += 1;
        }
        let mut k = 0;
        while k < FAIBLES.len() {
            if contient_sans_casse(texte, i, j, FAIBLES[k]) {
                constats.push(Constat {
                    regle: Regle::AlgorithmeFaible,
                    ligne: numero,
                    debut: i,
                    fin: j,
                });
                break;
            }
            k += 1;
        }
        i = j + 1;
    }
}

fn contient_sans_casse(texte: &[u8], debut: usize, fin: usize, mot: &[u8]) -> bool {
    if mot.len() > fin - debut {
        return false;
    }
    let mut i = debut;
    while i + mot.len() <= fin {
        let mut k = 0;
        while k < mot.len() && minuscule(texte[i + k]) == mot[k] {
            k += 1;
        }
        if k == mot.len() {
            return true;
        }
        i += 1;
    }
    false
}

/// Un entier décimal, saturé ; 0 s'il n'y a pas de chiffre.
fn nombre(texte: &[u8], (debut, fin): (usize, usize)) -> u64 {
    let mut n: u64 = 0;
    let mut i = debut;
    while i < fin && texte[i].is_ascii_digit() {
        n = n.saturating_mul(10).saturating_add(u64::from(texte[i] - b'0'));
        i += 1;
    }
    n
}

/// La première occurrence de chaque option avant le premier `Match` : la
/// configuration globale que sshd applique (numéro de ligne et ligne).
pub type Effectives = [Option<(usize, Ligne)>; NOMBRE];

pub fn analyser(texte: &[u8]) -> Vec<Constat> {
    let mut constats = Vec::new();
    let mut effectives: Effectives = [None; NOMBRE];
    let mut dans_match = false;
    let mut debut = 0;
    let mut numero = 1;
    while debut <= texte.len() {
        let fin = fin_de_ligne(texte, debut);
        if let Some(l) = lire_ligne(texte, debut, fin) {
            if l.option == Some(Option_::Match) {
                dans_match = true;
            } else if let Some(o) = l.option {
                if !dans_match {
                    if effectives[indice(o)].is_none() {
                        effectives[indice(o)] = Some((numero, l));
                        controler(texte, numero, &l, &mut constats);
                    } else if o != Option_::Include {
                        constats.push(Constat {
                            regle: Regle::DoublonIgnore,
                            ligne: numero,
                            debut: l.valeur.0,
                            fin: l.valeur.1,
                        });
                    } else {
                        controler(texte, numero, &l, &mut constats);
                    }
                } else {
                    controler(texte, numero, &l, &mut constats);
                }
            }
        }
        if fin == texte.len() {
            break;
        }
        debut = fin + 1;
        numero += 1;
    }
    globales(texte, &effectives, &mut constats);
    constats
}

/// Les règles qui portent sur la configuration globale entière.
fn globales(texte: &[u8], e: &Effectives, constats: &mut Vec<Constat>) {
    let mot_de_passe = e[indice(Option_::PasswordAuthentication)];
    match mot_de_passe {
        None => constats.push(Constat {
            regle: Regle::MotDePasseParDefaut,
            ligne: 0,
            debut: 0,
            fin: 0,
        }),
        Some((_, l)) if vaut(texte, l.argument, b"no") => {
            // KbdInteractiveAuthentication vaut yes par défaut ; UsePAM, no.
            let interactif = match e[indice(Option_::KbdInteractiveAuthentication)] {
                None => true,
                Some((_, k)) => vaut(texte, k.argument, b"yes"),
            };
            let pam = match e[indice(Option_::UsePam)] {
                None => false,
                Some((_, p)) => vaut(texte, p.argument, b"yes"),
            };
            if interactif && pam {
                let (numero, debut, fin) = match e[indice(Option_::KbdInteractiveAuthentication)] {
                    Some((n, k)) => (n, k.argument.0, k.argument.1),
                    None => (0, 0, 0),
                };
                constats.push(Constat {
                    regle: Regle::MotDePasseParPam,
                    ligne: numero,
                    debut,
                    fin,
                });
            }
        }
        Some(_) => {}
    }
}
