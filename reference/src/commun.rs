// SPDX-License-Identifier: MIT

//! Types et outils partagés par les deux analyses.

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Gravite {
    Info,
    Faible,
    Moyenne,
    Elevee,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Regle {
    // sshd_config
    RootParMotDePasse,
    MotDePasseAutorise,
    MotDePasseParDefaut,
    MotDePasseVide,
    MotDePasseParPam,
    EnvironnementUtilisateur,
    StrictModesCoupe,
    HostbasedAutorise,
    RhostsLus,
    ProtocoleUn,
    AlgorithmeFaible,
    EssaisNombreux,
    X11Autorise,
    JournalMuet,
    PortsPasserelle,
    InclusionNonSuivie,
    DoublonIgnore,
    // sudoers
    SansAuthentification,
    EnvironnementGarde,
    VariableDangereuse,
    MotDePasseVisible,
    ToutSansMotDePasse,
    ToutPourTous,
    EchappementShell,
    Joker,
    CheminRelatif,
    Negation,
    SetenvAutorise,
}

impl Regle {
    pub fn code(self) -> &'static str {
        match self {
            Regle::RootParMotDePasse => "SSH01",
            Regle::MotDePasseAutorise => "SSH02",
            Regle::MotDePasseParDefaut => "SSH03",
            Regle::MotDePasseVide => "SSH04",
            Regle::MotDePasseParPam => "SSH05",
            Regle::EnvironnementUtilisateur => "SSH06",
            Regle::StrictModesCoupe => "SSH07",
            Regle::HostbasedAutorise => "SSH08",
            Regle::RhostsLus => "SSH09",
            Regle::ProtocoleUn => "SSH10",
            Regle::AlgorithmeFaible => "SSH11",
            Regle::EssaisNombreux => "SSH12",
            Regle::X11Autorise => "SSH13",
            Regle::JournalMuet => "SSH14",
            Regle::PortsPasserelle => "SSH15",
            Regle::InclusionNonSuivie => "GEN01",
            Regle::DoublonIgnore => "SSH16",
            Regle::SansAuthentification => "SUD01",
            Regle::EnvironnementGarde => "SUD02",
            Regle::VariableDangereuse => "SUD03",
            Regle::MotDePasseVisible => "SUD04",
            Regle::ToutSansMotDePasse => "SUD05",
            Regle::ToutPourTous => "SUD06",
            Regle::EchappementShell => "SUD07",
            Regle::Joker => "SUD08",
            Regle::CheminRelatif => "SUD09",
            Regle::Negation => "SUD10",
            Regle::SetenvAutorise => "SUD11",
        }
    }

    pub fn gravite(self) -> Gravite {
        match self {
            Regle::RootParMotDePasse
            | Regle::MotDePasseVide
            | Regle::EnvironnementUtilisateur
            | Regle::ProtocoleUn
            | Regle::SansAuthentification
            | Regle::EnvironnementGarde
            | Regle::VariableDangereuse
            | Regle::ToutSansMotDePasse
            | Regle::ToutPourTous
            | Regle::EchappementShell => Gravite::Elevee,
            Regle::MotDePasseAutorise
            | Regle::MotDePasseParDefaut
            | Regle::MotDePasseParPam
            | Regle::StrictModesCoupe
            | Regle::HostbasedAutorise
            | Regle::RhostsLus
            | Regle::AlgorithmeFaible
            | Regle::JournalMuet
            | Regle::MotDePasseVisible
            | Regle::Joker
            | Regle::CheminRelatif
            | Regle::Negation
            | Regle::SetenvAutorise => Gravite::Moyenne,
            Regle::EssaisNombreux | Regle::X11Autorise | Regle::PortsPasserelle => Gravite::Faible,
            Regle::InclusionNonSuivie | Regle::DoublonIgnore => Gravite::Info,
        }
    }

    pub fn message(self) -> &'static str {
        match self {
            Regle::RootParMotDePasse => "root peut se connecter avec un mot de passe (PermitRootLogin yes)",
            Regle::MotDePasseAutorise => "authentification par mot de passe autorisée",
            Regle::MotDePasseParDefaut => {
                "PasswordAuthentication absent : sshd autorise les mots de passe par défaut"
            }
            Regle::MotDePasseVide => "mots de passe vides acceptés",
            Regle::MotDePasseParPam => {
                "PasswordAuthentication no, mais l'authentification interactive par PAM accepte encore les mots de passe"
            }
            Regle::EnvironnementUtilisateur => {
                "PermitUserEnvironment : un utilisateur peut poser LD_PRELOAD et contourner ses restrictions"
            }
            Regle::StrictModesCoupe => "StrictModes no : sshd ne vérifie plus les droits des fichiers de l'utilisateur",
            Regle::HostbasedAutorise => "authentification par hôte autorisée",
            Regle::RhostsLus => "IgnoreRhosts no : .rhosts et .shosts sont lus",
            Regle::ProtocoleUn => "protocole SSH 1 demandé",
            Regle::AlgorithmeFaible => "algorithme faible ou obsolète",
            Regle::EssaisNombreux => "MaxAuthTries au-dessus de 6",
            Regle::X11Autorise => "transfert X11 autorisé",
            Regle::JournalMuet => "LogLevel QUIET ou SILENT : plus aucune trace des connexions",
            Regle::PortsPasserelle => "GatewayPorts : les ports transférés écoutent sur toutes les interfaces",
            Regle::InclusionNonSuivie => "fichier inclus non analysé : le vérifier à part",
            Regle::DoublonIgnore => "option répétée : sshd garde la première valeur, celle-ci est ignorée",
            Regle::SansAuthentification => "Defaults !authenticate : sudo ne demande plus de mot de passe",
            Regle::EnvironnementGarde => "Defaults !env_reset : l'environnement de l'appelant passe à root",
            Regle::VariableDangereuse => "variable gardée par env_keep qui permet d'exécuter du code",
            Regle::MotDePasseVisible => "Defaults visiblepw : le mot de passe peut s'afficher",
            Regle::ToutSansMotDePasse => "toutes les commandes sans mot de passe (NOPASSWD: ALL)",
            Regle::ToutPourTous => "toutes les commandes pour tous les utilisateurs",
            Regle::EchappementShell => "commande qui permet d'ouvrir un shell en root",
            Regle::Joker => "joker dans une commande : les arguments ne sont plus maîtrisés",
            Regle::CheminRelatif => "commande sans chemin absolu",
            Regle::Negation => "commande interdite par négation : se contourne par une copie ou un lien",
            Regle::SetenvAutorise => "SETENV : l'appelant choisit l'environnement de la commande",
        }
    }
}

/// Un constat : la règle, la ligne (1 pour la première, 0 pour le fichier
/// entier) et la portion du texte en cause (`debut..fin`, vide si aucune).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Constat {
    pub regle: Regle,
    pub ligne: usize,
    pub debut: usize,
    pub fin: usize,
}

pub fn est_blanc(b: u8) -> bool {
    b == b' ' || b == b'\t' || b == b'\r' || b == 0x0b || b == 0x0c
}

pub fn minuscule(b: u8) -> u8 {
    if b.is_ascii_uppercase() {
        b + 32
    } else {
        b
    }
}

/// `texte[debut..fin]` vaut `mot`, sans tenir compte de la casse ASCII.
pub fn egal_sans_casse(texte: &[u8], debut: usize, fin: usize, mot: &[u8]) -> bool {
    if fin < debut || fin > texte.len() || fin - debut != mot.len() {
        return false;
    }
    let mut i = 0;
    while i < mot.len() {
        if minuscule(texte[debut + i]) != minuscule(mot[i]) {
            return false;
        }
        i += 1;
    }
    true
}

/// `texte[debut..fin]` vaut exactement `mot`.
pub fn egal(texte: &[u8], debut: usize, fin: usize, mot: &[u8]) -> bool {
    if fin < debut || fin > texte.len() || fin - debut != mot.len() {
        return false;
    }
    let mut i = 0;
    while i < mot.len() {
        if texte[debut + i] != mot[i] {
            return false;
        }
        i += 1;
    }
    true
}

/// `mot` apparaît dans `texte[debut..fin]`.
pub fn contient(texte: &[u8], debut: usize, fin: usize, mot: &[u8]) -> bool {
    if fin > texte.len() || fin < debut || mot.len() > fin - debut {
        return false;
    }
    let mut i = debut;
    while i + mot.len() <= fin {
        if egal(texte, i, i + mot.len(), mot) {
            return true;
        }
        i += 1;
    }
    false
}

/// Fin de la ligne physique qui commence à `debut` (position du `\n`, ou fin du texte).
pub fn fin_de_ligne(texte: &[u8], debut: usize) -> usize {
    let mut i = debut;
    while i < texte.len() && texte[i] != b'\n' {
        i += 1;
    }
    i
}

pub fn sauter_blancs(texte: &[u8], mut i: usize, fin: usize) -> usize {
    while i < fin && est_blanc(texte[i]) {
        i += 1;
    }
    i
}

pub fn retirer_blancs_finaux(texte: &[u8], debut: usize, mut fin: usize) -> usize {
    while fin > debut && est_blanc(texte[fin - 1]) {
        fin -= 1;
    }
    fin
}
