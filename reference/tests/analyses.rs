// SPDX-License-Identifier: MIT

use verifconf_reference::{sshd, sudoers, Constat, Regle};

fn regles(c: &[Constat]) -> Vec<(Regle, usize)> {
    c.iter().map(|c| (c.regle, c.ligne)).collect()
}

fn extrait<'a>(texte: &'a str, c: &Constat) -> &'a str {
    &texte[c.debut..c.fin]
}

// ---------------------------------------------------------------- sshd

#[test]
fn sshd_durci_ne_donne_rien() {
    let t = "PermitRootLogin no\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nUsePAM yes\n";
    assert_eq!(regles(&sshd::analyser(t.as_bytes())), vec![]);
}

#[test]
fn sshd_premiere_valeur_gagne() {
    let t = "PermitRootLogin no\nPermitRootLogin yes\nPasswordAuthentication no\n";
    assert_eq!(regles(&sshd::analyser(t.as_bytes())), vec![(Regle::DoublonIgnore, 2)]);
    let t = "PermitRootLogin yes\nPermitRootLogin no\nPasswordAuthentication no\n";
    assert_eq!(
        regles(&sshd::analyser(t.as_bytes())),
        vec![(Regle::RootParMotDePasse, 1), (Regle::DoublonIgnore, 2)]
    );
}

#[test]
fn sshd_casse_egal_et_guillemets() {
    let t = "permitrootlogin=YES\nPasswordAuthentication = \"yes\"\n";
    assert_eq!(
        regles(&sshd::analyser(t.as_bytes())),
        vec![(Regle::RootParMotDePasse, 1), (Regle::MotDePasseAutorise, 2)]
    );
}

#[test]
fn sshd_mot_de_passe_par_defaut() {
    let c = sshd::analyser(b"PermitRootLogin no\n");
    assert_eq!(regles(&c), vec![(Regle::MotDePasseParDefaut, 0)]);
}

#[test]
fn sshd_pam_rouvre_les_mots_de_passe() {
    let t = "PasswordAuthentication no\nUsePAM yes\n";
    assert_eq!(
        regles(&sshd::analyser(t.as_bytes())),
        vec![(Regle::MotDePasseParPam, 0)]
    );
    let t = "PasswordAuthentication no\nChallengeResponseAuthentication yes\nUsePAM yes\n";
    assert_eq!(
        regles(&sshd::analyser(t.as_bytes())),
        vec![(Regle::MotDePasseParPam, 2)]
    );
    let t = "PasswordAuthentication no\nUsePAM no\n";
    assert_eq!(regles(&sshd::analyser(t.as_bytes())), vec![]);
}

#[test]
fn sshd_bloc_match_controle_sans_compter_comme_global() {
    let t = "PasswordAuthentication no\nMatch User invite\n  PasswordAuthentication yes\n  PermitRootLogin yes\n";
    assert_eq!(
        regles(&sshd::analyser(t.as_bytes())),
        vec![(Regle::MotDePasseAutorise, 3), (Regle::RootParMotDePasse, 4)]
    );
}

#[test]
fn sshd_algorithmes_faibles_un_par_un() {
    let t = "PasswordAuthentication no\nCiphers +aes128-cbc,chacha20-poly1305@openssh.com,3des-cbc\nMACs -hmac-md5\n";
    let c = sshd::analyser(t.as_bytes());
    assert_eq!(
        regles(&c),
        vec![(Regle::AlgorithmeFaible, 2), (Regle::AlgorithmeFaible, 2)]
    );
    assert_eq!(extrait(t, &c[0]), "aes128-cbc");
    assert_eq!(extrait(t, &c[1]), "3des-cbc");
}

#[test]
fn sshd_commentaires_et_include() {
    let t = "# PermitRootLogin yes\n\n   \nInclude /etc/ssh/sshd_config.d/*.conf\nPasswordAuthentication no\n";
    let c = sshd::analyser(t.as_bytes());
    assert_eq!(regles(&c), vec![(Regle::InclusionNonSuivie, 4)]);
    assert_eq!(extrait(t, &c[0]), "/etc/ssh/sshd_config.d/*.conf");
}

#[test]
fn sshd_nombres_et_divers() {
    let t = "PasswordAuthentication no\nMaxAuthTries 99999999999999999999999\nMaxAuthTries 3\nX11Forwarding yes\nLogLevel QUIET\nPermitUserEnvironment LANG,LD_*\nGatewayPorts clientspecified\nProtocol 2,1\n";
    assert_eq!(
        regles(&sshd::analyser(t.as_bytes())),
        vec![
            (Regle::EssaisNombreux, 2),
            (Regle::DoublonIgnore, 3),
            (Regle::X11Autorise, 4),
            (Regle::JournalMuet, 5),
            (Regle::EnvironnementUtilisateur, 6),
            (Regle::PortsPasserelle, 7),
            (Regle::ProtocoleUn, 8),
        ]
    );
}

#[test]
fn sshd_fin_sans_saut_de_ligne_et_crlf() {
    let t = "PasswordAuthentication no\r\nPermitRootLogin yes";
    let c = sshd::analyser(t.as_bytes());
    assert_eq!(regles(&c), vec![(Regle::RootParMotDePasse, 2)]);
    assert_eq!(extrait(t, &c[0]), "yes");
}

// ------------------------------------------------------------- sudoers

#[test]
fn sudoers_debian_par_defaut_ne_donne_rien() {
    let t = "Defaults\tenv_reset\nDefaults\tmail_badpass\nDefaults\tsecure_path=\"/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\"\nDefaults\tuse_pty\n\n# User privilege specification\nroot\tALL=(ALL:ALL) ALL\n\n%sudo\tALL=(ALL:ALL) ALL\n";
    assert_eq!(regles(&sudoers::analyser(t.as_bytes())), vec![]);
}

#[test]
fn sudoers_inclusions() {
    let t = "@includedir /etc/sudoers.d\n#includedir /etc/sudoers.d\n# commentaire\n";
    assert_eq!(
        regles(&sudoers::analyser(t.as_bytes())),
        vec![(Regle::InclusionNonSuivie, 1), (Regle::InclusionNonSuivie, 2)]
    );
}

#[test]
fn sudoers_nopasswd_all_et_tous() {
    let t = "deploy ALL=(ALL) NOPASSWD: ALL\nALL ALL=(ALL) ALL\n%adm ALL=(root) NOPASSWD: /usr/bin/systemctl restart nginx, PASSWD: ALL\n";
    assert_eq!(
        regles(&sudoers::analyser(t.as_bytes())),
        vec![
            (Regle::ToutSansMotDePasse, 1),
            (Regle::ToutPourTous, 2),
            (Regle::EchappementShell, 3)
        ]
    );
}

#[test]
fn sudoers_echappements_jokers_et_chemins() {
    let t = "alice ALL = /usr/bin/vim /etc/hosts, /usr/bin/python3.12, /bin/cat /var/log/*, less, !/bin/su, sudoedit /etc/motd\n";
    let c = sudoers::analyser(t.as_bytes());
    assert_eq!(
        regles(&c),
        vec![
            (Regle::EchappementShell, 1),
            (Regle::EchappementShell, 1),
            (Regle::Joker, 1),
            (Regle::CheminRelatif, 1),
            (Regle::EchappementShell, 1),
            (Regle::Negation, 1),
        ]
    );
    assert_eq!(extrait(t, &c[2]), "/bin/cat /var/log/*");
}

#[test]
fn sudoers_defaults_dangereux() {
    let t = "Defaults !authenticate\nDefaults:bob !env_reset, visiblepw\nDefaults env_keep += \"LANG LD_PRELOAD PYTHONPATH LESS ENVIRONMENT\"\n";
    let c = sudoers::analyser(t.as_bytes());
    assert_eq!(
        regles(&c),
        vec![
            (Regle::SansAuthentification, 1),
            (Regle::EnvironnementGarde, 2),
            (Regle::MotDePasseVisible, 2),
            (Regle::VariableDangereuse, 3),
            (Regle::VariableDangereuse, 3),
        ]
    );
    assert_eq!(extrait(t, &c[3]), "LD_PRELOAD");
    assert_eq!(extrait(t, &c[4]), "PYTHONPATH");
}

#[test]
fn sudoers_continuation_uid_et_commentaire_en_fin() {
    let t = "#1001 ALL = /usr/bin/id, \\\n   /bin/sh # un shell\nbob ALL = /usr/bin/id\n";
    let c = sudoers::analyser(t.as_bytes());
    assert_eq!(regles(&c), vec![(Regle::EchappementShell, 1)]);
    assert_eq!(extrait(t, &c[0]), "/bin/sh");
}

#[test]
fn sudoers_alias_de_commandes_et_setenv() {
    let t = "Cmnd_Alias SHELLS = /bin/bash, /usr/bin/zsh : EDIT = /usr/bin/nano\nops ALL = (root) SETENV: /opt/deploy.sh, /opt/backup.sh, SHELLS\n";
    assert_eq!(
        regles(&sudoers::analyser(t.as_bytes())),
        vec![
            (Regle::EchappementShell, 1),
            (Regle::EchappementShell, 1),
            (Regle::EchappementShell, 1),
            (Regle::SetenvAutorise, 2),
        ]
    );
}

#[test]
fn sudoers_options_de_commande() {
    let t = "web ALL = (www-data) CWD=/srv TIMEOUT=10 NOPASSWD: /usr/bin/find /srv -name x\n";
    assert_eq!(
        regles(&sudoers::analyser(t.as_bytes())),
        vec![(Regle::EchappementShell, 1)]
    );
}

// -------------------------------------------------------------- robustesse

/// Des octets quelconques : aucune panique, et chaque constat désigne une
/// portion du texte et une ligne qui existent.
#[test]
fn octets_quelconques() {
    let alphabet: &[u8] = b"#=,:!()\"\\\n\r\t */?[ALNOPSWDaelsyno0123456789_-+^@";
    let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
    for taille in 0..400usize {
        for _ in 0..50 {
            let mut t = Vec::with_capacity(taille);
            for _ in 0..taille {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                let b = if x.is_multiple_of(5) {
                    (x >> 8) as u8
                } else {
                    alphabet[(x >> 16) as usize % alphabet.len()]
                };
                t.push(b);
            }
            let lignes = t.iter().filter(|&&b| b == b'\n').count() + 1;
            for c in sshd::analyser(&t).iter().chain(sudoers::analyser(&t).iter()) {
                assert!(c.debut <= c.fin && c.fin <= t.len(), "{c:?} sur {t:?}");
                assert!(c.ligne <= lignes, "{c:?} sur {t:?}");
            }
        }
    }
}

#[test]
fn sshd_silent_et_listes_entre_guillemets() {
    let t = "PasswordAuthentication no\nLogLevel silent\nCiphers \"-3des-cbc,aes192-ctr\"\nMACs \"+hmac-md5\"\n";
    let c = sshd::analyser(t.as_bytes());
    assert_eq!(regles(&c), vec![(Regle::JournalMuet, 2), (Regle::AlgorithmeFaible, 4)]);
    assert_eq!(extrait(t, &c[1]), "hmac-md5");
}

#[test]
fn sudoers_env_keep_avec_joker() {
    let t = "Defaults env_keep += \"LD_* HOME PYTHON* XDG_*\"\nDefaults env_keep = *\n";
    let c = sudoers::analyser(t.as_bytes());
    assert_eq!(
        regles(&c),
        vec![
            (Regle::VariableDangereuse, 1),
            (Regle::VariableDangereuse, 1),
            (Regle::VariableDangereuse, 2)
        ]
    );
    assert_eq!(extrait(t, &c[0]), "LD_*");
}

#[test]
fn sudoers_autre_liste_d_hotes_sans_etiquette() {
    let t = "bob h1 = NOPASSWD: SETENV: /bin/a : h2 = ALL\n";
    assert_eq!(
        regles(&sudoers::analyser(t.as_bytes())),
        vec![(Regle::SetenvAutorise, 1)]
    );
}
