// SPDX-License-Identifier: MIT

//! verifconf [sshd|sudoers] FICHIER… : affiche les constats, un par ligne.
//! Sans argument : /etc/ssh/sshd_config et /etc/sudoers, inclusions comprises.
//! Code de sortie : 0 sans constat moyen ou élevé, 1 sinon, 2 sur une erreur.

mod assemblage;

use std::path::Path;
use std::process::ExitCode;

use assemblage::{assembler, Genre};
use analyse::{code, gravite, message, sshd, sudoers, Constat, Gravite};

fn rang(g: Gravite) -> u8 {
    match g {
        Gravite::Info => 0,
        Gravite::Faible => 1,
        Gravite::Moyenne => 2,
        Gravite::Elevee => 3,
    }
}

fn libelle(g: Gravite) -> &'static str {
    match g {
        Gravite::Info => "info",
        Gravite::Faible => "faible",
        Gravite::Moyenne => "moyenne",
        Gravite::Elevee => "élevée",
    }
}

fn extrait(texte: &[u8], c: &Constat) -> String {
    let fin = c.fin.min(texte.len()).min(c.debut.saturating_add(80));
    let debut = c.debut.min(fin);
    String::from_utf8_lossy(&texte[debut..fin])
        .chars()
        .map(|ch| if ch.is_control() { ' ' } else { ch })
        .collect()
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "-h" || a == "--help") {
        println!("usage : verifconf [sshd|sudoers] FICHIER…");
        println!("sans argument : /etc/ssh/sshd_config et /etc/sudoers, inclusions comprises");
        return ExitCode::SUCCESS;
    }
    let mut force = None;
    let mut fichiers = Vec::new();
    for a in &args {
        match a.as_str() {
            "sshd" => force = Some(Genre::Sshd),
            "sudoers" => force = Some(Genre::Sudoers),
            _ => fichiers.push(a.clone()),
        }
    }
    if fichiers.is_empty() {
        fichiers.push("/etc/ssh/sshd_config".into());
        fichiers.push("/etc/sudoers".into());
    }
    let mut pire = 0u8;
    let mut erreur = false;
    for f in &fichiers {
        let genre = force.unwrap_or(if f.contains("sudoers") {
            Genre::Sudoers
        } else {
            Genre::Sshd
        });
        let a = match assembler(Path::new(f), genre) {
            Ok(a) => a,
            Err(e) => {
                eprintln!("verifconf : {f} : {e}");
                erreur = true;
                continue;
            }
        };
        for w in &a.avertissements {
            eprintln!("verifconf : {w}");
        }
        let constats = match genre {
            Genre::Sshd => sshd::analyser(&a.texte),
            Genre::Sudoers => sudoers::analyser(&a.texte),
        };
        for c in &constats {
            let g = gravite(c.regle);
            pire = pire.max(rang(g));
            let lieu = if c.ligne == 0 {
                f.clone()
            } else {
                let (fichier, ligne) = a.origine(c.ligne);
                format!("{fichier}:{ligne}")
            };
            let x = extrait(&a.texte, c);
            let suite = if x.is_empty() {
                String::new()
            } else {
                format!(" : « {x} »")
            };
            println!("{lieu}: {} {} {}{suite}", libelle(g), code(c.regle), message(c.regle));
        }
    }
    if erreur {
        ExitCode::from(2)
    } else if pire >= 2 {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}
