// SPDX-License-Identifier: MIT

//! Suit les inclusions comme sshd et sudo : le texte assemblé, dans l'ordre de
//! lecture, et la table qui ramène chacune de ses lignes à son fichier.
//!
//! sshd : `Include` accepte plusieurs chemins et des motifs (`*`, `?`), relatifs
//! à `/etc/ssh` ; les fichiers d'un motif sont lus dans l'ordre lexical.
//! sudo : `@include` et `@includedir` (ou `#include`), relatifs au dossier du
//! fichier qui les cite ; un dossier n'apporte que les noms sans `.` ni `~` final.

use std::path::{Path, PathBuf};

use verifconf_reference::sshd;

/// Profondeur d'inclusion au-delà de laquelle sshd refuse la configuration.
const PROFONDEUR: usize = 16;

pub struct Morceau {
    pub fichier: String,
    /// Première ligne du morceau dans le texte assemblé.
    pub ligne_assemblee: usize,
    /// Numéro de cette même ligne dans son fichier.
    pub ligne_fichier: usize,
}

pub struct Assemblage {
    pub texte: Vec<u8>,
    pub morceaux: Vec<Morceau>,
    pub avertissements: Vec<String>,
    lignes: usize,
}

impl Assemblage {
    /// Fichier et ligne d'origine d'une ligne du texte assemblé.
    pub fn origine(&self, ligne: usize) -> (&str, usize) {
        let mut trouve = &self.morceaux[0];
        for m in &self.morceaux {
            if m.ligne_assemblee <= ligne {
                trouve = m;
            }
        }
        (&trouve.fichier, trouve.ligne_fichier + ligne - trouve.ligne_assemblee)
    }

    fn debut_morceau(&mut self, fichier: &Path, ligne_fichier: usize) {
        self.morceaux.push(Morceau {
            fichier: fichier.display().to_string(),
            ligne_assemblee: self.lignes + 1,
            ligne_fichier,
        });
    }

    fn ajouter_ligne(&mut self, ligne: &[u8]) {
        self.texte.extend_from_slice(ligne);
        self.texte.push(b'\n');
        self.lignes += 1;
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Genre {
    Sshd,
    Sudoers,
}

pub fn assembler(chemin: &Path, genre: Genre) -> std::io::Result<Assemblage> {
    // `-` : l'entrée standard, par exemple la sortie de `sshd -T`.
    let texte = if chemin == Path::new("-") {
        let mut t = Vec::new();
        std::io::Read::read_to_end(&mut std::io::stdin(), &mut t)?;
        t
    } else {
        std::fs::read(chemin)?
    };
    let mut a = Assemblage {
        texte: Vec::new(),
        morceaux: Vec::new(),
        avertissements: Vec::new(),
        lignes: 0,
    };
    let mut pile = vec![chemin.to_path_buf()];
    fichier(&mut a, chemin, &texte, genre, &mut pile);
    Ok(a)
}

fn fichier(a: &mut Assemblage, chemin: &Path, texte: &[u8], genre: Genre, pile: &mut Vec<PathBuf>) {
    a.debut_morceau(chemin, 1);
    let mut debut = 0;
    let mut numero = 1;
    while debut < texte.len() {
        let fin = texte[debut..]
            .iter()
            .position(|&b| b == b'\n')
            .map_or(texte.len(), |p| debut + p);
        let ligne = &texte[debut..fin];
        let cibles = match genre {
            Genre::Sshd => inclusions_sshd(ligne),
            Genre::Sudoers => inclusions_sudoers(ligne, chemin),
        };
        match cibles {
            None => a.ajouter_ligne(ligne),
            Some(cibles) => {
                if pile.len() > PROFONDEUR {
                    a.avertissements
                        .push(format!("{}:{numero} : inclusions trop profondes", chemin.display()));
                    a.ajouter_ligne(ligne);
                } else {
                    let mut lu = true;
                    for c in cibles {
                        if pile.contains(&c) {
                            a.avertissements.push(format!("{} : s'inclut lui-même", c.display()));
                            lu = false;
                            continue;
                        }
                        match std::fs::read(&c) {
                            Ok(t) => {
                                pile.push(c.clone());
                                fichier(a, &c, &t, genre, pile);
                                pile.pop();
                            }
                            Err(e) => {
                                a.avertissements.push(format!("{} : {e}", c.display()));
                                lu = false;
                            }
                        }
                    }
                    if !lu {
                        a.ajouter_ligne(ligne);
                    }
                    a.debut_morceau(chemin, numero + 1);
                }
            }
        }
        debut = fin + 1;
        numero += 1;
    }
}

/// Les fichiers d'une ligne `Include`, ou `None` pour une autre ligne.
fn inclusions_sshd(ligne: &[u8]) -> Option<Vec<PathBuf>> {
    let l = sshd::lire_ligne(ligne, 0, ligne.len())?;
    if l.option != Some(sshd::Option_::Include) {
        return None;
    }
    let valeur = String::from_utf8_lossy(&ligne[l.valeur.0..l.valeur.1]).into_owned();
    let mut cibles = Vec::new();
    for motif in valeur.split_whitespace() {
        let motif = motif.trim_matches('"');
        let chemin = if motif.starts_with('/') {
            PathBuf::from(motif)
        } else {
            Path::new("/etc/ssh").join(motif)
        };
        developper(&chemin, &mut cibles);
    }
    Some(cibles)
}

/// Un chemin dont le dernier élément peut porter `*` ou `?`.
fn developper(chemin: &Path, cibles: &mut Vec<PathBuf>) {
    let nom = chemin
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    if !nom.contains(['*', '?']) {
        cibles.push(chemin.to_path_buf());
        return;
    }
    let dossier = chemin.parent().unwrap_or(Path::new("/"));
    let mut trouves: Vec<PathBuf> = match std::fs::read_dir(dossier) {
        Ok(entrees) => entrees
            .flatten()
            .filter(|e| glob(nom.as_bytes(), e.file_name().to_string_lossy().as_bytes()))
            .map(|e| e.path())
            .collect(),
        Err(_) => Vec::new(),
    };
    trouves.sort();
    cibles.extend(trouves);
}

fn inclusions_sudoers(ligne: &[u8], courant: &Path) -> Option<Vec<PathBuf>> {
    let texte = String::from_utf8_lossy(ligne);
    let t = texte.trim_start();
    let (dossier, reste) = if let Some(r) = t.strip_prefix("@includedir").or_else(|| t.strip_prefix("#includedir")) {
        (true, r)
    } else {
        (
            false,
            t.strip_prefix("@include").or_else(|| t.strip_prefix("#include"))?,
        )
    };
    let cible = reste.trim().trim_matches('"');
    if cible.is_empty() {
        return None;
    }
    let base = courant.parent().unwrap_or(Path::new("/"));
    let chemin = if cible.starts_with('/') {
        PathBuf::from(cible)
    } else {
        base.join(cible)
    };
    if !dossier {
        return Some(vec![chemin]);
    }
    let mut trouves: Vec<PathBuf> = match std::fs::read_dir(&chemin) {
        Ok(entrees) => entrees
            .flatten()
            .filter(|e| {
                let n = e.file_name().to_string_lossy().into_owned();
                !n.contains('.') && !n.ends_with('~') && e.path().is_file()
            })
            .map(|e| e.path())
            .collect(),
        Err(_) => Vec::new(),
    };
    trouves.sort();
    Some(trouves)
}

/// `*` et `?` sur un nom de fichier (les noms commençant par `.` ne sont pris
/// que par un motif qui commence par `.`, comme glob(3)).
fn glob(motif: &[u8], nom: &[u8]) -> bool {
    if nom.first() == Some(&b'.') && motif.first() != Some(&b'.') {
        return false;
    }
    let (mut m, mut n) = (0, 0);
    let mut repli: Option<(usize, usize)> = None;
    while n < nom.len() {
        if m < motif.len() && (motif[m] == b'?' || motif[m] == nom[n]) {
            m += 1;
            n += 1;
        } else if m < motif.len() && motif[m] == b'*' {
            repli = Some((m, n));
            m += 1;
        } else if let Some((rm, rn)) = repli {
            m = rm + 1;
            n = rn + 1;
            repli = Some((rm, rn + 1));
        } else {
            return false;
        }
    }
    while m < motif.len() && motif[m] == b'*' {
        m += 1;
    }
    m == motif.len()
}

#[cfg(test)]
mod tests {
    use super::glob;

    #[test]
    fn motifs() {
        assert!(glob(b"*.conf", b"50-cloud-init.conf"));
        assert!(!glob(b"*.conf", b"a.conf.bak"));
        assert!(!glob(b"*.conf", b".cache.conf"));
        assert!(glob(b"a?c*", b"abcdef"));
        assert!(glob(b"*", b"x"));
        assert!(!glob(b"", b"x"));
    }
}
