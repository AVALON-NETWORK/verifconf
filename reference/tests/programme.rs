// SPDX-License-Identifier: MIT

//! Le programme : sortie JSON et lecture de l'entrée standard.

use std::io::Write;
use std::process::{Command, Stdio};

fn lancer(args: &[&str], entree: &[u8]) -> (i32, String) {
    let mut p = Command::new(env!("CARGO_BIN_EXE_verifconf-reference"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    p.stdin.take().unwrap().write_all(entree).unwrap();
    let s = p.wait_with_output().unwrap();
    (s.status.code().unwrap(), String::from_utf8(s.stdout).unwrap())
}

#[test]
fn entree_standard_comme_sshd_t() {
    // Extrait de `sshd -T` : clés en minuscules, valeurs par défaut comprises.
    let t = b"permitrootlogin yes\npasswordauthentication no\nkbdinteractiveauthentication no\nusepam yes\nmaxauthtries 6\n";
    let (code, sortie) = lancer(&["-"], t);
    assert_eq!(code, 1);
    assert_eq!(
        sortie,
        "-:1: élevée SSH01 root peut se connecter avec un mot de passe (PermitRootLogin yes) : « yes »\n"
    );
}

#[test]
fn json_echappe_et_vide() {
    let (code, sortie) = lancer(&["--json", "sudoers", "-"], b"alice ALL = NOPASSWD: \"/x\\\\y\"*\n");
    assert_eq!(code, 1);
    assert!(sortie.starts_with("[{\"fichier\":\"-\",\"ligne\":1,"), "{sortie}");
    assert!(sortie.contains("\\\""), "guillemet échappé : {sortie}");
    assert!(sortie.trim_end().ends_with("}]"));
    let (code, sortie) = lancer(
        &["--json", "-"],
        b"PasswordAuthentication no\nKbdInteractiveAuthentication no\n",
    );
    assert_eq!((code, sortie.as_str()), (0, "[]\n"));
}
