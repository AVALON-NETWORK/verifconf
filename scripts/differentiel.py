#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Compare deux binaires verifconf sur des fichiers aléatoires.

Usage : differentiel.py REFERENCE CANDIDAT [NOMBRE] [GRAINE]
Chaque fichier, lu tour à tour par chemin, en JSON ou sur l'entrée standard, mêle des lignes plausibles et des octets quelconques ; la
sortie et le code de retour des deux binaires doivent être identiques.
"""
import os, random, subprocess, sys, tempfile

SSHD = [b"PermitRootLogin", b"PasswordAuthentication", b"PermitEmptyPasswords", b"KbdInteractiveAuthentication",
        b"ChallengeResponseAuthentication", b"UsePAM", b"PermitUserEnvironment", b"StrictModes",
        b"HostbasedAuthentication", b"IgnoreRhosts", b"Protocol", b"Ciphers", b"MACs", b"KexAlgorithms",
        b"HostKeyAlgorithms", b"PubkeyAcceptedAlgorithms", b"PubkeyAcceptedKeyTypes", b"MaxAuthTries",
        b"X11Forwarding", b"LogLevel", b"GatewayPorts", b"Match", b"Port", b"Include"]
VALEURS = [b"yes", b"no", b"YES", b"quiet", b"clientspecified", b"1", b"2,1", b"7", b"99999999999999999999",
           b"aes128-cbc,chacha20-poly1305@openssh.com", b"+ssh-dss", b"-3des-cbc", b"^hmac-md5", b"hmac-sha1-etm",
           b"\"yes\"", b"\"", b"User alice", b"all", b"prohibit-password", b"diffie-hellman-group1-sha1"]
SUDO = [b"Defaults", b"Defaults:alice", b"Defaults!/bin/ls", b"Cmnd_Alias", b"Cmd_Alias", b"User_Alias", b"ALL",
        b"%sudo", b"alice", b"#1000", b"root", b"@includedir", b"#includedir", b"@include", b"#include"]
SUDO_V = [b"!authenticate", b"!env_reset", b"visiblepw", b"env_keep += \"LD_PRELOAD PS4 HOME\"", b"env_keep=PATH",
          b"ALL=(ALL:ALL) ALL", b"ALL = NOPASSWD: ALL", b"= (root) NOPASSWD: /usr/bin/vim, PASSWD: /bin/ls",
          b"= SETENV: /usr/bin/python3.12 *", b"= !/bin/su", b"= vi", b"= CWD=* TIMEOUT=10 /bin/x",
          b"SHELLS = /bin/sh, /usr/bin/zsh : OUTILS = /bin/l[s]", b"= (root) sudoedit /etc/x", b"= MOI",
          b"/etc/sudoers.d", b"\\", b"\"", b",", b":", b"(", b")", b"=", b"#", b"# commentaire"]
SEP = [b" ", b"\t", b"=", b" = ", b"  ", b"\r", b"\\\n", b"\n"]

def ligne(r, mots, valeurs):
    choix = r.random()
    if choix < 0.05:
        return bytes(r.randrange(256) for _ in range(r.randrange(12)))
    if choix < 0.1:
        return b"#" + r.choice(mots)
    l = r.choice(mots) + r.choice(SEP) + r.choice(valeurs)
    while r.random() < 0.3:
        l += r.choice(SEP) + r.choice(valeurs + mots)
    return r.choice([b"", b" ", b"\t"]) + l

def fichier(r, mots, valeurs):
    lignes = [ligne(r, mots, valeurs) for _ in range(r.randrange(1, 14))]
    texte = r.choice([b"\n", b"\r\n", b"\n\n"]).join(lignes)
    if r.random() < 0.5:
        texte += b"\n"
    if r.random() < 0.1 and texte:
        i = r.randrange(len(texte))
        texte = texte[:i] + texte[i + 1:]
    return texte

def lancer(binaire, sorte, chemin, mode):
    # Trois façons de lire : fichier, fichier en JSON, entrée standard.
    if mode == 0:
        p = subprocess.run([binaire, sorte, chemin], capture_output=True, timeout=20)
    elif mode == 1:
        p = subprocess.run([binaire, "--json", sorte, chemin], capture_output=True, timeout=20)
    else:
        with open(chemin, "rb") as f:
            p = subprocess.run([binaire, sorte, "-"], stdin=f, capture_output=True, timeout=20)
    # Le nom du fichier et la gravité suffisent ; stdout et le code de retour sont comparés.
    return p.returncode, p.stdout

def main():
    ref, cand = sys.argv[1], sys.argv[2]
    n = int(sys.argv[3]) if len(sys.argv) > 3 else 2000
    r = random.Random(int(sys.argv[4]) if len(sys.argv) > 4 else 1)
    ecarts = 0
    with tempfile.TemporaryDirectory() as d:
        chemin = os.path.join(d, "conf")
        for k in range(n):
            sorte = "sshd" if k % 2 == 0 else "sudoers"
            texte = fichier(r, SSHD, VALEURS) if sorte == "sshd" else fichier(r, SUDO, SUDO_V)
            with open(chemin, "wb") as f:
                f.write(texte)
            mode = (k // 2) % 3
            a, b = lancer(ref, sorte, chemin, mode), lancer(cand, sorte, chemin, mode)
            if a != b:
                ecarts += 1
                if ecarts <= 3:
                    print(f"ÉCART {sorte} n°{k} : {texte!r}\n  référence {a}\n  candidat  {b}")
    print(f"{n} fichiers, {ecarts} écarts")
    sys.exit(1 if ecarts else 0)

main()
