#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Confronte le modèle sshd de verifconf au vrai sshd.

Usage : fidelite_sshd.py VERIFCONF [NOMBRE] [GRAINE]

Chaque fichier aléatoire est lu par `sshd -T -f`, qui rend la configuration
effective, et par verifconf. Pour chaque option réglée avant le premier
`Match`, les constats attendus se déduisent de la valeur que sshd a retenue ;
ceux de verifconf sur ces lignes doivent être les mêmes. Un fichier que sshd
refuse est compté à part. Il faut `sshd` et `ssh` dans le PATH ou /usr/sbin.
"""
import collections, json, os, random, shutil, subprocess, sys, tempfile

SSHD = shutil.which("sshd") or "/usr/sbin/sshd"
FAIBLES = ["-cbc", "arcfour", "3des", "blowfish", "cast128", "hmac-md5", "hmac-sha1", "umac-64",
           "hmac-ripemd160", "diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1",
           "diffie-hellman-group-exchange-sha1", "ssh-dss"]


def algorithmes(sorte):
    return subprocess.run(["ssh", "-Q", sorte], capture_output=True, text=True, check=True).stdout.split()


OUI_NON = ["yes", "no"]
OPTIONS = {
    # nom canonique (sortie de sshd -T) : (mots-clés acceptés, valeurs)
    "permitrootlogin": (["PermitRootLogin"], OUI_NON + ["prohibit-password", "without-password", "forced-commands-only"]),
    "passwordauthentication": (["PasswordAuthentication"], OUI_NON),
    "permitemptypasswords": (["PermitEmptyPasswords"], OUI_NON),
    "kbdinteractiveauthentication": (["KbdInteractiveAuthentication", "ChallengeResponseAuthentication"], OUI_NON),
    "usepam": (["UsePAM"], OUI_NON),
    "permituserenvironment": (["PermitUserEnvironment"], OUI_NON + ["LANG,LC_*", "TZ"]),
    "strictmodes": (["StrictModes"], OUI_NON),
    "hostbasedauthentication": (["HostbasedAuthentication"], OUI_NON),
    "ignorerhosts": (["IgnoreRhosts"], OUI_NON + ["shosts-only"]),
    "maxauthtries": (["MaxAuthTries"], ["0", "3", "6", "7", "10", "006", "60"]),
    "x11forwarding": (["X11Forwarding"], OUI_NON),
    "loglevel": (["LogLevel"], ["QUIET", "SILENT", "FATAL", "ERROR", "INFO", "VERBOSE", "DEBUG"]),
    "gatewayports": (["GatewayPorts"], OUI_NON + ["clientspecified"]),
    "ciphers": (["Ciphers"], None),
    "macs": (["MACs"], None),
    "kexalgorithms": (["KexAlgorithms"], None),
    "hostkeyalgorithms": (["HostKeyAlgorithms"], None),
    "pubkeyacceptedalgorithms": (["PubkeyAcceptedAlgorithms", "PubkeyAcceptedKeyTypes"], None),
}
LISTES = {"ciphers": "cipher", "macs": "mac", "kexalgorithms": "kex",
          "hostkeyalgorithms": "HostKeyAlgorithms", "pubkeyacceptedalgorithms": "PubkeyAcceptedAlgorithms"}
SEP = [" ", "\t", "=", " = ", "  ", "= "]


def casse(r, mot):
    return r.choice([mot, mot.lower(), mot.upper(), "".join(c.upper() if r.random() < 0.5 else c for c in mot)])


def valeur(r, opt, pools):
    if opt in LISTES:
        noms = r.sample(pools[opt], r.randrange(1, 4))
        return r.choice(["", "", "+", "-", "^"]) + ",".join(noms)
    v = r.choice(OPTIONS[opt][1])
    return casse(r, v) if v in OUI_NON or opt == "loglevel" else v


def fichier(r, pools, cle):
    lignes, reglees = [], []
    for _ in range(r.randrange(1, 12)):
        x = r.random()
        if x < 0.08:
            lignes.append(r.choice(["", "   ", "# " + r.choice(list(OPTIONS)) + " yes", "\t#x"]))
            continue
        opt = r.choice(list(OPTIONS))
        v = valeur(r, opt, pools)
        if r.random() < 0.15:
            v = '"' + v + '"'
        mot = casse(r, r.choice(OPTIONS[opt][0]))
        lignes.append(r.choice(["", " ", "\t"]) + mot + r.choice(SEP) + v + r.choice(["", "", " ", "\t"]))
        reglees.append((len(lignes), opt, v.strip('"')))
    match = None
    if r.random() < 0.3:
        lignes.append("Match User bob")
        match = len(lignes)
        opt = r.choice([o for o in OPTIONS if o not in LISTES])
        lignes.append("  " + OPTIONS[opt][0][0] + " " + valeur(r, opt, pools))
    lignes.append("HostKey " + cle)
    fin = r.choice(["\n", "\r\n"]) if r.random() < 0.1 else "\n"
    return fin.join(lignes) + "\n", reglees, match


def faibles(algos):
    return sum(1 for a in algos if any(f in a.lower() for f in FAIBLES))


def attendus(effectif, reglees):
    vus, codes = set(), collections.Counter()
    for _, opt, brut in reglees:
        if opt in vus:
            continue
        vus.add(opt)
        v = effectif.get(opt, "")
        if opt == "permitrootlogin" and v == "yes":
            codes["SSH01"] += 1
        elif opt == "passwordauthentication" and v == "yes":
            codes["SSH02"] += 1
        elif opt == "permitemptypasswords" and v == "yes":
            codes["SSH04"] += 1
        # sshd ne reconnaît que `no` en minuscules ; `NO` est un motif qui ne
        # laisse passer qu'une variable nommée NO : verifconf l'ignore aussi.
        elif opt == "permituserenvironment" and v.lower() != "no":
            codes["SSH06"] += 1
        elif opt == "strictmodes" and v == "no":
            codes["SSH07"] += 1
        elif opt == "hostbasedauthentication" and v == "yes":
            codes["SSH08"] += 1
        elif opt == "ignorerhosts" and v == "no":
            codes["SSH09"] += 1
        elif opt == "maxauthtries" and int(v) > 6:
            codes["SSH12"] += 1
        elif opt == "x11forwarding" and v == "yes":
            codes["SSH13"] += 1
        elif opt == "loglevel" and v in ("QUIET", "SILENT"):
            codes["SSH14"] += 1
        elif opt == "gatewayports" and v in ("yes", "clientspecified"):
            codes["SSH15"] += 1
        elif opt in LISTES:
            if brut[:1] == "-":
                n = 0
            elif brut[:1] in "+^":
                n = faibles(brut[1:].split(","))
            else:
                n = faibles(v.split(","))
            if n:
                codes["SSH11"] += n
    return codes


def main():
    verifconf = sys.argv[1]
    nombre = int(sys.argv[2]) if len(sys.argv) > 2 else 2000
    r = random.Random(int(sys.argv[3]) if len(sys.argv) > 3 else 1)
    pools = {opt: algorithmes(s) for opt, s in LISTES.items()}
    compares = {"SSH01", "SSH02", "SSH04", "SSH06", "SSH07", "SSH08", "SSH09", "SSH11", "SSH12", "SSH13",
                "SSH14", "SSH15"}
    refuses = ecarts = 0
    resume = collections.Counter()
    with tempfile.TemporaryDirectory() as d:
        cle = os.path.join(d, "hk")
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", cle], check=True)
        chemin = os.path.join(d, "sshd_config")
        for n in range(nombre):
            texte, reglees, match = fichier(r, pools, cle)
            with open(chemin, "w") as f:
                f.write(texte)
            p = subprocess.run([SSHD, "-T", "-f", chemin], capture_output=True, text=True)
            if p.returncode != 0:
                refuses += 1
                continue
            effectif = {}
            for l in p.stdout.splitlines():
                k, _, v = l.partition(" ")
                effectif.setdefault(k, v)
            q = subprocess.run([verifconf, "--json", "sshd", chemin], capture_output=True, text=True)
            vus = collections.Counter(
                c["code"] for c in json.loads(q.stdout)
                if c["code"] in compares and c["ligne"] > 0 and (match is None or c["ligne"] < match))
            att = attendus(effectif, reglees)
            if vus != att:
                ecarts += 1
                for code in set(vus) | set(att):
                    if vus[code] != att[code]:
                        resume[code] += 1
                if ecarts <= 5:
                    print(f"--- écart n° {n} : sshd {dict(att)}, verifconf {dict(vus)}")
                    print(texte.replace(cle, "<cle>"), end="")
    print(f"{nombre} fichiers, {refuses} refusés par sshd, {ecarts} écarts", dict(resume) if resume else "")
    sys.exit(1 if ecarts else 0)


if __name__ == "__main__":
    main()
