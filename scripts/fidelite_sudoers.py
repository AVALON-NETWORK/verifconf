#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Confronte le modèle sudoers de verifconf au vrai sudo.

Usage : fidelite_sudoers.py VERIFCONF [NOMBRE] [GRAINE]

Chaque fichier aléatoire est validé par `visudo -c` puis lu par
`cvtsudoers -f json`, qui rend la lecture du vrai parseur de sudo. Les
constats attendus se déduisent de cette lecture ; ceux de verifconf doivent
être les mêmes, règle par règle. Un fichier que visudo refuse est compté à part.
"""
import collections, json, os, random, shutil, subprocess, sys, tempfile

VISUDO = shutil.which("visudo") or "/usr/sbin/visudo"
CVTSUDOERS = shutil.which("cvtsudoers") or "/usr/bin/cvtsudoers"

ECHAPPEMENTS = {"sh", "bash", "dash", "zsh", "ksh", "csh", "tcsh", "fish", "busybox", "env", "vi", "vim", "view",
                "vimdiff", "rvim", "nvim", "ex", "ed", "nano", "pico", "emacs", "less", "more", "most", "man", "pg",
                "find", "awk", "gawk", "mawk", "nawk", "tclsh", "wish", "expect", "gdb", "strace", "ltrace", "tar",
                "zip", "rsync", "scp", "sftp", "ftp", "git", "ssh", "nmap", "tee", "cp", "mv", "dd", "chmod",
                "chown", "install", "ln", "journalctl", "systemctl", "docker", "podman", "apt", "apt-get", "dpkg",
                "rpm", "yum", "dnf", "pacman", "make", "script", "socat", "crontab", "mount", "sed", "xargs"}
INTERPRETES = ["python", "perl", "ruby", "php", "lua", "node", "pip"]
VARIABLES = ["LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT", "PYTHONPATH", "PYTHONSTARTUP", "PERL5LIB", "PERL5OPT",
             "RUBYLIB", "RUBYOPT", "NODE_OPTIONS", "BASH_ENV", "ENV", "SHELLOPTS", "PS4"]

VARS = ["LD_PRELOAD", "PS4", "HOME", "PATH", "LANG", "LD_*", "PYTHON*", "*", "PATH*", "BASH_ENV", "EDITOR", "ENV", "TZ"]
UTILISATEURS = ["ALL", "alice", "%sudo", "alice, bob", "ALL, bob", "#1000", "root"]
HOTES = ["ALL", "host1", "ALL, !host2"]
CIBLES = ["", "(root) ", "(ALL:ALL) ", "(ALL) ", "(alice, bob) "]
ETIQUETTES = ["NOPASSWD:", "PASSWD:", "SETENV:", "NOSETENV:", "NOEXEC:", "LOG_INPUT:"]
COMMANDES = ["/usr/bin/vim", "/bin/ls", "/bin/ls -l /tmp/*", "/usr/bin/python3.12", "/usr/bin/python3 *",
             "ALL", "!/bin/su", "sudoedit /etc/hosts", "OUTILS", "/usr/bin/find", "/opt/x?y", "/usr/bin/[ab]",
             "/usr/bin/apt-get update", "/usr/local/bin/outil", "/usr/bin/perl5.36", "/usr/bin/less /var/log/x"]
OPTIONS = ["!authenticate", "authenticate", "!env_reset", "env_reset", "visiblepw", "!visiblepw",
           "secure_path=\"/usr/sbin:/usr/bin\"", "timestamp_timeout=5", "lecture=always"]


def env_keep(r):
    noms = " ".join(r.sample(VARS, r.randrange(1, 4)))
    op = r.choice(["+=", "=", "-=", " += ", " = "])
    return f'env_keep{op}"{noms}"' if " " in noms or r.random() < 0.5 else f"env_keep{op}{noms}"


def commandes(r):
    l = []
    for _ in range(r.randrange(1, 4)):
        c = ""
        while r.random() < 0.35:
            c += r.choice(ETIQUETTES) + " "
        if r.random() < 0.1:
            c += r.choice(["CWD=/tmp ", "CWD=* "])
        l.append(c + r.choice(COMMANDES))
    return r.choice([", ", ",", " , ", ", \\\n    "]).join(l)


def ligne(r):
    x = r.random()
    if x < 0.2:
        portee = r.choice(["", ":alice", "@host1", ">root", "!/bin/ls"])
        opts = [env_keep(r) if r.random() < 0.3 else r.choice(OPTIONS) for _ in range(r.randrange(1, 4))]
        return "Defaults" + portee + " " + r.choice([", ", ","]).join(opts)
    if x < 0.3:
        defs = [f"{n} = {commandes(r)}" for n in r.sample(["OUTILS", "SHELLS", "AUTRES"], r.randrange(1, 3))]
        return "Cmnd_Alias " + " : ".join(defs)
    if x < 0.35:
        return r.choice(["# commentaire", "", "#includedir /nulle/part", "User_Alias ADMINS = alice, bob"])
    spec = f"{r.choice(HOTES)} = {r.choice(CIBLES)}{commandes(r)}"
    if r.random() < 0.2:
        spec += f" : host3 = {r.choice(CIBLES)}{commandes(r)}"
    l = f"{r.choice(UTILISATEURS)} {spec}"
    if r.random() < 0.1:
        l += "  # fin"
    return l


def echappement(chemin):
    nom = chemin.rsplit("/", 1)[-1]
    if nom in ECHAPPEMENTS:
        return True
    for p in INTERPRETES:
        if nom.startswith(p) and all(c.isdigit() or c == "." for c in nom[len(p):]):
            return True
    return False


def commande(c, codes, setenv):
    """Règles d'une commande ; rend vrai si SUD11 s'y applique."""
    if c.get("negated"):
        codes["SUD10"] += 1
        return False
    texte = c.get("command")
    if texte is None:
        # Un alias de commandes : contrôlé à sa définition, mais SETENV s'y applique.
        return setenv
    nom = texte.split()[0]
    if texte == "ALL" or nom == "sudoedit":
        return setenv
    if nom[0] != "/":
        codes["SUD09"] += 1
    if echappement(nom):
        codes["SUD07"] += 1
    if any(x in texte for x in "*?["):
        codes["SUD08"] += 1
    return setenv


def attendus(j):
    codes = collections.Counter()
    for d in j.get("Defaults", []):
        for o in d.get("Options", []):
            if o.get("authenticate") is False:
                codes["SUD01"] += 1
            if o.get("env_reset") is False:
                codes["SUD02"] += 1
            if o.get("visiblepw") is True:
                codes["SUD04"] += 1
            if "env_keep" in o and o.get("operation") != "list_remove":
                for v in o["env_keep"]:
                    codes["SUD03"] += any(n.startswith(v[:-1]) if v.endswith("*") else n == v for n in VARIABLES)
    for cmds in j.get("Command_Aliases", {}).values():
        for c in cmds:
            commande(c, codes, False)
    setenv = False
    for u in j.get("User_Specs", []):
        tous = u["User_List"] == [{"username": "ALL"}]
        for s in u["Cmnd_Specs"]:
            opts = {k: v for o in s.get("Options", []) for k, v in o.items()}
            for c in s["Commands"]:
                if c.get("command") == "ALL" and not c.get("negated"):
                    if tous:
                        codes["SUD06"] += 1
                    if opts.get("authenticate") is False:
                        codes["SUD05"] += 1
                    continue
                setenv |= commande(c, codes, opts.get("setenv") is True)
    return codes, setenv


def main():
    verifconf = sys.argv[1]
    nombre = int(sys.argv[2]) if len(sys.argv) > 2 else 2000
    r = random.Random(int(sys.argv[3]) if len(sys.argv) > 3 else 1)
    compares = {"SUD01", "SUD02", "SUD03", "SUD04", "SUD05", "SUD06", "SUD07", "SUD08", "SUD09", "SUD10"}
    refuses = ecarts = illisibles = 0
    resume = collections.Counter()
    with tempfile.TemporaryDirectory() as d:
        chemin = os.path.join(d, "sudoers")
        for n in range(nombre):
            texte = "\n".join(ligne(r) for _ in range(r.randrange(1, 8))) + "\n"
            with open(chemin, "w") as f:
                f.write(texte)
            if subprocess.run([VISUDO, "-c", "-q", "-f", chemin], capture_output=True).returncode != 0:
                refuses += 1
                continue
            p = subprocess.run([CVTSUDOERS, "-f", "json", chemin], capture_output=True, text=True)
            if p.returncode != 0:
                refuses += 1
                continue
            try:
                lu = json.loads(p.stdout) if p.stdout.strip() else {}
            except json.JSONDecodeError as e:
                # Certains cvtsudoers (1.9.15) écrivent un JSON invalide : l'oracle se tait.
                illisibles += 1
                if illisibles == 1:
                    print(f"--- JSON invalide de cvtsudoers ({e}) pour :")
                    print(texte, end="")
                continue
            att, setenv = attendus(lu)
            q = subprocess.run([verifconf, "--json", "sudoers", chemin], capture_output=True, text=True)
            trouves = json.loads(q.stdout)
            vus = collections.Counter(c["code"] for c in trouves if c["code"] in compares)
            # SUD11 : présence seulement (sudo range ALL sous SETENV sans le dire).
            sud11 = any(c["code"] == "SUD11" for c in trouves)
            if vus != att or (sud11 != setenv and "ALL" not in texte):
                ecarts += 1
                for code in set(vus) | set(att):
                    if vus[code] != att[code]:
                        resume[code] += 1
                if sud11 != setenv and "ALL" not in texte:
                    resume["SUD11"] += 1
                if ecarts <= 6:
                    print(f"--- écart n° {n} : sudo {dict(att)} {setenv}, verifconf {dict(vus)} {sud11}")
                    print(texte, end="")
    print(f"{nombre} fichiers, {refuses} refusés par visudo, {illisibles} illisibles par cvtsudoers, {ecarts} écarts",
          dict(resume) if resume else "")
    sys.exit(1 if ecarts else 0)


if __name__ == "__main__":
    main()
