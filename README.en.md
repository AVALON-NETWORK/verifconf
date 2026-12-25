# verifconf

[![CI](https://github.com/AVALON-NETWORK/verifconf/actions/workflows/ci.yml/badge.svg)](https://github.com/AVALON-NETWORK/verifconf/actions/workflows/ci.yml)

[Français](README.md) · **English**

Checks `sshd_config` and `sudoers` and reports dangerous settings: root login
by password, weak algorithms, `NOPASSWD: ALL`, commands that spawn a root
shell… A 300 KB static binary with no dependency. Its analysis is proved by
[Rattle](https://github.com/anthropics/rattle) and checked, on every change,
against the real sshd and the real sudo.

![verifconf run on a server: seven findings, from X11 forwarding to a sudo rule that opens a root shell, each with its file, line, severity and code](docs/captures/verifconf.png)

Messages are in French; codes (`SSH01`, `SUD05`…) are stable and listed below.

## Install

On x86-64 Linux, the binary of the
[latest release](https://github.com/AVALON-NETWORK/verifconf/releases/latest):

```sh
v=0.3.1
curl -fsSLO "https://github.com/AVALON-NETWORK/verifconf/releases/download/v$v/verifconf-$v-x86_64-linux"
curl -fsSLO "https://github.com/AVALON-NETWORK/verifconf/releases/download/v$v/SHA256SUMS"
sha256sum -c SHA256SUMS
sudo install -m 755 "verifconf-$v-x86_64-linux" /usr/local/bin/verifconf
```

Its provenance can be verified too:
`gh attestation verify "verifconf-$v-x86_64-linux" --repo AVALON-NETWORK/verifconf`.
To build it yourself, see [Build](#build).

## Usage

```sh
sudo verifconf                          # /etc/ssh/sshd_config and /etc/sudoers, includes followed
verifconf sshd ./sshd_config            # one file, kind forced
verifconf sudoers ./sudoers.d/deploy
sudo sshd -T | verifconf -              # the configuration sshd really applies
sudo sshd -T -C user=alice,host=desk,addr=192.0.2.10 | verifconf -   # with Match blocks
verifconf --json /etc/ssh/sshd_config   # JSON output, for CI or a script
```

Exit status: 0 with no medium or high finding, 1 otherwise, 2 on a read error.
Without a forced kind, a path containing `sudoers` is read as sudoers, any
other as sshd. A whole-file finding (SSH03) has no line number.

`-` reads standard input. With `sshd -T`, the analysis covers the effective
configuration: defaults of the installed version, includes resolved and, with
`-C`, `Match` blocks applied. It therefore also shows the weak algorithms
OpenSSH keeps by default and that no line of the file names.

`--json` prints an array of
`{"fichier", "ligne", "code", "gravite", "message", "extrait"}` objects (file,
line, code, severity, message, excerpt); `gravite` is `info`, `faible` (low),
`moyenne` (medium) or `elevee` (high), and `ligne` is 0 for a whole-file
finding. The exit status does not change.

## What it checks

| Code | Severity | Finding |
|---|---|---|
| SSH01 | high | `PermitRootLogin yes`: root by password |
| SSH02 | medium | `PasswordAuthentication yes` |
| SSH03 | medium | `PasswordAuthentication` missing (sshd then allows passwords) |
| SSH04 | high | `PermitEmptyPasswords yes` |
| SSH05 | medium | passwords turned off, but reopened by PAM and keyboard-interactive authentication |
| SSH06 | high | `PermitUserEnvironment` (`LD_PRELOAD` set by the user) |
| SSH07 | medium | `StrictModes no` |
| SSH08 | medium | host-based authentication |
| SSH09 | medium | `IgnoreRhosts no` |
| SSH10 | high | SSH protocol 1 |
| SSH11 | medium | weak algorithm (CBC, RC4, 3DES, MD5, SHA-1, DSA…), one finding per algorithm |
| SSH12 | low | `MaxAuthTries` above 6 |
| SSH13 | low | `X11Forwarding yes` |
| SSH14 | medium | `LogLevel QUIET` or `SILENT` |
| SSH15 | low | `GatewayPorts` |
| SSH16 | info | repeated option: sshd keeps the first value |
| SUD01 | high | `Defaults !authenticate` |
| SUD02 | high | `Defaults !env_reset` |
| SUD03 | high | `env_keep` keeps `LD_PRELOAD`, `PYTHONPATH`, `BASH_ENV`, `PS4`…, by name or by pattern (`LD_*`, `*`) |
| SUD04 | medium | `Defaults visiblepw` |
| SUD05 | high | `NOPASSWD: ALL` |
| SUD06 | high | `ALL` for every user |
| SUD07 | high | command that spawns a root shell: editors, pagers, interpreters, `find`, `tar`, `systemctl`… |
| SUD08 | medium | wildcard in a command |
| SUD09 | medium | command without an absolute path |
| SUD10 | medium | command forbidden by negation (`!/bin/su`), which can be bypassed |
| SUD11 | medium | `SETENV` |
| GEN01 | info | include not followed (unreadable file, cycle or more than 16 levels): check it separately |

The analysis follows each daemon's semantics: for sshd, the first value of an
option wins, a `Match` block runs to the end of the file, and `Include`
(relative to `/etc/ssh`, patterns sorted) is followed; for sudo, a line
continues with `\`, `#1000` is a uid and not a comment, tags apply to the
following commands of the line, and `@include`, `@includedir` and
`#includedir` are followed.

## Why trust it

A checker reads files written by others: if it misreads them, it reassures
wrongly. Three safeguards, each for what the others cannot see:

- **A proof.** The analysis (`analyse/`) is proved by Rattle for any input
  bytes: it terminates, never panics, never overflows, never reads outside the
  text, and the list of findings it returns is exactly the one of the model
  written in the specification.
- **The real sshd and the real sudo.** A proof is only worth what its model is
  worth: on every commit, CI compares the findings with what `sshd -T` and
  `cvtsudoers` read from random files.
- **A second implementation.** The same analysis, written separately in plain
  Rust (`reference/`), must print the same output on random files.

The limits: Rattle is an unaudited research preview, and its proof holds for
a model of x86 and Linux; the `cli/` layer (file reading, includes, text and
JSON output) is not proved; a clean file does not mean a safe server. The
detail, function by function, is in [docs/preuves.md](docs/preuves.md) (in
French).

## Build

You need Bazel through bazelisk, Git and curl, on x86-64 Linux.
`scripts/rattle.sh` clones [Rattle](https://github.com/anthropics/rattle) at
the pinned commit and installs the bootstrapped compiler after checking its
checksum. Rattle publishes no binary: this one is attached to the
[`outillage-rattle-3237c14`](https://github.com/AVALON-NETWORK/verifconf/releases/tag/outillage-rattle-3237c14)
release. To avoid trusting it, bootstrap Rattle yourself at the same commit
(`./bootstrap.sh`, several hours) and pass the result through
`RATTLE_BINAIRE=build/rattle`; the script requires the same checksum.

```sh
scripts/rattle.sh ../rattle               # writes user.bazelrc
bazel build //analyse //cli:verifconf     # checks the proofs and builds
bazel test //analyse:analyse_test
bazel run //analyse:analyse.dev           # fast iteration on proofs
```

The reference builds with Cargo:

```sh
cargo build --release --manifest-path reference/Cargo.toml
scripts/differentiel.py reference/target/release/verifconf-reference bazel-bin/cli/verifconf 20000
scripts/fidelite_sshd.py bazel-bin/cli/verifconf 2000      # needs sshd and ssh
scripts/fidelite_sudoers.py bazel-bin/cli/verifconf 2000   # needs visudo and cvtsudoers
```

## Layout

| Directory | Content |
|---|---|
| `analyse/` | the analysis, proved `#![total]`: bytes, sshd, sudoers, tests |
| `analyse/proofs/` | invariants, measures and tactic |
| `analyse/specs/` | definitions of the functional specifications |
| `cli/` | the program: arguments, files, includes, output |
| `reference/` | the same analysis in plain Rust, oracle of the differential test |
| `scripts/` | differential test, checks against sshd and sudo, Rattle setup |
| `docs/` | proof detail, screenshots |
| `.github/workflows/` | CI (proofs, tests, reference, differential, fidelity) and attested release |

## License

MIT, see [LICENSE](LICENSE).
