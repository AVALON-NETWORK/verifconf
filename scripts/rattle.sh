#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# rattle.sh DOSSIER : prépare Rattle pour construire verifconf.
#
# Clone Rattle au commit épinglé dans DOSSIER, y pose le compilateur amorcé
# (`build/rattle`) après avoir vérifié son empreinte, et écrit `user.bazelrc`.
# Le compilateur vient de la version `outillage-rattle-<commit>` de ce dépôt ;
# RATTLE_BINAIRE=chemin en donne un autre, par exemple celui de votre propre
# amorçage (`./bootstrap.sh`), qui doit avoir la même empreinte.
set -euo pipefail

COMMIT=3237c1496bb7566637d2bacf51c67d8c984d4e56
EMPREINTE=f33002fbf311d44a0c1d4df229dbcbed5bdb06e401a992fb12f615fdc35747e0
URL="https://github.com/AVALON-NETWORK/verifconf/releases/download/outillage-rattle-${COMMIT:0:7}/rattle"

dossier=${1:?usage : rattle.sh DOSSIER}
racine=$(cd "$(dirname "$0")/.." && pwd)

if [ ! -d "$dossier/.git" ]; then
  git clone --quiet --filter=blob:none https://github.com/anthropics/rattle.git "$dossier"
fi
git -C "$dossier" -c advice.detachedHead=false checkout --quiet "$COMMIT"

binaire="$dossier/rattle/build/rattle"
mkdir -p "$(dirname "$binaire")"
if [ -n "${RATTLE_BINAIRE:-}" ]; then
  cp "$RATTLE_BINAIRE" "$binaire"
elif ! echo "$EMPREINTE  $binaire" | sha256sum --check --status 2>/dev/null; then
  curl --fail --silent --show-error --location --retry 3 --output "$binaire" "$URL"
fi
echo "$EMPREINTE  $binaire" | sha256sum --check --quiet
chmod +x "$binaire"

echo "common --override_module=rattle=$(cd "$dossier/rattle" && pwd)" > "$racine/user.bazelrc"
echo "Rattle ${COMMIT:0:7} prêt dans $dossier"
