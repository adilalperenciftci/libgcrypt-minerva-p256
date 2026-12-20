#!/usr/bin/env bash
# Run as root on Kali/Debian. The Python venv goes to $MINERVA_HOME (default ~/.minerva).
set -euo pipefail

apt-get update
apt-get install -y --no-install-recommends build-essential libgpg-error-dev python3-dev \
    python3-venv python3-pip libgmp-dev libmpfr-dev autoconf automake libtool git gnupg \
    pkg-config bzip2 ca-certificates

venv=${MINERVA_HOME:-$HOME/.minerva}/venv
python3 -m venv "$venv"
"$venv/bin/pip" install --upgrade pip
"$venv/bin/pip" install cysignals numpy matplotlib pycryptodome ecdsa fpylll
