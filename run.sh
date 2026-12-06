#!/usr/bin/env bash
# Native Linux / WSL2 launcher (no Docker).
# Installs Mininet + an isolated Ryu venv if missing, then runs the demo.
set -euo pipefail
cd "$(dirname "$0")"

if [ "$(id -u)" -eq 0 ]; then
    echo "Run this script as a normal user; it calls sudo where needed." >&2
    exit 1
fi

need=()
command -v mn >/dev/null 2>&1 || need+=(mininet openvswitch-switch)
python3 -c 'import venv, ensurepip' >/dev/null 2>&1 || need+=(python3-venv)

if [ ${#need[@]} -gt 0 ]; then
    echo "Installing: ${need[*]}"
    sudo apt-get update
    sudo apt-get install -y "${need[@]}" curl
fi

VENV="$PWD/.venv"
if [ ! -x "$VENV/bin/ryu-manager" ]; then
    echo "Installing Ryu 4.34 into $VENV (isolated from system Python)"
    bash tools/install_ryu.sh "$VENV"
fi

# demo.sh runs as root, but needs the venv's ryu-manager.  sudo resets PATH by
# default, so pass it explicitly.
export PATH="$VENV/bin:$PATH"
sudo env "PATH=$PATH" bash demo.sh
