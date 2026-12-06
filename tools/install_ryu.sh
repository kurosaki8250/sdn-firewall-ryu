# Ryu 4.34 predates modern setuptools: its setup.py calls easy_install APIs
# removed in setuptools 58.  Installing it into an isolated venv with an older
# build backend keeps the host Python clean and makes the install repeatable.
#
# Usage:  bash tools/install_ryu.sh [venv-path]
set -euo pipefail
cd "$(dirname "$0")/.."

VENV="${1:-$PWD/.venv}"

if ! python3 -c 'import venv, ensurepip' >/dev/null 2>&1; then
    echo "python3-venv is missing. Install it first:" >&2
    echo "    sudo apt-get install -y python3-venv" >&2
    exit 1
fi

python3 -m venv "$VENV"
"$VENV/bin/python" -m pip install --upgrade "pip<24" wheel \
    "setuptools<58" "pbr==5.11.1"
"$VENV/bin/pip" install --no-build-isolation -r requirements.txt
"$VENV/bin/python" tools/patch_ryu_wsgi.py

echo "Ryu installed in $VENV"
echo "Activate with:  source $VENV/bin/activate"
