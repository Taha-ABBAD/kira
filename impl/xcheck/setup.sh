#!/bin/sh
# Usage: ./setup.sh VENV_DIR   (Python 3.9+)
# Creates a venv, installs pinned requirements and fetches pyascon at commit 288c4b3
# into VENV_DIR/pyascon (picked up automatically by kira_ref.py).
set -eu
[ $# -eq 1 ] || { echo "usage: $0 VENV_DIR" >&2; exit 2; }
HERE=$(cd "$(dirname "$0")" && pwd)
VENV=$1
python3 -m venv "$VENV"
"$VENV/bin/pip" install -r "$HERE/requirements.txt"
if [ ! -d "$VENV/pyascon/.git" ]; then
  git clone --quiet https://github.com/meichlseder/pyascon.git "$VENV/pyascon"
fi
git -C "$VENV/pyascon" checkout --quiet 288c4b3
echo "run: $VENV/bin/python $HERE/kira_ref.py --out OUT_DIR"
