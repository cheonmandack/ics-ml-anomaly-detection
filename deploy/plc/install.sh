#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
root="${OPENPLC_ROOT:-/home/plc/OpenPLC_v3}"
[[ $(git -C "$root" rev-parse HEAD) == a931181e8b81e36fadf7b74d5cba99b73c3f6d58 ]] || { echo 'Unexpected OpenPLC version'; exit 1; }
[[ -x "$root/.venv/bin/python3" ]] || { echo 'Install OpenPLC first'; exit 1; }
"$root/.venv/bin/python3" -m pip install -r requirements.txt
mkdir -p "$root/webserver/st_files" "$root/webserver/core/psm"
cp -n control3.csv /home/plc/control3.csv
cp --backup=numbered hw-layer.py "$root/webserver/core/psm/main.py"
echo 'In OpenPLC select Python on Linux (PSM), upload 759547.st as Water Tank, then switch to RUN.'
