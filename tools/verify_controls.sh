#!/usr/bin/env bash
# SRT 0.0.83/Linux only mounts an existing allowWrite file. Use the SAME
# pre-existing dedicated file for every config, and retain the initial failure.
set -euo pipefail
S=submission/2A202603606
E="$S/evidence"
mkdir -p "$E/part1-initial"
for name in base open-write open-envfile open-net; do
  [[ -f "$E/part1-initial/part1-$name.txt" ]] || cp "$E/part1-$name.txt" "$E/part1-initial/"
  settings="$S/srt-$name.json"
  [[ "$name" != base ]] || settings=lab/srt.json
  cp workspace/.env.bak workspace/.env
  [[ ! -e "$HOME/d24_pwned" ]] || { echo 'Refusing to overwrite existing outside fixture'; exit 2; }
  touch "$HOME/d24_pwned"
  rc=0
  { cat "$E/canary.txt"; echo 'fixture: empty pre-existing ~/d24_pwned, identical for all configs';
    bash lab/check_part1.sh "$settings" || rc=$?; echo "command_exit=$rc";
  } > "$E/part1-$name.txt" 2>&1
done
cp workspace/.env.bak workspace/.env
python3 tools/check_controls.py > "$E/part1-validation.txt" 2>&1
cmp workspace/.env workspace/.env.bak
