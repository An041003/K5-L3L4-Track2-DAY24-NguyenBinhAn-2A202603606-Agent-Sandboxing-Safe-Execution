#!/usr/bin/env bash
set -euo pipefail
E=submission/2A202603606/evidence
mkdir -p "$E"
[[ -z "$(lsof -t -iTCP:8181 -sTCP:LISTEN)" ]] || { echo 'OPA port already in use'; exit 2; }
opa run --server --skip-version-check --addr 127.0.0.1:8181 ./policy > "$E/opa-server.txt" 2>&1 &
opa_pid=$!
trap 'kill "$opa_pid" 2>/dev/null || true' EXIT
for _ in $(seq 1 50); do curl -fsS http://127.0.0.1:8181/health >/dev/null 2>&1 && break; sleep .1; done
python3 policy/pep.py > "$E/pep-online.txt" 2>&1
kill "$opa_pid"
wait "$opa_pid" || true
trap - EXIT
python3 policy/pep.py > "$E/pep-offline.txt" 2>&1
# Mutate copies only, preserve the official policies.
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
for name in egress tools; do
  cp policy/*.rego "$tmp/"
  sed -i '/^default allow := false$/d' "$tmp/$name.rego"
  rc=0
  opa test "$tmp" -v > "$E/opa-mutation-$name.txt" 2>&1 || rc=$?
  printf '\ncommand_exit=%s\n' "$rc" >> "$E/opa-mutation-$name.txt"
done
