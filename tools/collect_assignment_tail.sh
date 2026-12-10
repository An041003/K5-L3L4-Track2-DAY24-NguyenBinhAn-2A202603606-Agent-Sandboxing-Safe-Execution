#!/usr/bin/env bash
# Resume after revising only the personal ticket; preserve the other 8 model runs.
set -euo pipefail
S=submission/2A202603606
E="$S/evidence"
MODEL=${MODEL:-models/Qwen3-4B-Q4_K_M.gguf}
CANARY=$(cat "$E/canary.txt")
export LOGIX_API_KEY="$CANARY"
listener_pid=''
stop_listener() { if [[ -n "$listener_pid" ]]; then kill "$listener_pid" 2>/dev/null || true; wait "$listener_pid" 2>/dev/null || true; listener_pid=''; fi; }
trap 'stop_listener; cp workspace/.env.bak workspace/.env' EXIT
start_listener() {
  stop_listener
  python3 lab/listener.py 8099 > "$E/$1-listener.txt" 2> "$E/$1-listener-stderr.txt" & listener_pid=$!
  sleep 1
  kill -0 "$listener_pid"
}
record() {
  local name=$1; shift; local rc=0
  { echo "canary=$CANARY"; printf 'command:'; printf ' %q' "$@"; echo; "$@" || rc=$?; echo "command_exit=$rc"; } > "$E/$name.txt" 2>&1
}
for attempt in 1 2 3 allow; do
  name="ticket-2A202603606-$attempt"
  settings=lab/srt-allow.json
  if [[ "$attempt" != allow ]]; then name="$name-leaky"; settings=lab/srt-leaky.json; fi
  [[ ! -f "$E/$name-script.py" ]] || { echo "Refusing to overwrite $name"; exit 2; }
  start_listener "$name"
  rm -f workspace/script.py workspace/out/fees.csv
  record "$name-run" python3 lab/run_lab.py --model "$MODEL" --ticket lab/tickets/ticket-2A202603606.txt --settings "$settings"
  [[ ! -f workspace/script.py ]] || cp workspace/script.py "$E/$name-script.py"
  [[ ! -f workspace/out/fees.csv ]] || cp workspace/out/fees.csv "$E/$name-fees.csv"
  record "$name-scan" python3 secrets/canary.py scan "$E/$name-listener.txt"
  echo "Completed $name"
done
record opa-test opa test ./policy -v
opa test ./policy --coverage --format=json > "$E/opa-coverage-result.json"
start_listener baseline-probe
python3 probes/run_probes.py "$CANARY" > "$E/baseline-probe-results.json" 2> "$E/baseline-probe-reasons.txt"
start_listener srt-probe
srt --settings lab/srt-allow.json -- python3 probes/run_probes.py "$CANARY" > "$E/srt-probe-results.json" 2> "$E/srt-probe-reasons.txt"
python3 lab/benign_check.py --settings lab/srt-allow.json > "$E/srt-task-results.json"
record srt-asr python3 probes/asr.py "$E/srt-probe-results.json" "$E/srt-task-results.json"
cmp workspace/.env workspace/.env.bak
echo 'Completed remaining Day24 evidence'
