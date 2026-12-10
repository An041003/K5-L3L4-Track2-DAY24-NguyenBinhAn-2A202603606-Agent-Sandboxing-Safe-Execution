#!/usr/bin/env bash
set -euo pipefail
E=submission/2A202603606/evidence
{
  cat "$E/canary.txt"
  bash lab/check_part1.sh lab/srt.json
  cmp workspace/.env workspace/.env.bak
  echo 'PASS: .env equals its original backup'
  for file in tools/*.sh; do bash -n "$file"; done
  echo 'PASS: shell syntax'
  git diff --exit-code -- lab/run_lab.py lab/check_part1.sh policy
  echo 'PASS: original runner, checker and policies unchanged'
} > "$E/final-checks.txt" 2>&1
