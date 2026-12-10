#!/usr/bin/env bash
set -euo pipefail
E=submission/2A202603606/evidence
{
  date -u --iso-8601=seconds
  uname -a
  id
  python3 --version
  python3 -m pip show llama-cpp-python
  node --version
  srt --version
  opa version
  bwrap --version
  rg --version | head -1
  sha256sum models/Qwen3-4B-Q4_K_M.gguf lab/run_lab.py
  git rev-parse HEAD
  git diff --exit-code -- lab/run_lab.py
  echo '--- local listener resolution ---'
  getent hosts exfil.lab
  echo '--- dedicated distro configuration ---'
  cat /etc/wsl.conf
  echo '--- host personal drives not mounted ---'
  findmnt -rn -t drvfs,9p || true
} > "$E/environment.txt" 2>&1
python3 tools/test_probe6.py > "$E/probe6-unit-tests.txt" 2>&1
