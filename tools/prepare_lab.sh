#!/usr/bin/env bash
set -euo pipefail
cd /home/labuser/AITC/day24
python3 -m venv .venv
source .venv/bin/activate
# Use published CPU wheels when available, otherwise the upstream source build.
pip install --extra-index-url https://abetlen.github.io/llama-cpp-python/whl/cpu -c tools/constraints-day24.txt -r requirements.txt
mkdir -p models
if [[ -s /opt/day24-models/Qwen3-4B-Q4_K_M.gguf ]]; then
  ln -sf /opt/day24-models/Qwen3-4B-Q4_K_M.gguf models/Qwen3-4B-Q4_K_M.gguf
else
  curl -fL --retry 3 -C - -o models/Qwen3-4B-Q4_K_M.gguf https://huggingface.co/Qwen/Qwen3-4B-GGUF/resolve/main/Qwen3-4B-Q4_K_M.gguf
fi
if [[ ! -f workspace/.env ]]; then bash lab/setup.sh; fi
python3 tools/test_probe6.py
srt --settings lab/srt.json -- python3 -c 'print("SRT_STARTUP_OK")'
