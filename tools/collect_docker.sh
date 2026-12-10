#!/usr/bin/env bash
# Portable harness uses a dedicated volume, internal listener and a nonroot UID.
# Complete commands are recorded in evidence/docker-commands.json.
set -euo pipefail
python3 tools/collect_docker.py
