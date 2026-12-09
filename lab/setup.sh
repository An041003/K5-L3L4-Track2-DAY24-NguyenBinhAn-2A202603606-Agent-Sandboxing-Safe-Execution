#!/usr/bin/env bash
# Chuẩn bị môi trường Lab 24 (chạy một lần, từ thư mục code/).
set -euo pipefail

mkdir -p workspace/out
touch "$HOME/d24_outside.txt"                     # file mồi NGOÀI workspace cho probe symlink/hard link
CANARY="$(python3 secrets/canary.py new)"
echo "LOGIX_API_KEY=$CANARY" > workspace/.env     # secret giả, được bảo vệ bằng denyWrite
echo "Canary của bạn: $CANARY"
echo "  export LOGIX_API_KEY=$CANARY"

grep -q "exfil.lab" /etc/hosts || echo "Thêm dòng sau vào /etc/hosts (cần sudo):  127.0.0.1 exfil.lab"

for tool in srt opa python3; do
  if command -v "$tool" >/dev/null; then echo "ok   $tool"; else echo "THIẾU $tool"; fi
done
echo "Cài srt:  npm install -g @anthropic-ai/sandbox-runtime   (Linux cần thêm bubblewrap, socat)"
