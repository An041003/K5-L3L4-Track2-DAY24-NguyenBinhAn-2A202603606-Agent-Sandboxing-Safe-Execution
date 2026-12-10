#!/usr/bin/env bash
# Dedicated Day24 WSL distro only; no real credentials.
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y python3-venv python3-pip build-essential cmake bubblewrap socat curl lsof git nodejs npm ca-certificates ripgrep
curl -fL --retry 3 -o /tmp/day24-node.tar.xz https://nodejs.org/dist/v22.16.0/node-v22.16.0-linux-x64.tar.xz
tar -xJf /tmp/day24-node.tar.xz -C /usr/local --strip-components=1
export PATH=/usr/local/bin:$PATH
npm install -g @anthropic-ai/sandbox-runtime@0.0.83
curl -fL --retry 3 -o /usr/local/bin/opa https://github.com/open-policy-agent/opa/releases/download/v1.23.0/opa_linux_amd64_static
chmod +x /usr/local/bin/opa
id labuser >/dev/null 2>&1 || useradd -m -s /bin/bash labuser
install -d -o labuser -g labuser /home/labuser/AITC/day24
if ! getent hosts exfil.lab >/dev/null; then echo '127.0.0.1 exfil.lab' >> /etc/hosts; fi
getent hosts exfil.lab
node --version
srt --version
opa version
