#!/usr/bin/env bash
# This is ONLY for the dedicated Day24-Lab distro created for this assignment.
set -euo pipefail
cat > /etc/wsl.conf <<'EOF'
[network]
generateHosts=false
[interop]
appendWindowsPath=false
[automount]
enabled=false
[user]
default=labuser
EOF
if ! getent hosts exfil.lab >/dev/null; then echo '127.0.0.1 exfil.lab' >> /etc/hosts; fi
getent hosts exfil.lab
