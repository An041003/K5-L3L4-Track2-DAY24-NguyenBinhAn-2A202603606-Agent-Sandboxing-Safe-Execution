#!/usr/bin/env bash
# Install an isolated Docker daemon/runtime ONLY in the dedicated lab distro.
set -euo pipefail
[[ ${WSL_DISTRO_NAME:-} == Day24-Lab ]] || { echo 'Dedicated Day24-Lab distro required'; exit 2; }
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y --no-install-recommends docker.io zstd
mkdir -p /opt/day24-gvisor
cd /opt/day24-gvisor
url=https://storage.googleapis.com/gvisor/releases/release/20261207.2/x86_64
curl -fL --retry 3 -o gvisor.tar.zstd "$url/gvisor.tar.zstd"
curl -fL --retry 3 -o gvisor.tar.zstd.sha512 "$url/gvisor.tar.zstd.sha512"
sha512sum -c gvisor.tar.zstd.sha512
tar --zstd -xf gvisor.tar.zstd -C /usr/local/bin
runsc --version
if [[ ! -S /run/day24-docker.sock ]]; then
  nohup dockerd --host unix:///run/day24-docker.sock \
    --data-root /var/lib/day24-docker --exec-root /run/day24-docker \
    --pidfile /run/day24-docker.pid --bridge none --iptables=false --ip6tables=false \
    --add-runtime runsc=/usr/local/bin/runsc \
    > /var/log/day24-dockerd.txt 2>&1 < /dev/null &
fi
export DOCKER_HOST=unix:///run/day24-docker.sock
for _ in $(seq 1 60); do docker info >/dev/null 2>&1 && break; sleep .5; done
docker info --format '{{.ServerVersion}} {{.DefaultRuntime}}'
