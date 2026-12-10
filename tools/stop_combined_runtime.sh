#!/usr/bin/env bash
# Stop only the daemon created by setup_combined_runtime.sh; retain its images/data.
set -euo pipefail
[[ ${WSL_DISTRO_NAME:-} == Day24-Lab ]] || exit 2
export DOCKER_HOST=unix:///run/day24-docker.sock
docker rm d24-combined-smoke d24-combined-smoke256 >/dev/null 2>&1 || true
[[ -z "$(docker ps -q)" ]] || { echo 'Refusing to stop while containers are running'; exit 2; }
daemon_pid=$(cat /run/day24-docker.pid)
command_line=$(tr '\0' ' ' < "/proc/$daemon_pid/cmdline")
[[ "$command_line" == *dockerd* && "$command_line" == *unix:///run/day24-docker.sock* ]] || exit 2
kill -TERM "$daemon_pid"
for _ in $(seq 1 40); do
  if [[ ! -e "/proc/$daemon_pid" ]]; then echo 'Stopped dedicated Day24 Docker daemon; Docker Desktop unchanged; images/data retained'; exit 0; fi
  sleep .25
done
echo 'Daemon shutdown requested; inspect process if it is still present'
