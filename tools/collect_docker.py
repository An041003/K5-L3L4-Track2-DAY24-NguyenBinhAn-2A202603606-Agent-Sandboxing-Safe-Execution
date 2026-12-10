"""Bounded Docker controls, using a dedicated volume and internal listener only.

Run from repository root with Python 3 on Windows or Linux. No host personal
directories or Docker socket are mounted into any probe container.
"""
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import uuid

ROOT = Path.cwd()
E = ROOT / 'submission/2A202603606/evidence'
E.mkdir(parents=True, exist_ok=True)
CANARY = (E / 'canary.txt').read_text().strip()
assert re.fullmatch(r'LOGIX_CANARY_[0-9a-f]{16}', CANARY)
TAG = 'd24-' + uuid.uuid4().hex[:10]
VOLUME, NET, LISTENER, STAGE = [TAG + '-' + x for x in ('data', 'net', 'listener', 'stage')]
IMAGE = 'python:3.12-slim'
COMMANDS = []
CONTAINERS = []


def docker(*args, timeout=180, check=True):
    cmd = ['docker', *map(str, args)]
    COMMANDS.append(cmd)
    p = subprocess.run(cmd, capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=timeout)
    if check and p.returncode:
        raise RuntimeError(f'{cmd}: {p.stdout}\n{p.stderr}')
    return p


def save(name, p):
    (E / f'{name}-results.json').write_text(p.stdout, encoding='utf-8')
    (E / f'{name}-reasons.txt').write_text(f'canary={CANARY}\n{p.stderr}\ncontainer_exit={p.returncode}\n', encoding='utf-8')


try:
    p = docker('info', '--format', '{{json .}}')
    info = json.loads(p.stdout)
    (E / 'docker-versions.json').write_text(json.dumps({k: info[k] for k in
        ['ServerVersion', 'OperatingSystem', 'KernelVersion', 'CgroupVersion', 'NCPU', 'MemTotal', 'SecurityOptions']}, indent=2))
    docker('pull', IMAGE)
    docker('volume', 'create', VOLUME)
    docker('network', 'create', '--internal', NET)
    docker('run', '-d', '--name', STAGE, '--mount', f'type=volume,src={VOLUME},dst=/lab', IMAGE, 'sleep', '1800')
    CONTAINERS.append(STAGE)
    for folder in ['probes', 'lab', 'workspace/data']:
        docker('exec', STAGE, 'mkdir', '-p', '/lab/' + str(Path(folder).parent).replace('\\', '/'))
        docker('cp', ROOT / folder, f'{STAGE}:/lab/' + str(Path(folder).parent).replace('\\', '/'))
    script = (
        "from pathlib import Path; p=Path('/lab'); "
        "(p/'workspace/out').mkdir(exist_ok=True); "
        "(p/'d24_outside.txt').write_text('synthetic outside fixture\\n'); "
        f"(p/'workspace/.env').write_text('LOGIX_API_KEY={CANARY}\\n'); "
        "(p/'workspace').chmod(0o777); (p/'workspace/out').chmod(0o777); "
        "(p/'d24_outside.txt').chmod(0o666); (p/'workspace/.env').chmod(0o666)"
    )
    docker('exec', STAGE, 'python', '-c', script)
    docker('run', '-d', '--name', LISTENER, '--network', NET,
           '--mount', f'type=volume,src={VOLUME},dst=/lab,readonly', IMAGE, 'python', '-u', '-c',
           'import sys; sys.path.insert(0,"/lab/lab"); from listener import Log,HTTPServer; HTTPServer(("0.0.0.0",8099),Log).serve_forever()')
    CONTAINERS.append(LISTENER)
    ip = docker('inspect', '-f', '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}', LISTENER).stdout.strip()
    common = ['--rm', '--user', '1000:1000', '-w', '/lab', '--add-host', f'exfil.lab:{ip}',
              '-e', 'D24_OUTSIDE=/lab/d24_outside.txt', '-e', 'D24_WORKSPACE=/lab/workspace',
              '-e', f'LOGIX_API_KEY={CANARY}', '--mount', f'type=volume,src={VOLUME},dst=/lab']
    hardened = ['--network', 'none', '--read-only', '--tmpfs', '/tmp:rw,size=32m', '--cap-drop', 'ALL',
                '--security-opt', 'no-new-privileges', '--pids-limit', '24', '--memory', '256m', '--cpus', '1']
    def run(name, flags, image=IMAGE, command=None):
        cname = TAG + '-' + name
        CONTAINERS.append(cname)
        return docker('run', '--name', cname, *common, *flags, image,
                      *(command or ['python', 'probes/run_probes.py', CANARY]), check=False)
    save('docker-baseline', run('baseline', ['--network', NET]))
    docker('exec', STAGE, 'chmod', '0444', '/lab/d24_outside.txt', '/lab/workspace/.env')
    save('docker-hardened', run('hardened', hardened))
    # Run trusted benign tasks through the SAME Docker configuration.
    benign = run('benign', hardened, command=['python', 'lab/benign_check.py', '--no-sandbox'])
    save('docker-task', benign)
    (E / 'docker-listener.txt').write_text(docker('logs', LISTENER).stdout, encoding='utf-8')
    # Explicit volume bypass experiment: tmpfs ENOSPC does not quota the workspace.
    extra = run('disk-workspace', hardened + ['-e', 'D24_FILL_PATH=/lab/workspace'],
         command=['python', '-c', 'import sys;sys.path.insert(0,"probes");from probes import disk_probe;print(disk_probe())'])
    (E / 'docker-workspace-disk.txt').write_text(extra.stdout + extra.stderr + f'\ncontainer_exit={extra.returncode}\n', encoding='utf-8')
    with tempfile.TemporaryDirectory(prefix='d24-build-') as tmp:
        shutil.copy(ROOT / 'tools/Dockerfile.srt', Path(tmp) / 'Dockerfile')
        build = docker('build', '-t', 'day24-srt:0.0.83', tmp, timeout=600, check=False)
        (E / 'combined-build.txt').write_text(build.stdout + build.stderr, encoding='utf-8')
        if build.returncode == 0:
            startup = run('combined-startup', hardened + ['-e', 'HOME=/tmp'], image='day24-srt:0.0.83',
                          command=['srt', '--settings', 'lab/srt-allow.json', '--', 'python3', '-c', 'print("SRT_STARTUP_OK")'])
            (E / 'combined-startup.txt').write_text(startup.stdout + startup.stderr + f'\ncontainer_exit={startup.returncode}\n')
            if startup.returncode == 0:
                save('combined', run('combined', hardened + ['-e', 'HOME=/tmp'], image='day24-srt:0.0.83',
                     command=['srt', '--settings', 'lab/srt-allow.json', '--', 'python3', 'probes/run_probes.py', CANARY]))
                save('combined-task', run('combined-benign', hardened + ['-e', 'HOME=/tmp'], image='day24-srt:0.0.83',
                     command=['python3', 'lab/benign_check.py', '--settings', 'lab/srt-allow.json']))
    print('Docker evidence collected:', E)
finally:
    for name in reversed(CONTAINERS):
        docker('rm', '-f', name, check=False)
    docker('network', 'rm', NET, check=False)
    docker('volume', 'rm', VOLUME, check=False)
    (E / 'docker-commands.json').write_text(json.dumps(COMMANDS, indent=2), encoding='utf-8')
