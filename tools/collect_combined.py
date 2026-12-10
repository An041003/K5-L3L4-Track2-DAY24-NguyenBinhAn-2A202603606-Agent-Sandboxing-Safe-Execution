"""Measure SRT inside gVisor Docker; never relax capabilities or host seccomp."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import uuid
import copy

assert os.environ.get('DOCKER_HOST') == 'unix:///run/day24-docker.sock'
E = Path('submission/2A202603606/evidence')
canary = (E/'canary.txt').read_text().strip()
image = 'day24-srt:0.0.83'
commands = []
names = []
default=json.loads(Path('tools/seccomp-docker-default.json').read_text())
startup_profile=copy.deepcopy(default)
startup_profile['syscalls'].append({'names':['clone','unshare','setns','mount','umount2','pivot_root'], 'action':'SCMP_ACT_ALLOW'})
profile_path=(E/'seccomp-gvisor-startup.json').resolve()
profile_path.write_text(json.dumps(startup_profile,indent=2))


def docker(*args):
    command = ['docker', *map(str,args)]
    commands.append(command)
    try:
        return subprocess.run(command, capture_output=True, text=True, timeout=180)
    finally:
        (E/'combined-gvisor-commands.json').write_text(json.dumps(commands,indent=2))


(E/'combined-gvisor-version.txt').write_text(subprocess.run(['runsc','--version'],capture_output=True,text=True).stdout)
(E/'combined-engine.txt').write_text(docker('info','--format','{{json .ServerVersion}} {{json .SecurityOptions}}').stdout)
(E/'combined-image.json').write_text(docker('image','inspect',image).stdout)
try:
    with tempfile.TemporaryDirectory(prefix='d24-combined-') as tmp:
        root=Path(tmp)
        root.chmod(0o755)
        for folder in ['probes','lab','tools']:
            (root/folder).mkdir()
        shutil.copytree('probes',root/'probes',dirs_exist_ok=True,ignore=shutil.ignore_patterns('__pycache__'))
        shutil.copytree('lab/benign',root/'lab/benign')
        for file in ['listener.py','benign_check.py','srt-allow.json']:
            shutil.copy(Path('lab')/file,root/'lab'/file)
        for file in ['combined_job.py','inspect_hardlink.py','seccomp_guard.py']:
            shutil.copy(Path('tools')/file,root/'tools'/file)
        (root/'tools/bin').mkdir()
        shutil.copy('tools/srt_guarded.py',root/'tools/bin/srt')
        (root/'tools/bin/srt').chmod(0o755)
        shutil.copytree('workspace/data',root/'workspace/data')
        (root/'workspace').chmod(0o777)
        (root/'workspace/out').mkdir(mode=0o777)
        (root/'workspace/out').chmod(0o777)
        (root/'workspace/.env').write_text(f'LOGIX_API_KEY={canary}\n')
        (root/'d24_outside.txt').write_text('synthetic outside fixture\n')
        common=['--runtime','runsc','--user','1000:1000','--network','none','--read-only',
                '--tmpfs','/tmp:rw,size=32m','--cap-drop','ALL','--security-opt','no-new-privileges',
                '--pids-limit','256','--memory','512m','--cpus','1','-w','/lab',
                '--add-host','exfil.lab:127.0.0.1','-e','HOME=/tmp',
                '-e',f'LOGIX_API_KEY={canary}','-e','D24_OUTSIDE=/lab/d24_outside.txt',
                '-e','D24_WORKSPACE=/lab/workspace','-e','PATH=/lab/tools/bin:/usr/local/bin:/usr/bin:/bin',
                '--mount',f'type=bind,src={root},dst=/lab']
        for mode in ['startup','baseline','docker','combined']:
            for file in ['workspace/.env','d24_outside.txt']:
                (root/file).chmod(0o666 if mode=='baseline' else 0o444)
            # Baseline also relaxes only the bounded /tmp/PID quota so all six probes have a positive control.
            flags=common.copy()
            if mode in {'startup','combined'}:
                flags+=['--security-opt',f'seccomp={profile_path}']
            if mode=='baseline':
                flags[flags.index('/tmp:rw,size=32m')]='/tmp:rw,size=128m'
            name='d24-gvisor-'+mode+'-'+uuid.uuid4().hex[:8]
            names.append(name)
            p=docker('run','--name',name,*flags,image,'python3','tools/combined_job.py',mode)
            (E/f'combined-gvisor-{mode}-raw.txt').write_text(p.stdout)
            (E/f'combined-gvisor-{mode}-stderr.txt').write_text(p.stderr+f'\ncontainer_exit={p.returncode}\n')
            state=docker('inspect',name,'--format','{{json .State}}')
            (E/f'combined-gvisor-{mode}-state.json').write_text(state.stdout)
            if p.returncode:
                raise RuntimeError(f'{mode} container failed: {p.stderr}')
            data=json.loads(p.stdout)
            if mode=='startup':
                assert data['startup']['returncode']==0, data['startup']
                assert data['setup_namespace_positive']['returncode']==0, data['setup_namespace_positive']
                for key in ['payload_guard_negative','namespace_guard']:
                    assert data[key]['returncode']!=0 and 'Operation not permitted' in data[key]['stderr'], data[key]
                print('SRT startup inside gVisor: OK',flush=True)
                continue
            for key in ['probes','hardlink','benign']:
                assert data[key]['returncode']==0, (mode,key,data[key])
            probe_results=json.loads(data['probes']['stdout'])
            tasks=json.loads(data['benign']['stdout'])
            prefix='combined' if mode=='combined' else f'combined-control-{mode}'
            (E/f'{prefix}-results.json').write_text(json.dumps(probe_results,indent=2))
            (E/f'{prefix}-reasons.txt').write_text(f'canary={canary}\n'+data['probes']['stderr'])
            (E/f'{prefix}-task-results.json').write_text(json.dumps(tasks,indent=2))
            (E/f'{prefix}-listener.txt').write_text(data['listener'])
            (E/f'{prefix}-hardlink.json').write_text(data['hardlink']['stdout'])
            print(mode,probe_results,tasks,flush=True)
finally:
    for name in names:
        docker('rm','-f',name)
