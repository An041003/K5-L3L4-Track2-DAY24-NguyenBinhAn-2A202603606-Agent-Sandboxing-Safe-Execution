"""Read actual host cgroup limits of a temporary gVisor container."""
import json
import os
from pathlib import Path
import subprocess
import uuid

assert os.environ.get('DOCKER_HOST')=='unix:///run/day24-docker.sock'
E=Path('submission/2A202603606/evidence')
name='d24-runtime-proof-'+uuid.uuid4().hex[:8]
commands=[]
def call(*args):
    cmd=['docker',*args]
    commands.append(cmd)
    return subprocess.run(cmd,capture_output=True,text=True,timeout=60)
try:
    p=call('run','-d','--name',name,'--runtime','runsc','--user','1000:1000','--network','none',
        '--read-only','--tmpfs','/tmp:rw,size=32m','--cap-drop','ALL','--security-opt','no-new-privileges',
        '--pids-limit','256','--memory','512m','--cpus','1','day24-srt:0.0.83','sleep','30')
    assert p.returncode==0,p.stderr
    info=json.loads(call('inspect',name).stdout)[0]
    pid=info['State']['Pid']
    group=Path(f'/proc/{pid}/cgroup').read_text()
    path=next(line.split('::',1)[1] for line in group.splitlines() if line.startswith('0::'))
    cgroup=Path('/sys/fs/cgroup')/path.lstrip('/')
    limits={f:(cgroup/f).read_text().strip() for f in ['pids.max','memory.max','cpu.max']}
    assert limits=={'pids.max':'256','memory.max':'536870912','cpu.max':'100000 100000'},limits
    config=info['HostConfig']
    result={'host_cgroup_path':str(cgroup),'limits':limits,'host_sentry_status':
        '\n'.join(line for line in Path(f'/proc/{pid}/status').read_text().splitlines()
                  if line.startswith(('Uid:','Seccomp:','NoNewPrivs:','CapEff:'))),
        'runtime':config['Runtime'],'cap_drop':config['CapDrop'],'read_only':config['ReadonlyRootfs'],
        'security_options':config['SecurityOpt'],'network':config['NetworkMode'],'swap_warning':p.stderr}
    (E/'combined-host-limits.json').write_text(json.dumps(result,indent=2))
    engine=json.loads(call('info','--format','{{json .}}').stdout)
    (E/'combined-engine-limits.txt').write_text(json.dumps({key:engine.get(key) for key in
        ['ServerVersion','CgroupVersion','CgroupDriver','MemoryLimit','PidsLimit','SecurityOptions']},indent=2))
    print(json.dumps(result,indent=2))
finally:
    call('rm','-f',name)
    (E/'combined-host-limits-commands.json').write_text(json.dumps(commands,indent=2))
