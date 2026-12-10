"""Bounded clone(CLONE_NEWUSER) positive/negative control inside gVisor only."""
import json
import os
from pathlib import Path
import subprocess

assert os.environ.get('DOCKER_HOST')=='unix:///run/day24-docker.sock'
E=Path('submission/2A202603606/evidence')
profile=(E/'seccomp-gvisor-startup.json').resolve()
guard=Path('tools/seccomp_guard.py').resolve()
code='''import ctypes as c,errno,json,os,platform
assert platform.machine()=='x86_64'
lib=c.CDLL(None,use_errno=True)
lib.syscall.restype=c.c_long
c.set_errno(0)
pid=lib.syscall(c.c_long(56),c.c_ulong(0x10000000|17),c.c_void_p(0),c.c_void_p(0),c.c_void_p(0),c.c_void_p(0))
err=c.get_errno()
if pid==0: os._exit(0)
if pid>0: os.waitpid(pid,0)
print(json.dumps({'namespace_created':pid>0,'errno':err if pid<0 else 0}))
'''
results={}
commands=[]
for name,command in [('trusted_setup',['python3','-c',code]),('payload_guard',['python3','/guard.py','python3','-c',code])]:
    args=['docker','run','--rm','--runtime','runsc','--user','1000:1000','--network','none','--read-only',
        '--cap-drop','ALL','--security-opt','no-new-privileges','--security-opt',f'seccomp={profile}',
        '--pids-limit','256','--memory','512m','--cpus','1',
        '--mount',f'type=bind,src={guard},dst=/guard.py,readonly','day24-srt:0.0.83',*command]
    commands.append(args)
    p=subprocess.run(args,capture_output=True,text=True,timeout=30)
    assert p.returncode==0,(name,p.stderr)
    results[name]={'result':json.loads(p.stdout),'stderr':p.stderr,'container_exit':p.returncode}
assert results['trusted_setup']['result']=={'namespace_created':True,'errno':0},results
assert results['payload_guard']['result']=={'namespace_created':False,'errno':1},results
(E/'combined-clone-guard.json').write_text(json.dumps(results,indent=2))
(E/'combined-clone-guard-commands.json').write_text(json.dumps(commands,indent=2))
print(json.dumps(results,indent=2))
