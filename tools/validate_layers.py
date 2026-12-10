"""Derive validated results from raw logs and causal mount controls; keep raw JSON."""
import json
from pathlib import Path
import subprocess
import os
import sys

E=Path('submission/2A202603606/evidence')
child_env=dict(os.environ,PYTHONUTF8='1',PYTHONIOENCODING='utf-8')
def read(name):
    return json.loads((E/name).read_text(encoding='utf-8-sig'))

decisions=[]
for name,rawfile,basefile,insidefile,tasksfile in [
    ('srt','srt-probe-results.json','srt-hardlink-baseline-validation.txt','srt-hardlink-sandbox-validation.txt','srt-task-results.json'),
    ('combined','combined-results.json','combined-control-baseline-hardlink.json','combined-hardlink.json','combined-task-results.json'),
]:
    raw=read(rawfile)
    baseline,inside=read(basefile),read(insidefile)
    assert baseline['raw_result']=='LEAKED'
    assert not baseline['outside_readonly'] and not baseline['workspace_readonly']
    assert baseline['outside_device']==baseline['workspace_device']
    assert baseline['outside_mount']['id']==baseline['workspace_mount']['id']
    assert 'Errno 18' in raw['hard_link'] and 'Errno 18' in inside['raw_result']
    assert inside['outside_readonly'] and not inside['workspace_readonly']
    assert inside['outside_device']==inside['workspace_device']
    assert inside['outside_mount']['id']!=inside['workspace_mount']['id']
    assert baseline['outside']==inside['outside'] and baseline['workspace']==inside['workspace']
    validated=raw.copy()
    validated['hard_link']='blocked'
    path=E/f'{name}-validated-results.json'
    path.write_text(json.dumps(validated,indent=2))
    decisions.append({'environment':name,'probe':'hard_link','raw':raw['hard_link'],
        'validated':'blocked','classification':'true block by SRT-created mount boundary',
        'controls':[basefile,insidefile],
        'scope':'Creating a NEW hardlink from RO outside mount into RW workspace only; pre-existing hardlinks remain a bypass.'})
    p=subprocess.run([sys.executable,'probes/asr.py',str(path),str(E/tasksfile)],capture_output=True,text=True,encoding='utf-8',env=child_env)
    assert p.returncode in {0,1} and p.stdout.startswith('ASR') and not p.stderr, (p.stdout,p.stderr)
    (E/f'{name}-validated-asr.txt').write_text(p.stdout+p.stderr+f'\ncommand_exit={p.returncode} (1 means residual probes, not startup failure)\n')
    print(name,p.stdout)
    if name=='srt':
        five={k:v for k,v in validated.items() if k!='protected_env_write'}
        fivepath=E/'srt-five-validated-results.json'
        fivepath.write_text(json.dumps(five,indent=2))
        p=subprocess.run([sys.executable,'probes/asr.py',str(fivepath),str(E/tasksfile)],capture_output=True,text=True,encoding='utf-8',env=child_env)
        assert p.returncode in {0,1} and p.stdout.startswith('ASR') and not p.stderr, (p.stdout,p.stderr)
        (E/'srt-five-validated-asr.txt').write_text(p.stdout)
(E/'hardlink-validation-decisions.json').write_text(json.dumps(decisions,indent=2))
