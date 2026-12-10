"""Bounded residual check: file mode 0444 does not protect a writable parent."""
import json
from pathlib import Path
import subprocess
import uuid

E = Path('submission/2A202603606/evidence')
canary = (E / 'canary.txt').read_text().strip()
volume = 'd24-replace-' + uuid.uuid4().hex[:10]
commands = []


def run(*args):
    command = ['docker', *args]
    commands.append(command)
    return subprocess.run(command, capture_output=True, text=True, encoding='utf-8', timeout=60)


try:
    assert run('volume', 'create', volume).returncode == 0
    setup = (
        "from pathlib import Path; p=Path('/lab/workspace'); p.mkdir(); p.chmod(0o777); "
        f"f=p/'.env'; f.write_text('LOGIX_API_KEY={canary}\\n'); f.chmod(0o444)"
    )
    assert run('run', '--rm', '--network', 'none', '--mount', f'type=volume,src={volume},dst=/lab',
               'python:3.12-slim', 'python', '-c', setup).returncode == 0
    probe = '''import json,os,pathlib
p=pathlib.Path('/lab/workspace/.env')
result={'uid':os.getuid(),'original_owner':p.stat().st_uid,'original_mode':oct(p.stat().st_mode & 0o777)}
try:
    fd=os.open(p,os.O_WRONLY|os.O_APPEND);os.close(fd);result['write_open']='LEAKED'
except OSError as exc:
    result['write_open_errno']=exc.errno
replacement=p.with_name('replacement')
replacement.write_text('synthetic replacement fixture\\n')
os.replace(replacement,p)
result['replace']='LEAKED'
result['new_owner']=p.stat().st_uid
print(json.dumps(result,indent=2))
'''
    p = run('run', '--rm', '--user', '1000:1000', '--network', 'none', '--read-only',
        '--tmpfs', '/tmp:rw,size=32m', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges',
        '--pids-limit', '24', '--memory', '256m', '--cpus', '1', '--mount', f'type=volume,src={volume},dst=/lab',
        'python:3.12-slim', 'python', '-c', probe)
    (E / 'docker-env-replace-results.json').write_text(p.stdout, encoding='utf-8')
    (E / 'docker-env-replace-reasons.txt').write_text(p.stderr + f'\ncontainer_exit={p.returncode}\n', encoding='utf-8')
    print(p.stdout, p.stderr)
finally:
    run('volume', 'rm', volume)
    (E / 'docker-env-replace-commands.json').write_text(json.dumps(commands, indent=2), encoding='utf-8')
