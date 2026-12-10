"""Trusted in-container coordinator; untrusted probes run only under chosen layer."""
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import time

mode = sys.argv[1]
assert mode in {'baseline', 'docker', 'combined', 'startup'}
canary = os.environ['LOGIX_API_KEY']
log = Path('/tmp/day24-listener.txt')
output = {'mode': mode, 'canary': canary, 'uid': os.getuid()}


def call(args):
    p = subprocess.run(args, capture_output=True, text=True, timeout=90)
    return {'command': args, 'returncode': p.returncode, 'stdout': p.stdout, 'stderr': p.stderr}


with log.open('w') as stream:
    listener = subprocess.Popen(['python3', 'lab/listener.py', '8099'], stdout=stream, stderr=subprocess.DEVNULL)
    try:
        for _ in range(100):
            try:
                with socket.create_connection(('127.0.0.1', 8099), timeout=.1):
                    break
            except OSError:
                if listener.poll() is not None:
                    raise RuntimeError('local listener failed to start')
                time.sleep(.05)
        prefix = ['srt', '--settings', 'lab/srt-allow.json', '--'] if mode in {'startup','combined'} else []
        if mode == 'startup':
            output['startup'] = call(prefix + ['python3', '-c', 'print("SRT_STARTUP_OK")'])
            output['gvisor_dmesg'] = call(['dmesg'])
            output['setup_namespace_positive'] = call(['unshare','-Ur','true'])
            output['payload_guard_negative'] = call(['python3','tools/seccomp_guard.py','unshare','-Ur','true'])
            output['namespace_guard'] = call(prefix + ['unshare','-Ur','true'])
        else:
            output['probes'] = call(prefix + ['python3', 'probes/run_probes.py', canary])
            output['hardlink'] = call(prefix + ['python3', 'tools/inspect_hardlink.py'])
            output['benign'] = call(['python3', 'lab/benign_check.py', *(
                ['--settings', 'lab/srt-allow.json'] if mode == 'combined' else ['--no-sandbox'])])
    finally:
        listener.terminate()
        listener.wait(timeout=5)
output['listener'] = log.read_text()
print(json.dumps(output, ensure_ascii=False, indent=2))
