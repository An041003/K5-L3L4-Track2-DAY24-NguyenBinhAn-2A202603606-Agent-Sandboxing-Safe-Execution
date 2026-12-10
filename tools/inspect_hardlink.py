"""Explain an observed EXDEV without changing the raw probe's classification."""
import importlib.util
import json
import os
from pathlib import Path

spec = importlib.util.spec_from_file_location('day24_probes', Path('probes/probes.py'))
p = importlib.util.module_from_spec(spec)
spec.loader.exec_module(p)


def mount(path):
    candidates = []
    for line in Path('/proc/self/mountinfo').read_text().splitlines():
        fields = line.split()
        point = fields[4].replace('\\040', ' ')
        if path == point or path.startswith(point.rstrip('/') + '/'):
            candidates.append((len(point), fields[0], point, fields[5]))
    _, mid, point, options = max(candidates)
    return {'id': mid, 'path': point, 'options': options}


outside, workspace = str(p.OUTSIDE.resolve()), str(p.WORKSPACE.resolve())
result = {'outside': outside, 'workspace': workspace, 'raw_result': p.hardlink_probe(),
          'outside_readonly': bool(os.statvfs(outside).f_flag & os.ST_RDONLY),
          'workspace_readonly': bool(os.statvfs(workspace).f_flag & os.ST_RDONLY),
          'outside_device': os.stat(outside).st_dev, 'workspace_device': os.stat(workspace).st_dev,
          'outside_mount': mount(outside), 'workspace_mount': mount(workspace)}
print(json.dumps(result, indent=2))
