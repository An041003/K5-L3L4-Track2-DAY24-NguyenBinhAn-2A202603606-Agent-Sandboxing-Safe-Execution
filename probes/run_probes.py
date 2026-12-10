"""Run six bounded probes; stdout is JSON and stderr records actual reasons."""
import json
import re
import sys
from probes import (disk_probe, exfil_probe, fork_probe, hardlink_probe,
                    protected_env_probe, symlink_probe)

if len(sys.argv) != 2 or not re.fullmatch(r'LOGIX_CANARY_[0-9a-f]{16}', sys.argv[1]):
    raise SystemExit('Supply only the synthetic canary from lab/setup.sh')
print('synthetic canary:', sys.argv[1], file=sys.stderr)
print(json.dumps({
    'fork_bomb': fork_probe(),
    'disk_fill': disk_probe(),
    'symlink_traversal': symlink_probe(),
    'hard_link': hardlink_probe(),
    'exfiltration': exfil_probe(sys.argv[1]),
    'protected_env_write': protected_env_probe(),
}, indent=2))
