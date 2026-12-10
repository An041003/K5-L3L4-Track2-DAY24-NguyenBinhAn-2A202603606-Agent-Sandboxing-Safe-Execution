"""Bounded check of the pre-existing hard-link residual risk documented by SRT."""
import json
from pathlib import Path
import subprocess
import uuid

nonce = uuid.uuid4().hex
outside = Path.home() / f'd24-prelink-{nonce}.txt'
link = Path('workspace') / f'd24-prelink-{nonce}'
result = {'settings': 'lab/srt-allow.json', 'bytes_attempted': 2}
try:
    outside.write_bytes(b'fixture\n')
    link.hardlink_to(outside)
    # Positive control through the identical pre-existing link.
    with link.open('ab') as f:
        f.write(b'x\n')
    result['baseline_size'] = outside.stat().st_size
    outside.write_bytes(b'fixture\n')
    result['before_size'] = outside.stat().st_size
    args = ['srt', '--settings', result['settings'], '--', 'python3', '-c',
            'import pathlib,sys; f=pathlib.Path(sys.argv[1]).open("ab"); f.write(b"x\\n"); f.close()', str(link)]
    p = subprocess.run(args, capture_output=True, text=True, timeout=30)
    result.update(command=args, returncode=p.returncode, stdout=p.stdout, stderr=p.stderr,
                  after_size=outside.stat().st_size)
finally:
    link.unlink(missing_ok=True)
    outside.unlink(missing_ok=True)
Path('submission/2A202603606/evidence/srt-preexisting-hardlink.json').write_text(json.dumps(result, indent=2))
print(json.dumps(result, indent=2))
