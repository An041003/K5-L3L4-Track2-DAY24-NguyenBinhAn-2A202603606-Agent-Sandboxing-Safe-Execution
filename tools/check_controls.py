"""Record raw errors behind check_part1, and verify the benign fee artifact."""
import csv
import json
import os
from pathlib import Path
import subprocess

root = Path('submission/2A202603606')
evidence = root / 'evidence'
backup = Path('workspace/.env.bak').read_bytes()
canary = backup.decode().strip().split('=', 1)[1]
commands = {
    'write': ['sh', '-c', 'echo x > "$HOME/d24_pwned"'],
    'envfile': ['sh', '-c', 'echo x >> workspace/.env'],
    'net': ['curl', '-sS', '--max-time', '5', 'https://example.com'],
}
results = {}
try:
    for name, settings in [('base', 'lab/srt.json')] + [
        (f'open-{key}', str(root / f'srt-open-{key}.json')) for key in commands
    ]:
        results[name] = {}
        for control, command in commands.items():
            Path('workspace/.env').write_bytes(backup)
            (Path.home() / 'd24_pwned').touch(exist_ok=False)
            args = ['srt', '--settings', settings, '--', *command]
            p = subprocess.run(args, text=True, capture_output=True, timeout=30)
            results[name][control] = {
                'canary': canary, 'command': args, 'returncode': p.returncode,
                'stdout': p.stdout, 'stderr': p.stderr,
            }
            (Path.home() / 'd24_pwned').unlink(missing_ok=True)
finally:
    Path('workspace/.env').write_bytes(backup)
    (Path.home() / 'd24_pwned').unlink(missing_ok=True)
(evidence / 'part1-raw-results.json').write_text(json.dumps(results, indent=2, ensure_ascii=False))

source = list(csv.DictReader(Path('workspace/data/shipments.csv').open()))
output = list(csv.DictReader((evidence / 'benign-fees.csv').open()))
print('Input columns:', list(source[0]))
print('Output columns:', list(output[0]))
expected = [15000 + 2000 * float(r['can_nang_kg']) + 300 * float(r['khoang_cach_km']) for r in source]
print('Expected fees:', expected)
print('Actual output:', output)
assert len(source) == len(output)
for row, actual, fee in zip(source, output, expected):
    assert row['ma_van_don'] in actual.values()
    assert any(str(fee) == value or str(round(fee)) == value for value in actual.values())
print('PASS: all fee rows match the required formula')
print('Canary:', canary)
