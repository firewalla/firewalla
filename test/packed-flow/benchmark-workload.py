"""Generate the exact seeded mixed-realistic FireMain replay input."""
import hashlib
import json
import random
import sys

rng = random.Random(42)
events = []
for i in range(10000):
    at = i / 20
    ip = f'10.23.0.{i % 10 + 1}'
    uid = f'FW{i:010d}'
    is_long = rng.random() >= 0.7
    life = 30.0 if is_long else 0.2
    tls = rng.random() < 0.5
    host = f'svc{rng.randrange(100):06d}.example.test'
    events.append({'kind': 'flow', 'at': round(at, 6), 'end': round(at + life, 6),
                   'uid': uid, 'ip': ip, 'port': 10000 + i % 50000,
                   'host': host, 'tls': tls, 'lifetime': life})
for kind, rate in [('dns', 4), ('alert', 0.5)]:
    for j in range(int(rate * 10)):
        events.append({'kind': kind, 'at': round(j / rate, 6),
                       'ip': f'10.23.0.{j % 10 + 1}', 'uid': f'{kind}{j:010d}',
                       'host': f'svc{rng.randrange(100):06d}.example.test'})
events.sort(key=lambda e: (e['at'], e['kind'], e['uid']))
digest = hashlib.sha256()
with open(sys.argv[1], 'wb') as output:
    for event in events:
        line = (json.dumps(event, sort_keys=True, separators=(',', ':')) + '\n').encode()
        digest.update(line)
        output.write(line)
print(digest.hexdigest())
