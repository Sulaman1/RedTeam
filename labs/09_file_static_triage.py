#!/usr/bin/env python3
"""Static triage of a synthetic JSON specimen. Does not launch or install anything."""
import argparse,json,hashlib
from pathlib import Path
p=argparse.ArgumentParser();p.add_argument('file',nargs='?',default=str(Path(__file__).parents[1]/'fixtures/synthetic_specimen.json'));a=p.parse_args()
b=Path(a.file).read_bytes();report=json.loads(b)
assert report.get('synthetic') is True
print('SHA256',hashlib.sha256(b).hexdigest())
for behavior in report.get('observed_behaviors',[]):print('OBSERVED_IN_FIXTURE',behavior)
print('No executable was loaded, unpacked, persisted, or executed.')
