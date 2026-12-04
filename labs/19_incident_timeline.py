#!/usr/bin/env python3
"""Create a timestamp-ordered incident timeline from synthetic event metadata."""
import json,argparse
from pathlib import Path
p=argparse.ArgumentParser();p.add_argument('file',nargs='?',default=str(Path(__file__).parents[1]/'fixtures/case_timeline.json'));a=p.parse_args()
d=json.loads(Path(a.file).read_text());assert d.get('synthetic') is True
for e in sorted(d['events'],key=lambda x:x['timestamp']):
    print(e['timestamp'],e['host'],e['source'],e['event'],'case_id='+e['case'])
print('Timeline correlation is not proof of a causal intrusion chain.')
