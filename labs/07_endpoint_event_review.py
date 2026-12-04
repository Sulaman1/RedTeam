#!/usr/bin/env python3
"""Synthetic event triage for suspicious startup and network behavior; no malware execution."""
import argparse,json
from pathlib import Path
p=argparse.ArgumentParser();p.add_argument('file',nargs='?',default=str(Path(__file__).parents[1]/'fixtures/endpoint_events.json'));a=p.parse_args()
rows=json.loads(Path(a.file).read_text())['events'];seen={}
for e in rows:
    ident=e['process']
    seen.setdefault(ident,set()).add(e['event'])
for proc,kinds in sorted(seen.items()):
    flags={'autorun_modified','outbound_connect','unsigned_binary','input_hook'}&kinds
    if len(flags)>=2: print('REVIEW',proc,'indicators=',','.join(sorted(flags)))
print('Indicators are not proof of malware: corroborate with signed binaries, users, and host timelines.')
