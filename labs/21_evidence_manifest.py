#!/usr/bin/env python3
"""Hash a selected local evidence folder; does not recurse into other locations."""
import argparse,hashlib,json
from pathlib import Path
p=argparse.ArgumentParser();p.add_argument('directory',nargs='?',default=str(Path(__file__).parents[1]/'fixtures'));a=p.parse_args()
root=Path(a.directory).resolve()
if not root.is_dir():raise SystemExit('not a directory')
entries=[]
for f in sorted(root.iterdir()):
    if f.is_file() and f.stat().st_size<5_000_000:
        entries.append({'name':f.name,'bytes':f.stat().st_size,'sha256':hashlib.sha256(f.read_bytes()).hexdigest()})
print(json.dumps({'directory':root.name,'files':entries},indent=2))
