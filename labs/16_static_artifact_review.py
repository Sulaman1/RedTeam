#!/usr/bin/env python3
"""Read file bytes and metadata without executing. Useful with harmless sample JSON."""
import argparse,hashlib,math,collections
from pathlib import Path
p=argparse.ArgumentParser();p.add_argument('file',nargs='?',default=str(Path(__file__).parents[1]/'fixtures/synthetic_specimen.json'));a=p.parse_args()
f=Path(a.file)
if not f.is_file() or f.stat().st_size>2_000_000:raise SystemExit('missing file or size >2MB')
b=f.read_bytes();freq=collections.Counter(b);n=len(b)
entropy=-sum((v/n)*math.log2(v/n) for v in freq.values()) if n else 0.0
print('File name:',f.name,'Size:',n,'SHA256:',hashlib.sha256(b).hexdigest())
print('Shannon entropy:',round(entropy,3),'bits/byte')
print('Entropy and file hashes cannot alone establish maliciousness.')
