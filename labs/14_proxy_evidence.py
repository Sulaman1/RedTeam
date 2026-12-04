#!/usr/bin/env python3
"""Compare synthetic trusted-proxy records; does not perform network interception."""
import json,argparse
from pathlib import Path
p=argparse.ArgumentParser();p.add_argument('file',nargs='?',default=str(Path(__file__).parents[1]/'fixtures/synthetic_proxy.json'));a=p.parse_args()
rows=json.loads(Path(a.file).read_text())['events']
for row in rows:
    observations=[]
    if row['scheme']=='http': observations.append('PLAINTEXT_APPLICATION_PROTOCOL')
    if row['trusted_proxy'] and row['tls_terminates_at_proxy']: observations.append('AUTHORIZED_TLS_TERMINATION')
    if row['certificate_validation']=='disabled': observations.append('CERTIFICATE_VALIDATION_OFF')
    print(row['id'],','.join(observations) or 'no listed issue')
print('Evidence of a proxy does not, by itself, establish malicious MITM.')
