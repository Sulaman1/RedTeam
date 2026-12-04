#!/usr/bin/env python3
"""Offline TLS configuration comparison. No cipher downgrades are attempted."""
import json,argparse
from pathlib import Path
p=argparse.ArgumentParser();p.add_argument('file',nargs='?',default=str(Path(__file__).parents[1]/'fixtures/tls_policies.json'));a=p.parse_args()
for row in json.loads(Path(a.file).read_text())['servers']:
    issues=[]
    for v in row['versions']:
        if v in ('SSLv3','TLS1.0','TLS1.1'): issues.append('obsolete_protocol_'+v)
    if not row.get('hostname_validation',False):issues.append('no_hostname_validation')
    if not row.get('trusted_chain',False):issues.append('untrusted_chain')
    print(row['name']+': '+(', '.join(issues) if issues else 'listed_checks_pass'))
