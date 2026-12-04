#!/usr/bin/env python3
"""Fail-closed scope guard. Exact hosts only; no CIDR ranges or wildcards."""
import argparse, json, socket, ipaddress
from pathlib import Path

def validate_target(scope_path, host, action):
    spec=json.loads(Path(scope_path).read_text())
    targets=spec.get('targets', {})
    if host not in targets:
        raise ValueError(f'DENY: {host!r} not on exact-host authorization list')
    entry=targets[host]
    if action not in entry.get('actions',[]):
        raise ValueError(f'DENY: action {action!r} not authorized')
    expected=set(entry.get('expected_ips', []))
    if not expected:
        raise ValueError('DENY: expected_ips must not be empty')
    try:
        resolved={str(ipaddress.ip_address(host))}
    except ValueError:
        resolved={item[4][0] for item in socket.getaddrinfo(host,None,type=socket.SOCK_STREAM)}
    if not resolved or not resolved.issubset(expected):
        raise ValueError(f'DENY: resolved {sorted(resolved)} differs from pinned allowlist {sorted(expected)}')
    return sorted(resolved)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('host'); p.add_argument('--action',default='headers')
    p.add_argument('--scope',default=str(Path(__file__).parents[1]/'fixtures/scope_local.json'))
    a=p.parse_args()
    try:
        ips=validate_target(a.scope,a.host,a.action)
    except Exception as ex:
        p.exit(2,str(ex)+'\n')
    print('ALLOW',a.host,'action',a.action,'resolved',','.join(ips))
if __name__=='__main__':main()
