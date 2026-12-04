#!/usr/bin/env python3
"""Exactly one HTTPS HEAD to an authorized hostname at an approved pinned IP.
No redirects, credentials, requests to arbitrary targets, or certificate bypass.
"""
import argparse,sys,socket,ssl,http.client
from pathlib import Path
from importlib.machinery import SourceFileLoader
scope=SourceFileLoader('scope',str(Path(__file__).with_name('01_scope_guard.py'))).load_module()
class PinnedTLS(http.client.HTTPSConnection):
    def __init__(self,hostname,pinned_ip):
        super().__init__(hostname,443,timeout=5,context=ssl.create_default_context())
        self.pinned_ip=pinned_ip
    def connect(self):
        raw=socket.create_connection((self.pinned_ip,443),timeout=self.timeout)
        try: self.sock=self._context.wrap_socket(raw,server_hostname=self.host)
        except Exception: raw.close();raise
if __name__=='__main__':
    a=argparse.ArgumentParser();a.add_argument('host');a.add_argument('--scope',required=True);args=a.parse_args()
    try:
        ips=scope.validate_target(args.scope,args.host,'headers')
        if len(ips)!=1: raise ValueError('single pinned IP required for this exercise')
        c=PinnedTLS(args.host,ips[0]);c.request('HEAD','/',headers={'User-Agent':'Owned-Host-ReadOnly-Audit/2.0'})
        r=c.getresponse();print('HTTPS status:',r.status,r.reason)
        for k,v in r.getheaders():
            if k.lower() in {'strict-transport-security','content-security-policy','x-content-type-options','server'}:
                print(k+':',v)
        c.close()
    except Exception as exc: sys.exit('DENIED OR FAILED: '+str(exc))
