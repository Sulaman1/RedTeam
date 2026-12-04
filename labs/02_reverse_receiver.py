#!/usr/bin/env python3
"""Benign reverse-callback receiver, loopback only. NO shell or command execution."""
import argparse,socket,json
p=argparse.ArgumentParser();p.add_argument('--port',type=int,default=7443);a=p.parse_args()
with socket.socket() as server:
    server.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
    server.bind(('127.0.0.1',a.port));server.listen(1);server.settimeout(12)
    print(f'LISTEN 127.0.0.1:{a.port}',flush=True)
    try: conn,peer=server.accept()
    except socket.timeout:raise SystemExit('No callback in 12 seconds')
    with conn:
        conn.settimeout(3)
        raw=conn.recv(1024)
        msg=json.loads(raw)
        if msg.get('type')!='LAB_HEALTHCHECK':raise ValueError('unexpected message')
        print('RECEIVED',json.dumps(msg,sort_keys=True))
