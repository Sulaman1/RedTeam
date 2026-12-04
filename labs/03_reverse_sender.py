#!/usr/bin/env python3
"""Benign one-message outbound callback: sends no secrets, accepts no commands."""
import socket,json,datetime
payload={'type':'LAB_HEALTHCHECK','status':'healthy','node':'synthetic-lab','time':'static-training'}
with socket.create_connection(('127.0.0.1',7443),timeout=3) as conn:
    conn.sendall(json.dumps(payload).encode())
print('SENT',payload)
