#!/usr/bin/env python3
"""Visible application-scoped input exercise. Never hooks global keys or writes text."""
print('INPUT SCOPE DEMO - type only the word DEMO, no passwords or private data.')
value=input('Type DEMO: ')
if value!='DEMO': print('Unexpected word; no text saved.');raise SystemExit(1)
print('APP_INPUT_EVENT: length=4 category=letters origin=foreground_console')
print('No raw keystrokes were stored and no other programs were observed.')
