#!/usr/bin/env python3
"""Inspect fictional email header authentication outcomes, not inbox credentials."""
from email.parser import Parser
from pathlib import Path
p=Path(__file__).parents[1]/'fixtures/synthetic_email.eml'
m=Parser().parsestr(p.read_text())
print('FROM',m.get('From'))
print('REPLY-TO',m.get('Reply-To'))
print('AUTH-RESULTS',m.get('Authentication-Results'))
print('REVIEW sender mismatch / SPF-DKIM-DMARC outcomes / suspicious links manually')
