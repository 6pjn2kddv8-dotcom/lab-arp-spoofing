#!/usr/bin/env python3
"""Transforme les résultats du détecteur en dashboard HTML autonome."""
import json
from pathlib import Path

root=Path(__file__).resolve().parents[1]
data=json.loads((root/'results/summary.json').read_text(encoding='utf-8'))
payload=json.dumps(data,ensure_ascii=False).replace('<','\\u003c')
template=(root/'dashboard/template.html').read_text(encoding='utf-8')
out=root/'dashboard/index.html'
out.write_text(template.replace('__DATA__',payload),encoding='utf-8')
print(f'Dashboard généré : {out}')
