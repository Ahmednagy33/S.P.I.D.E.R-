"""Explicit local lab smoke test, run inside the worker after starting vuln code/compose.yaml.
No external target arguments. Uses the real private scanner service and ZAP daemon.
"""
import json
import sys
import time
sys.path.insert(0, "/srv")
from app.dast.extended import check_nuclei, check_sqlmap, check_zap_active, check_xss
from app.egress import EgressProxy
from app.scope import Scope
from app.tools import ToolContext

scope = Scope(origins=['http://127.0.0.1:3101'], allow_lab_private=['127.0.0.1'])
proxy = EgressProxy(scope, max_requests=3000, min_interval_s=0.02)
ctx = ToolContext(scope, {}, proxy.start())
results = []
try:
    cases = [
        ('nuclei_html', check_nuclei, 'http://127.0.0.1:3101/echo?text=hello', True),
        ('nuclei_json_control', check_nuclei, 'http://127.0.0.1:3101/safe?q=Apple', False),
        ('sqlmap_vulnerable', check_sqlmap, 'http://127.0.0.1:3101/search?q=Apple', True),
        ('sqlmap_parameterized_control', check_sqlmap, 'http://127.0.0.1:3101/safe?q=Apple', False),
        ('zap_reflected_xss', check_zap_active, 'http://127.0.0.1:3101/echo?text=hello', True),
        ('zap_safe_control', check_zap_active, 'http://127.0.0.1:3101/safe?q=Apple', False),
        ('browser_xss', check_xss, 'http://127.0.0.1:3101/echo?text=hello', True),
    ]
    if "--tools-only" in sys.argv:
        cases = [case for case in cases if case[0] != "browser_xss"]
    for name, adapter, url, expected in cases:
        started = time.monotonic()
        try:
            doc = json.loads(adapter([url], 180, ctx))
            passed = bool(doc['items']) == expected
            if name == 'browser_xss':
                passed = passed and all(i.get('execution_confirmed') for i in doc['items'])
            result = {'case': name, 'passed': passed, 'seconds': round(time.monotonic()-started, 1),
                      'items': doc['items']}
        except Exception as exc:
            result = {'case': name, 'passed': False, 'error': type(exc).__name__}
        results.append(result)
        print(json.dumps(result), flush=True)
finally:
    proxy.stop()
print(json.dumps({'passed': sum(r['passed'] for r in results), 'total': len(results), 'requests': proxy.count}), flush=True)
raise SystemExit(0 if all(r['passed'] for r in results) else 1)
