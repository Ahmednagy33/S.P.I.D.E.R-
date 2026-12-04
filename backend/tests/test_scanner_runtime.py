import json
import sys
import time
from types import SimpleNamespace
import httpx
import pytest
from app.dast import extended as E
from app.recon.base import run_cmd, ToolExecutionError, ToolMissing
from app.recon.zap_client import Zap, session


def test_cli_failure_and_timeout_cannot_be_clean_scan():
    with pytest.raises(ToolExecutionError, match='nonzero'):
        run_cmd([sys.executable, '-c', 'raise SystemExit(2)'], 2)
    with pytest.raises(ToolExecutionError, match='timeout'):
        run_cmd([sys.executable, '-c', 'import time; time.sleep(5)'], 0.05)


def test_zap_errors_and_completion(monkeypatch):
    states = iter(['0', '50', '100'])
    def handler(req):
        if req.url.path.endswith('/status/'):
            return httpx.Response(200, json={'status': next(states)})
        return httpx.Response(200, json={'code': 'url_not_found'})
    zap = Zap(httpx.Client(base_url='http://zap', transport=httpx.MockTransport(handler)), time.monotonic()+10)
    monkeypatch.setattr('app.recon.zap_client.time.sleep', lambda _: None)
    zap.wait('ascan', 'status', 'status', 100, scanId='1')
    with pytest.raises(StopIteration):
        next(states)
    with pytest.raises(ToolExecutionError, match='api_error'):
        zap.call('ascan', 'action', 'scan')


def test_zap_requires_scope_proxy():
    with pytest.raises(ToolMissing, match='egress'):
        with session(SimpleNamespace(proxy=None), 5):
            pass


def test_sqlmap_payload_and_preserved_query(monkeypatch):
    sent = []
    def run(args, timeout):
        sent.append(args)
        return 'Parameter: q (GET)\n    Type: boolean-based blind\n    Payload: q=Apple%27 AND 1=1--\n---'
    monkeypatch.setattr(E, 'run_cmd', run)
    monkeypatch.setattr(E.settings, 'sandbox_enabled', False)
    ctx = SimpleNamespace(proxy='http://127.0.0.1:9000')
    result = json.loads(E.check_sqlmap(['http://example.com/search?q=Apple&sort=name'], 5, ctx))
    assert sent[0][sent[0].index('-u')+1].endswith('q=Apple&sort=name')
    assert result['items'][0]['location']['probe']['payload'] == 'q=Apple%27 AND 1=1--'


def test_sqlmap_connection_failure_not_clean(monkeypatch):
    monkeypatch.setattr(E, 'run_cmd', lambda *a: '[CRITICAL] unable to connect')
    monkeypatch.setattr(E.settings, 'sandbox_enabled', False)
    with pytest.raises(RuntimeError, match='execution_failed'):
        E.check_sqlmap(['http://example.com/?q=1'], 5, SimpleNamespace(proxy='http://127.0.0.1:9000'))


def test_nuclei_fixed_templates_no_callbacks_updates_redirects():
    args = E.nuclei_args('https://example.com', 'http://127.0.0.1:9000')
    for flag in ('-t', '-duc', '-ni', '-dr', '-proxy'):
        assert flag in args


def test_private_runner_rejects_missing_key_arbitrary_tool_and_proxy(monkeypatch):
    from fastapi.testclient import TestClient
    from app.scanner_service import app
    monkeypatch.setattr(E.settings, 'scanner_api_key', 'test-only-key')
    client = TestClient(app)
    body = {'target': 'http://127.0.0.1:3101/', 'proxy': 'http://127.0.0.1:9000',
            'scope': {'origins': ['http://127.0.0.1:3101'], 'allow_lab_private': ['127.0.0.1']}, 'timeout': 5}
    assert client.post('/scan/nuclei', json=body).status_code == 403
    headers = {'X-Scanner-Key': 'test-only-key'}
    assert client.post('/scan/shell', json=body, headers=headers).status_code == 404
    body['proxy'] = 'http://example.com:9000'
    assert client.post('/scan/nuclei', json=body, headers=headers).status_code == 400
    body['proxy'] = 'http://127.0.0.1:9000'
    body['target'] = 'http://127.0.0.1:8000/'
    assert client.post('/scan/nuclei', json=body, headers=headers).status_code == 400
