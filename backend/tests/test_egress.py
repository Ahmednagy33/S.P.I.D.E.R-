import http.server, threading, socket
import httpx, pytest
from app.egress import EgressProxy
from app.scope import Scope


class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200); self.send_header("Content-Length", "2"); self.end_headers(); self.wfile.write(b"ok")
    def log_message(self, *a): pass


@pytest.fixture
def target():
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv.server_address[1]
    srv.shutdown()


def mk(port, **kw):
    scope = Scope(origins=[f"http://127.0.0.1:{port}"], allow_lab_private=["127.0.0.1"], excluded_paths=["/admin"])
    p = EgressProxy(scope, **kw)
    return p, p.start()


def get(proxy_url, url):
    with httpx.Client(proxy=proxy_url, timeout=5) as c:
        return c.get(url)


def test_allows_scope_blocks_rest(target):
    p, purl = mk(target)
    try:
        assert get(purl, f"http://127.0.0.1:{target}/x").text == "ok"
        assert get(purl, f"http://127.0.0.1:{target}/admin/x").status_code == 403  # exclusion wins
        assert get(purl, "http://example.org/").status_code == 403  # off-scope host
        assert get(purl, f"http://127.0.0.1:{target+1}/").status_code == 403  # other port
        assert [d for _, d in p.log].count("allow") == 1
    finally:
        p.stop()


def test_metadata_ip_and_connect_blocked(target):
    p, purl = mk(target)
    try:
        assert get(purl, "http://169.254.169.254/latest/meta-data/").status_code == 403
        s = socket.create_connection(("127.0.0.1", p.port), 5)
        s.sendall(b"CONNECT evil.com:443 HTTP/1.1\r\nHost: evil.com:443\r\n\r\n")
        assert b" 403 " in s.recv(200)
    finally:
        p.stop()


def test_budget(target):
    p, purl = mk(target, max_requests=2)
    try:
        codes = [get(purl, f"http://127.0.0.1:{target}/").status_code for _ in range(3)]
        assert codes == [200, 200, 429]
    finally:
        p.stop()
