from urllib.parse import urljoin

import httpx

from ..scope import Scope, in_scope, normalize_origin, resolve_check

MAX_REDIRECTS = 5
_client_factory = lambda proxy=None: httpx.Client(follow_redirects=False, verify=True, proxy=proxy)  # tests override


def safe_get(url, scope, timeout=10, max_bytes=2_000_000, proxy=None, extra_headers: dict | None = None):
    r = safe_request(url, scope, timeout, max_bytes, proxy, extra_headers=extra_headers)
    return r["status"], r["headers"], r["body"], r["url"]


def safe_request(url: str, scope: Scope, timeout: int = 10, max_bytes: int = 2_000_000, proxy=None,
                 follow: bool = True, method: str = "GET", extra_headers: dict | None = None,
                 json_body: dict | None = None, data_body: dict | None = None) -> dict:
    """HTTP request that re-validates scope + DNS on every hop and drops auth headers on cross-origin redirects."""
    initial_origin = normalize_origin(url)
    with _client_factory(proxy) as c:
        for _ in range(MAX_REDIRECTS + 1):
            if not in_scope(url, scope):
                raise ValueError("redirect/target outside scope")
            cur_origin = normalize_origin(url)
            resolve_check(cur_origin[1], scope)
            hdrs = {"User-Agent": "SPIDER-recon/1"}
            if extra_headers and cur_origin == initial_origin:
                hdrs.update(extra_headers)
            with c.stream(method, url, timeout=timeout, headers=hdrs, json=json_body, data=data_body) as r:
                if follow and r.is_redirect and r.headers.get("location"):
                    url = urljoin(url, r.headers["location"])
                    method, json_body, data_body = "GET", None, None
                    continue
                body = b""
                for chunk in r.iter_bytes():
                    body += chunk
                    if len(body) > max_bytes:
                        break
                return {"status": r.status_code, "headers": dict(r.headers),
                        "headers_raw": r.headers.multi_items(),
                        "body": body[:max_bytes].decode("utf-8", "replace"), "url": url}
    raise ValueError("too many redirects")
