"""Scope-enforcing egress proxy (design.md §6). Tools are pointed at it so enforcement does not
depend on each tool's own scope flags. DNS is resolved HERE, every address validated, and the
connection is made to the validated IP (pinning), which closes the rebinding gap.
Limit: for HTTPS (CONNECT) only host:port is visible, so path exclusions cannot be enforced -
tools must still honor them (adapters filter + katana -cos)."""
import asyncio
import threading
import time
from urllib.parse import urlsplit

from .scope import Scope, _blocked_ip, in_scope

MAX_HEADER = 64 * 1024


class EgressProxy:
    def __init__(self, scope: Scope, max_requests: int = 2000, min_interval_s: float = 0.0):
        self.scope, self.max_requests, self.min_interval = scope, max_requests, min_interval_s
        self.count, self.log = 0, []  # log: (host, decision) -> audit trail
        self._last = 0.0
        self._loop = None
        self._server = None
        self.port = 0

    # ---- decision ---------------------------------------------------------------
    def _allowed(self, url: str) -> bool:
        return in_scope(url, self.scope)

    async def _resolve(self, host: str, port: int) -> str:
        infos = await self._loop.getaddrinfo(host, port)
        ips = [i[4][0] for i in infos]
        if not ips or any(_blocked_ip(ip, self.scope) and host not in self.scope.allow_lab_private
                          for ip in ips):
            raise PermissionError("blocked address")
        return ips[0]  # pin: connect to exactly the address we validated

    async def _deny(self, w, code, text, host):
        self.log.append((host, f"deny:{code}"))
        w.write(f"HTTP/1.1 {code} {text}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".encode())
        await w.drain()
        w.close()

    async def _pipe(self, r, w):
        try:
            while data := await r.read(65536):
                w.write(data)
                await w.drain()
        except (ConnectionError, asyncio.CancelledError):
            pass
        finally:
            try:
                w.close()
            except Exception:  # noqa: BLE001
                pass

    # ---- connection handler -----------------------------------------------------
    async def _handle(self, cr, cw):
        try:
            head = await asyncio.wait_for(cr.readuntil(b"\r\n\r\n"), 15)
            if len(head) > MAX_HEADER:
                return await self._deny(cw, 431, "Header Too Large", "-")
            lines = head.decode("latin-1").split("\r\n")
            method, target, ver = lines[0].split(" ", 2)
        except Exception:  # noqa: BLE001
            cw.close()
            return
        if method == "CONNECT":
            host, _, p = target.rpartition(":")
            port = int(p or 443)
            ok = in_scope(f"https://{host}:{port}/", self.scope) or in_scope(f"http://{host}:{port}/", self.scope)
        else:
            u = urlsplit(target)
            host, port = u.hostname or "", u.port or (443 if u.scheme == "https" else 80)
            ok = u.scheme in ("http", "https") and self._allowed(target)
        if not ok:
            return await self._deny(cw, 403, "Forbidden", host)
        if self.count >= self.max_requests:
            return await self._deny(cw, 429, "Budget Exhausted", host)
        self.count += 1
        wait = self._last + self.min_interval - time.monotonic()
        if wait > 0:
            await asyncio.sleep(wait)
        self._last = time.monotonic()
        try:
            ip = await self._resolve(host, port)
            ur, uw = await asyncio.wait_for(asyncio.open_connection(ip, port), 10)
        except PermissionError:
            return await self._deny(cw, 403, "Blocked Address", host)
        except Exception:  # noqa: BLE001
            return await self._deny(cw, 502, "Bad Gateway", host)
        self.log.append((host, "allow"))
        if method == "CONNECT":
            cw.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            await cw.drain()
        else:
            u = urlsplit(target)
            path = (u.path or "/") + (f"?{u.query}" if u.query else "")
            hdrs = [h for h in lines[1:] if h and not h.lower().startswith(("proxy-", "connection:"))]
            uw.write(f"{method} {path} {ver}\r\n".encode() + "\r\n".join(hdrs).encode() +
                     b"\r\nConnection: close\r\n\r\n")
            await uw.drain()
        await asyncio.gather(self._pipe(cr, uw), self._pipe(ur, cw))

    # ---- lifecycle (runs in its own thread/loop so sync workers can use it) -------
    def start(self, bind: str = "127.0.0.1") -> str:
        ready = threading.Event()

        def run():
            self._loop = asyncio.new_event_loop()
            asyncio.set_event_loop(self._loop)
            self._server = self._loop.run_until_complete(
                asyncio.start_server(self._handle, bind, 0))
            self.port = self._server.sockets[0].getsockname()[1]
            ready.set()
            self._loop.run_forever()

        self._t = threading.Thread(target=run, daemon=True)
        self._t.start()
        ready.wait(5)
        return f"http://{bind}:{self.port}"

    def stop(self) -> None:
        if self._loop:
            self._loop.call_soon_threadsafe(self._server.close)
            self._loop.call_soon_threadsafe(self._loop.stop)
