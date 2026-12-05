"""Serialized, fresh ZAP sessions with a mandatory assessment egress proxy."""
from contextlib import contextmanager
import fcntl
import time
from urllib.parse import urlsplit

import httpx

from ..config import settings
from ..scope import in_scope
from .base import ToolMissing, ToolExecutionError


class Zap:
    def __init__(self, client, deadline):
        self.client, self.deadline = client, deadline

    def call(self, component, kind, action, **params):
        if time.monotonic() >= self.deadline:
            raise ToolExecutionError("zap_timeout")
        response = self.client.get(f"/JSON/{component}/{kind}/{action}/", params=params)
        response.raise_for_status()
        data = response.json()
        if "code" in data:
            raise ToolExecutionError("zap_api_error")
        return data

    def wait(self, component, action, key, expected, **params):
        while str(self.call(component, "view", action, **params).get(key)) != str(expected):
            time.sleep(0.5)


@contextmanager
def session(ctx, timeout):
    if not ctx.proxy:
        raise ToolMissing("assessment_egress_proxy")
    proxy = urlsplit(ctx.proxy)
    if proxy.scheme != "http" or not proxy.hostname or not proxy.port:
        raise ValueError("invalid egress proxy")
    deadline = time.monotonic() + timeout
    # Shared lock prevents cross-assessment sessions/proxy changes, including multiple workers.
    with open(settings.inference_lock + ".zap", "a") as lock:
        while True:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise ToolExecutionError("zap_busy")
                time.sleep(0.2)
        with httpx.Client(base_url=settings.zap_url, timeout=min(timeout, 15),
                          headers={"X-ZAP-API-Key": settings.zap_api_key}, trust_env=False) as client:
            zap = Zap(client, deadline)
            try:
                zap.call("core", "action", "newSession", overwrite="true")
                zap.call("network", "action", "setHttpProxy", host=proxy.hostname, port=proxy.port)
                for exclusion in zap.call("network", "view", "getHttpProxyExclusions").get("httpProxyExclusions", []):
                    if exclusion.get("enabled") in (True, "true"):
                        zap.call("network", "action", "setHttpProxyExclusionEnabled", host=exclusion["host"], enabled="false")
                zap.call("network", "action", "setHttpProxyEnabled", enabled="true")
                yield zap
            except httpx.ConnectError:
                raise ToolMissing("zap_daemon") from None
            finally:
                # Cleanup has its own short deadline, including timeout/error paths.
                zap.deadline = time.monotonic() + 15
                try:
                    zap.call("ascan", "action", "stopAllScans")
                    zap.call("core", "action", "newSession", overwrite="true")
                except (httpx.HTTPError, ToolExecutionError):
                    pass


def scan(targets, timeout, ctx, active=False):
    alerts = []
    with session(ctx, timeout) as zap:
        if active:
            zap.call("ascan", "action", "disableAllScanners")
            zap.call("ascan", "action", "enableScanners", ids="40012,40018")
            zap.call("ascan", "action", "setOptionThreadPerHost", Integer=2)
        for target in targets:
            if not in_scope(target, ctx.scope):
                raise ValueError("out_of_scope")
            zap.call("core", "action", "accessUrl", url=target, followRedirects="false")
            if active:
                scan_id = zap.call("ascan", "action", "scan", url=target, recurse="false", method="GET")["scan"]
                zap.wait("ascan", "status", "status", 100, scanId=scan_id)
        zap.wait("pscan", "recordsToScan", "recordsToScan", 0)
        for alert in zap.call("alert", "view", "alerts", count=1000).get("alerts", []):
            if in_scope(alert.get("url", ""), ctx.scope):
                alerts.append(alert)
    return alerts
