from ..tools import ToolDef, register
from . import adapters as A

W = ("web_testing",)
register(ToolDef("httpx_probe", "1", ("dast",), W, network=True, timeout_s=60), A.httpx_probe)
register(ToolDef("katana", "1", ("dast",), W, network=True, timeout_s=180), A.katana)
register(ToolDef("playwright", "1", ("dast",), W, network=True, timeout_s=180), A.playwright_crawl)
register(ToolDef("bs4_static", "1", ("dast",), W, network=True, timeout_s=60), A.bs4_static)
register(ToolDef("wappalyzer", "1", ("dast",), W, network=True, timeout_s=60), A.wappalyzer)
register(ToolDef("openapi", "1", ("dast",), (), network=False, timeout_s=30), A.openapi)
register(ToolDef("zap_passive", "1", ("dast",), W, network=True, timeout_s=300), A.zap_passive)
register(ToolDef("nmap", "1", ("dast",), ("network_discovery",), network=True, timeout_s=300), A.nmap)

RECON_ORDER = ["httpx_probe", "bs4_static", "wappalyzer", "openapi", "katana", "playwright",
               "zap_passive", "nmap"]
