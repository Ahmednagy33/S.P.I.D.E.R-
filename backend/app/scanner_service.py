"""Private typed runner for the two CLI scanners; no arbitrary argv, mounts or shell."""
import secrets
import tempfile
from urllib.parse import urlsplit

from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel, Field

from .config import settings
from .scope import Scope, in_scope, validate_scope
from .recon.base import run_cmd, ToolExecutionError, ToolMissing

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)


class ScanRequest(BaseModel):
    target: str = Field(max_length=8192)
    param: str | None = Field(default=None, max_length=100)
    proxy: str
    scope: Scope
    timeout: int = Field(ge=1, le=240)


@app.get('/health')
def health():
    return {'status': 'ok'}


@app.post('/scan/{tool}')
def scan(tool: str, request: ScanRequest, x_scanner_key: str = Header(default='')):
    if not settings.scanner_api_key or not secrets.compare_digest(x_scanner_key, settings.scanner_api_key):
        raise HTTPException(403)
    if tool not in ('nuclei', 'sqlmap'):
        raise HTTPException(404)
    scope = validate_scope(request.scope)
    proxy = urlsplit(request.proxy)
    if not in_scope(request.target, scope) or proxy.scheme != 'http' or proxy.hostname != '127.0.0.1' or not proxy.port or proxy.port < 1024:
        raise HTTPException(400, 'Invalid target or proxy')
    from .dast.extended import nuclei_args, sqlmap_args
    try:
        with tempfile.TemporaryDirectory(prefix='scanner-') as directory:
            if tool == 'sqlmap':
                if not request.param or request.param.startswith('-'):
                    raise HTTPException(400, 'Invalid parameter')
                args = sqlmap_args(request.target, request.param, request.proxy) + ['--output-dir='+directory]
            else:
                args = nuclei_args(request.target, request.proxy)
            return {'output': run_cmd(args, request.timeout)}
    except (ToolExecutionError, ToolMissing):
        raise HTTPException(502, 'Scanner failed or exceeded its execution limit') from None
