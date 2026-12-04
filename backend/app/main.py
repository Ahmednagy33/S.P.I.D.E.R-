from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from . import comparisons, ops
from .api import assessments, auth, projects, reports, uploads, ws
from .config import settings

app = FastAPI(title="SPIDER", version="1.0.0")
# Exact origin allowlist (design.md §1) - never "*".
app.add_middleware(
    CORSMiddleware,
    allow_origins=[o.strip() for o in settings.allowed_origins.split(",")],
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "DELETE"],
    allow_headers=["*"],
)


@app.get("/api/v1/health")
def health():
    return {"status": "ok"}


app.include_router(auth.router)
app.include_router(projects.router)
app.include_router(assessments.router)
app.include_router(uploads.router)
app.include_router(reports.router)
app.include_router(comparisons.router)
app.include_router(ops.router)
app.include_router(ws.router)
