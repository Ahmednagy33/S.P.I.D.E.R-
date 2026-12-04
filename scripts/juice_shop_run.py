"""Run the authorized local Juice Shop evaluation with the installed Llama model."""
import os
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
for line in (ROOT / '.env').read_text().splitlines():
    if '=' in line and not line.startswith('#'):
        k, v = line.split('=', 1)
        os.environ[k] = v
os.environ['DATABASE_URL'] = os.environ['DATABASE_URL'].replace('@postgres:', '@127.0.0.1:')
os.environ['REDIS_URL'] = 'redis://127.0.0.1:6379/0'
os.environ['OLLAMA_URL'] = 'http://127.0.0.1:11434'
os.environ['OLLAMA_MODEL'] = 'dolphinlabs/llama3.2-3b-uncensored:latest'
for key, name in [('EVIDENCE_DIR','evidence'), ('UPLOAD_DIR','uploads'), ('CHROMA_DIR','chroma')]:
    path = ROOT / 'local-data' / name
    path.mkdir(parents=True, exist_ok=True)
    os.environ[key] = str(path)
import sys
sys.path.insert(0, str(ROOT / 'backend'))
from sqlalchemy import select
from app import recon, dast, models_assess
from app.db import SessionLocal
from app.models import User, Project
from app.models_assess import Assessment, Run, Finding
from app.workflows import build_and_run_graph
from app.reporting import collect, render_html, render_pdf
from app.llm import OllamaProvider
with SessionLocal() as db:
    user = db.scalar(select(User).where(User.email == 'admin@example.com'))
    if user is None:
        raise RuntimeError('Local administrator missing')
    import uuid
    assessment = db.get(Assessment, uuid.UUID('863b5b23-b141-45d8-8cbf-d6e60e240f19'))
    run = db.scalar(select(Run).where(Run.assessment_id == assessment.id))
    print('Assessment:', assessment.id, flush=True)
    build_and_run_graph(db, assessment, run, None, 'dast', provider=OllamaProvider())
    output = ROOT / 'reports' / str(assessment.id)
    output.mkdir(parents=True, exist_ok=True)
    data = collect(db, assessment)
    (output/'report.html').write_text(render_html(data))
    (output/'report.pdf').write_bytes(render_pdf(data))
    print('Reports:', output, flush=True)
    for finding in db.scalars(select(Finding).where(Finding.assessment_id == assessment.id)):
        print(finding.status, finding.type, flush=True)
