import hashlib
import os
import uuid
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, UploadFile
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..config import settings
from ..db import get_db
from ..models import Project, User
from ..models_assess import Upload
from ..ziputil import UnsafeArchive, inspect
from .deps import current_user

router = APIRouter(prefix="/api/v1/uploads", tags=["uploads"])


@router.post("")
def upload(project_id: uuid.UUID, file: UploadFile, u: User = Depends(current_user),
           db: Session = Depends(get_db)):
    if not db.scalar(select(Project).where(Project.id == project_id, Project.owner_id == u.id)):
        raise HTTPException(404, "Project not found")
    d = Path(settings.upload_dir)
    d.mkdir(parents=True, exist_ok=True, mode=0o700)
    uid = uuid.uuid4()
    path = d / f"{uid}.zip"  # never uses the client filename
    h, size = hashlib.sha256(), 0
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb") as out:
            while chunk := file.file.read(65536):
                size += len(chunk)
                if size > settings.max_upload_bytes:  # enforced while streaming
                    raise UnsafeArchive("upload too large")
                h.update(chunk)
                out.write(chunk)
        inspect(str(path))
    except UnsafeArchive as e:
        path.unlink(missing_ok=True)
        db.add(Upload(id=uid, owner_id=u.id, project_id=project_id, status="rejected", reason=str(e)[:100]))
        db.commit()
        raise HTTPException(422, f"Rejected: {e}")
    db.add(Upload(id=uid, owner_id=u.id, project_id=project_id, status="accepted",
                  sha256=h.hexdigest(), byte_size=size, storage_path=str(path)))
    db.commit()
    return {"id": str(uid), "sha256": h.hexdigest(), "size": size}
