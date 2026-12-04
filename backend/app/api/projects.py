import uuid

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..db import get_db
from ..models import Project, User
from .deps import current_user

router = APIRouter(prefix="/api/v1/projects", tags=["projects"])


class ProjectIn(BaseModel):
    name: str = Field(min_length=1, max_length=200)


@router.post("")
def create(body: ProjectIn, u: User = Depends(current_user), db: Session = Depends(get_db)):
    p = Project(owner_id=u.id, name=body.name)  # owner from session, never from body
    db.add(p)
    db.commit()
    return {"id": str(p.id), "name": p.name}


@router.get("")
def list_mine(u: User = Depends(current_user), db: Session = Depends(get_db)):
    rows = db.scalars(select(Project).where(Project.owner_id == u.id)).all()
    return [{"id": str(p.id), "name": p.name} for p in rows]


@router.get("/{pid}")
def get_one(pid: uuid.UUID, u: User = Depends(current_user), db: Session = Depends(get_db)):
    p = db.scalar(select(Project).where(Project.id == pid, Project.owner_id == u.id))
    if not p:
        raise HTTPException(404, "Not found")  # 404 not 403: don't reveal others' IDs
    return {"id": str(p.id), "name": p.name}
