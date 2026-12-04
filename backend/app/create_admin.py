"""Bootstrap the first admin: python -m app.create_admin EMAIL PASSWORD"""
import sys

from sqlalchemy import select

from .db import SessionLocal
from .models import User
from .security import hash_password

if __name__ == "__main__":
    email, pw = sys.argv[1].lower(), sys.argv[2]
    with SessionLocal() as db:
        if db.scalar(select(User).where(User.email == email)):
            sys.exit("exists")
        db.add(User(email=email, password_hash=hash_password(pw), role="admin"))
        db.commit()
