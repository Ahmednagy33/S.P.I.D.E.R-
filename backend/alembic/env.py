from alembic import context

from app import models, models_assess  # noqa: F401  (register tables)
from app.db import Base, engine

def run():
    with engine.connect() as conn:
        context.configure(connection=conn, target_metadata=Base.metadata)
        with context.begin_transaction():
            context.run_migrations()

run()
