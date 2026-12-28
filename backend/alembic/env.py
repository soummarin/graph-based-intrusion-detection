from alembic import context

from backend.app.database.session import Base, engine
from backend.app.models import entities  # noqa: F401  (registers the tables)

with engine().connect() as connection:
    context.configure(connection=connection, target_metadata=Base.metadata, compare_type=True)
    with context.begin_transaction():
        context.run_migrations()
