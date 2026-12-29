"""Only accept the connection supplied by app.database.migrate."""
from alembic import context

context.configure(connection=context.config.attributes["connection"],
                  version_table="sentinel_alembic_version", version_table_schema="public")
with context.begin_transaction():
    context.run_migrations()
