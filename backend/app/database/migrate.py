"""Run online revisions on a caller-owned PostgreSQL transaction."""
from pathlib import Path

from alembic import command
from alembic.config import Config
from sqlalchemy import Connection, text


def upgrade(connection: Connection) -> None:
    if connection.dialect.name != "postgresql" or not connection.in_transaction():
        raise RuntimeError("Migration requires an active PostgreSQL transaction")
    connection.execute(text("SET LOCAL lock_timeout = '10s'"))
    connection.execute(text("SET LOCAL statement_timeout = '30s'"))
    connection.execute(text("SET LOCAL search_path = public"))
    connection.execute(text("SELECT pg_advisory_xact_lock(4004)"))
    config = Config()
    scripts = Path(__file__).resolve().parents[2] / "migrations"
    config.set_main_option("script_location", str(scripts).replace("%", "%%"))
    config.attributes["connection"] = connection
    command.upgrade(config, "head")
