"""Manually check or migrate only the restored PBI-004 demo via the pgAdmin port."""
import argparse
from pathlib import Path
import sys

from dotenv import dotenv_values
import sqlalchemy as sa

sys.path.insert(0, str(Path(__file__).resolve().parent))
from app.database.migrate import upgrade

TARGET = "sentinel_restore_check"
ROLE = "sentinel_app"


class RehearsalError(RuntimeError):
    """Safe diagnostic without connection details or row contents."""


def rehearse(db: sa.Connection, *, apply: bool) -> None:
    identity = db.exec_driver_sql("SELECT current_database(), current_user").one()
    if tuple(identity) != (TARGET, ROLE):
        raise RehearsalError("Unexpected database or role. Stopping before migration.")
    db.exec_driver_sql("SET LOCAL lock_timeout = '10s'")
    db.exec_driver_sql("SET LOCAL statement_timeout = '30s'")
    if not db.scalar(sa.text("SELECT has_schema_privilege('public', 'CREATE')")):
        raise RehearsalError("The restored public schema lacks CREATE for sentinel_app.")
    if not db.scalar(sa.text("""
        SELECT relowner = current_user::regrole FROM pg_class
        WHERE oid = to_regclass('public.threat_analyses') AND relkind = 'r'
    """)):
        raise RehearsalError("Expected a restored history table owned by sentinel_app.")
    if apply:
        db.exec_driver_sql("LOCK TABLE public.threat_analyses IN ACCESS EXCLUSIVE MODE")
    query = "SELECT * FROM public.threat_analyses ORDER BY id LIMIT 5"
    before = db.exec_driver_sql(query).mappings().all()
    if [(r["id"], r["score"]) for r in before] != [(1, 0), (2, 40), (3, 60), (4, 80)]:
        raise RehearsalError("Expected the four original demo IDs and scores.")
    if any(r["failed_attempts"] is not None and r["failed_attempts"] < 0 for r in before):
        raise RehearsalError("Negative failed-attempt count found.")
    if not apply:
        return
    upgrade(db)
    if db.exec_driver_sql(query).mappings().all() != before:
        raise RehearsalError("History changed during migration.")
    if db.exec_driver_sql("SELECT version_num FROM public.sentinel_alembic_version").scalars().all() != ["0001_history"]:
        raise RehearsalError("Unexpected migration revision.")
    inspector = sa.inspect(db)
    checks = {c["name"] for c in inspector.get_check_constraints("threat_analyses", schema="public")}
    indexes = {i["name"]: i["column_names"] for i in inspector.get_indexes("threat_analyses", schema="public")}
    if not {"ck_threat_score", "ck_threat_attempts"} <= checks or (
        indexes.get("ix_threat_detected_id") != ["detected_at", "id"]
        or indexes.get("ix_threat_analyses_source_ip") != ["source_ip"]
    ):
        raise RehearsalError("Expected checks or indexes missing.")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apply", action="store_true", help="Commit checked changes to the restore copy")
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    password = dotenv_values(root / ".env", interpolate=False).get("SENTINEL_DB_APP")
    if not password:
        raise SystemExit("Missing SENTINEL_DB_APP in the project root .env")
    url = sa.URL.create("postgresql+psycopg2", username=ROLE, password=password,
                        host="127.0.0.1", port=5433, database=TARGET)
    engine = sa.create_engine(url, hide_parameters=True,
                              connect_args={"connect_timeout": 5, "hostaddr": "127.0.0.1"})
    try:
        with engine.begin() as db:
            if not args.apply:
                db.exec_driver_sql("SET TRANSACTION READ ONLY")
            rehearse(db, apply=args.apply)
    except RehearsalError as exc:
        raise SystemExit(str(exc)) from None
    except sa.exc.SQLAlchemyError as exc:
        raise SystemExit(f"{type(exc).__name__}: check the restore connection, permissions and schema.") from None
    finally:
        engine.dispose()
    if args.apply:
        print(f"PASS {TARGET}: 0001_history, checks and indexes verified, four rows unchanged")
    else:
        print(f"PASS {TARGET}: read-only preflight, four expected rows")


if __name__ == "__main__":
    main()
