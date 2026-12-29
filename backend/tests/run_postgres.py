"""Start a private throwaway PostgreSQL cluster. Never use a configured database."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import tempfile
from threading import Barrier
from unittest.mock import patch

import sqlalchemy as sa
from sqlalchemy.orm import Session

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app.database.migrate import upgrade
from app.models.threat_analysis import ThreatAnalysis
from rehearse_restore import RehearsalError, rehearse


def run_suite(bin_dir: Path) -> None:
    with tempfile.TemporaryDirectory(prefix="sentinel-pg-") as directory:
        root = Path(directory)
        password = secrets.token_hex(32)
        pwfile = root / "init-password"
        pwfile.write_text(password + "\n", encoding="ascii")
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        env = {k: v for k, v in os.environ.items() if not k.upper().startswith("PG")}
        env.update(PGUSER="fixture", PGPASSWORD=password, PGHOST="127.0.0.1",
                   PGPORT=str(port), PGCONNECT_TIMEOUT="3")

        def run(name: str, *args: str) -> None:
            tool = bin_dir / (name + ".exe" if os.name == "nt" else name)
            subprocess.run([str(tool), *args], env=env, cwd=root, check=True,
                           stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, timeout=90)

        run("initdb", "-D", "data", "-U", "fixture", "-A", "scram-sha-256",
            "--pwfile=init-password", "--no-locale", "--no-sync", "-E", "UTF8")
        pwfile.unlink()
        options = f"-h 127.0.0.1 -p {port} -F"
        if os.name != "nt":
            options += " -k ''"
        run("pg_ctl", "-D", "data", "-l", "server.log", "-w", "start", "-o", options)
        try:
            for name in ("empty", "legacy", "demo", "invalid", "malformed"):
                run("createdb", name)
                url = sa.URL.create("postgresql+psycopg2", username="fixture", password=password,
                                    host="127.0.0.1", port=port, database=name)
                engine = sa.create_engine(url, hide_parameters=True)
                restored = sa.create_engine(url.set(database=name + "_copy"), hide_parameters=True)
                try:
                    prepare(engine, name)
                    run("pg_dump", "-Fc", "-f", name + ".dump", name)
                    run("createdb", name + "_copy")
                    run("pg_restore", "--exit-on-error", "--single-transaction",
                        "-d", name + "_copy", name + ".dump")
                    if snapshot(engine) != snapshot(restored):
                        raise AssertionError(f"{name} backup mismatch")
                    if name == "demo":
                        run("createdb", "sentinel_restore_check")
                        run("pg_restore", "--exit-on-error", "--single-transaction",
                            "-d", "sentinel_restore_check", "demo.dump")
                        copy = sa.create_engine(url.set(database="sentinel_restore_check"),
                                                hide_parameters=True)
                        try:
                            check_rehearsal(engine, copy)
                        finally:
                            copy.dispose()
                    exercise(restored, name)
                    print(f"PASS {name} backup, restore and migration checks", flush=True)
                finally:
                    engine.dispose()
                    restored.dispose()
        finally:
            run("pg_ctl", "-D", "data", "-w", "stop", "-m", "fast")


def check_rehearsal(original: sa.Engine, copy: sa.Engine) -> None:
    with copy.begin() as db:
        db.exec_driver_sql("CREATE ROLE sentinel_app")
        db.exec_driver_sql("GRANT USAGE, CREATE ON SCHEMA public TO sentinel_app")
        db.exec_driver_sql("ALTER TABLE public.threat_analyses OWNER TO sentinel_app")
    with original.begin() as db:
        db.exec_driver_sql("SET LOCAL ROLE sentinel_app")
        try:
            rehearse(db, apply=True)
        except RehearsalError as exc:
            if "Unexpected database" not in str(exc):
                raise
        else:
            raise AssertionError("Rehearsal accepted the original database")
    with copy.begin() as db:
        db.exec_driver_sql("SET LOCAL ROLE sentinel_app")
        try:
            rehearse(db, apply=True)
        except RehearsalError as exc:
            if "four original" not in str(exc):
                raise
        else:
            raise AssertionError("Accepted an incomplete restore")
        db.exec_driver_sql("UPDATE threat_analyses SET score = 0 WHERE id = 1")
        for score in (40, 60, 80):
            db.execute(ThreatAnalysis.__table__.insert().values(
                source_ip="192.0.2.9", score=score, severity="TEST", attack="Demo",
                confidence=0.5, recommendation="Review"))
    for apply in (False, True, True):
        with copy.begin() as db:
            if not apply:
                db.exec_driver_sql("SET TRANSACTION READ ONLY")
            db.exec_driver_sql("SET LOCAL ROLE sentinel_app")
            rehearse(db, apply=apply)
        if sa.inspect(copy).has_table("sentinel_alembic_version") != apply:
            raise AssertionError("Unexpected version table state")
    if sa.inspect(original).has_table("sentinel_alembic_version"):
        raise AssertionError("Rehearsal modified the original database")
    print("PASS restore-only rehearsal, wrong target and incomplete copy rejected", flush=True)


def prepare(engine: sa.Engine, name: str) -> None:
    with engine.begin() as db:
        if name == "empty":
            return
        if name == "demo":
            # PBI-004 shape, before constraints and the composite index.
            table = ThreatAnalysis.__table__.to_metadata(sa.MetaData())
            for ck in list(table.constraints):
                if isinstance(ck, sa.CheckConstraint):
                    table.constraints.remove(ck)
            table.indexes = {i for i in table.indexes if i.name != "ix_threat_detected_id"}
            table.create(db)
            db.execute(table.insert().values(source_ip="192.0.2.1", score=40,
                       severity="MEDIUM", attack="Demo", confidence=0.5,
                       recommendation="Review", score_breakdown={"failed": 40}))
            return
        db.exec_driver_sql("""
            CREATE TABLE threat_analyses (
              id SERIAL PRIMARY KEY, timestamp TIMESTAMP, source_ip VARCHAR NOT NULL,
              destination_ip VARCHAR NOT NULL, username VARCHAR, event VARCHAR,
              failed_attempts INTEGER, score INTEGER NOT NULL, severity VARCHAR NOT NULL,
              attack VARCHAR NOT NULL, confidence FLOAT NOT NULL, recommendation VARCHAR NOT NULL,
              malicious_ip BOOLEAN, abuse_score INTEGER, country VARCHAR, isp VARCHAR,
              intelligence_source VARCHAR NOT NULL, score_breakdown VARCHAR
            )""")
        db.exec_driver_sql("""
            INSERT INTO threat_analyses (timestamp,source_ip,destination_ip,score,severity,
                attack,confidence,recommendation,malicious_ip,intelligence_source,score_breakdown)
            VALUES ('2026-01-01','192.0.2.1','192.0.2.2',%s,'MEDIUM','Demo',
                    0.5,'Review',false,'NOT_CHECKED',%s)""",
            (101 if name == "invalid" else 40, "invalid" if name == "malformed" else '{"failed":40}'))


def snapshot(engine: sa.Engine) -> tuple:
    with engine.connect() as db:
        if not sa.inspect(db).has_table("threat_analyses"):
            return (), []
        return ([(c["name"], str(c["type"]), c["nullable"]) for c in
                 sa.inspect(db).get_columns("threat_analyses")],
                db.exec_driver_sql("SELECT * FROM threat_analyses ORDER BY id").all())


def start_replicas(engine: sa.Engine) -> None:
    # Import only the isolated entry point, with dotenv disabled and an inert default URL.
    with patch.dict(os.environ, PYTHON_DOTENV_DISABLED="1", POSTGRES_PORT="1",
                    POSTGRES_USER="demo", POSTGRES_PASSWORD="unused",
                    POSTGRES_HOST="127.0.0.1", POSTGRES_DB="unused"):
        from dev_api import initialize

    ready = Barrier(2, timeout=10)

    def startup() -> None:
        with Session(engine) as session, session.begin():
            session.connection()
            ready.wait()
            initialize(session)

    with ThreadPoolExecutor(max_workers=2) as pool:
        tasks = [pool.submit(startup) for _ in range(2)]
        for task in tasks:
            task.result(timeout=60)
    with Session(engine) as session:
        if sorted(session.scalars(sa.select(ThreatAnalysis.score))) != [0, 40, 60, 80]:
            raise AssertionError("Concurrent startup duplicated or lost fixtures")


def exercise(engine: sa.Engine, name: str) -> None:
    if name in {"invalid", "malformed"}:
        before = snapshot(engine)
        try:
            with engine.begin() as db:
                upgrade(db)
        except sa.exc.IntegrityError as exc:
            if name != "invalid" or exc.orig.diag.constraint_name != "ck_threat_score":
                raise
        except sa.exc.DataError as exc:
            if name != "malformed" or exc.orig.pgcode != "22P02":
                raise
        else:
            raise AssertionError("Invalid historical data accepted")
        if before != snapshot(engine) or sa.inspect(engine).has_table("sentinel_alembic_version"):
            raise AssertionError("Migration did not roll back")
        return

    if name == "empty":
        start_replicas(engine)
    for _ in range(2):
        with engine.begin() as db:
            upgrade(db)
    with Session(engine) as session:
        rows = session.scalars(sa.select(ThreatAnalysis)).all()
        if len(rows) != (4 if name == "empty" else 1):
            raise AssertionError("Unexpected number of rows")
        if name != "empty" and (rows[0].score_breakdown != {"failed": 40} or rows[0].id != 1):
            raise AssertionError("Original evidence changed")
        if name == "legacy" and rows[0].detected_at is not None:
            raise AssertionError("Invented historical detection time")
        if session.scalar(sa.text("SELECT version_num FROM sentinel_alembic_version")) != "0001_history":
            raise AssertionError("Missing version")
        indexes = {i["name"]: i["column_names"] for i in
                   sa.inspect(engine).get_indexes("threat_analyses")}
        if (indexes.get("ix_threat_detected_id") != ["detected_at", "id"] or
                indexes.get("ix_threat_analyses_source_ip") != ["source_ip"]):
            raise AssertionError("Missing indexes")
        for score, failures in [(0, 0), (100, 1), (-1, 0), (101, 0), (40, -1)]:
            try:
                with session.begin_nested():
                    session.add(ThreatAnalysis(score=score, failed_attempts=failures,
                                source_ip="192.0.2.7", severity="Demo", attack="Demo",
                                confidence=0.5, recommendation="Review"))
                    session.flush()
            except sa.exc.IntegrityError as exc:
                expected = "ck_threat_attempts" if failures < 0 else "ck_threat_score"
                if exc.orig.diag.constraint_name != expected or (0 <= score <= 100 and failures >= 0):
                    raise
            else:
                if not 0 <= score <= 100 or failures < 0:
                    raise AssertionError("Invalid row accepted")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--bin", type=Path, required=True, help="Local PostgreSQL bin directory")
    run_suite(parser.parse_args().bin.resolve())
