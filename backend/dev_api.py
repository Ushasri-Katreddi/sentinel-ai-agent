"""Isolated development entry point. Never import the live graph or provider clients."""
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
import json
import os
import socket
from time import perf_counter
from typing import AsyncIterator

from fastapi import FastAPI, Request, Response
from redis import Redis, RedisError
from sqlalchemy import select, text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.database.database import SessionLocal, engine
from app.database.migrate import upgrade
from app.engines.threat_engine import ThreatEngine
from app.models.threat_analysis import ThreatAnalysis
from app.schemas.threat import ThreatLog

cache = Redis(host="redis", socket_connect_timeout=1, socket_timeout=1)
instance = socket.gethostname()


def local_analysis(log: ThreatLog) -> ThreatAnalysis:
    score = ThreatEngine.calculate_score(log)
    severity = ThreatEngine.classify_severity(score)
    attack = ThreatEngine.detect_attack(log)
    return ThreatAnalysis(
        **log.model_dump(exclude={"network_flow"}),
        score=score, severity=severity, attack=attack,
        confidence=ThreatEngine.calculate_confidence(log, attack),
        recommendation=ThreatEngine.generate_recommendation(severity),
        score_breakdown=ThreatEngine.calculate_score_breakdown(log),
        intelligence_source="NOT_CHECKED", ml_result_source="UNAVAILABLE",
    )


def initialize(db: Session) -> None:
    # Hold the migration lock through seeding, including concurrent replica starts.
    upgrade(db.connection())
    if db.scalar(select(ThreatAnalysis.id).limit(1)) is not None:
        return
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    for i, attempts in enumerate((1, 10, 12, 15), start=1):
        db.add(local_analysis(ThreatLog(
            timestamp=now - timedelta(minutes=5 - i),
            source_ip=f"192.0.2.{i}", destination_ip="198.51.100.10",
            username="admin" if i >= 3 else "demo",
            event="Synthetic failed login", failed_attempts=attempts,
            country="Unknown" if i == 4 else "IN", device="workstation",
        )))


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncIterator[None]:
    if (engine.url.host, engine.url.database, engine.url.username) != (
        "db", "sentinel_dev", "sentinel_app"
    ) or os.environ.get("PYTHON_DOTENV_DISABLED") != "1":
        raise RuntimeError("Development startup requires the isolated Compose database")
    try:
        try:
            with SessionLocal.begin() as db:
                initialize(db)
        except Exception:
            # Driver exceptions may contain a failing row. Avoid leaking it to startup logs.
            raise RuntimeError("Development migration or seed failed. See docs/PBI-005.md.") from None
        yield
    finally:
        cache.close()
        engine.dispose()


app = FastAPI(title="Sentinel local rules demo", lifespan=lifespan, docs_url=None, redoc_url=None)


@app.middleware("http")
async def telemetry(request: Request, call_next):
    start = perf_counter()
    response = await call_next(request)
    response.headers["X-Dev-Instance"] = instance
    route = request.scope.get("route")
    print(json.dumps({"route": getattr(route, "path", "other"),
                      "status": response.status_code,
                      "duration_ms": round((perf_counter() - start) * 1000, 2)}))
    return response


@app.get("/health/live")
def live() -> dict[str, str]:
    return {"status": "live"}


@app.get("/health/ready")
def ready(response: Response) -> dict[str, str]:
    try:
        with engine.connect() as conn:
            conn.execute(text("SELECT 1 FROM threat_analyses LIMIT 1"))
        cache.ping()
    except (SQLAlchemyError, RedisError):
        response.status_code = 503
        return {"status": "unavailable"}
    return {"status": "ready"}


@app.get("/threats")
def history() -> list[dict]:
    with SessionLocal() as db:
        rows = db.scalars(select(ThreatAnalysis).order_by(ThreatAnalysis.id.desc()).limit(100))
        return [{column.name: getattr(row, column.name) for column in ThreatAnalysis.__table__.columns}
                for row in rows]


@app.post("/analyze-log")
def analyze(log: ThreatLog) -> dict:
    """Preview local scoring without persisting submissions or contacting providers."""
    result = local_analysis(log)
    return {"score": result.score, "severity": result.severity, "attack": result.attack,
            "score_breakdown": result.score_breakdown, "recommendation": result.recommendation,
            "intelligence_source": result.intelligence_source, "persisted": False}
