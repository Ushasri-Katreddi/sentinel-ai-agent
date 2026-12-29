from datetime import datetime

from sqlalchemy import Boolean, CheckConstraint, DateTime, Float, Index, Integer, String, JSON
from sqlalchemy.orm import Mapped, mapped_column

from app.database.base import Base


class ThreatAnalysis(Base):
    __tablename__ = "threat_analyses"
    __table_args__ = (
        CheckConstraint("score BETWEEN 0 AND 100", name="ck_threat_score"),
        CheckConstraint("failed_attempts >= 0", name="ck_threat_attempts"),
        Index("ix_threat_detected_id", "detected_at", "id"),
    )

    # ============================================================
    # IDENTIFICATION
    # ============================================================

    id: Mapped[int] = mapped_column(
        Integer,
        primary_key=True,
        autoincrement=True,
    )

    # Original timestamp of the security event
    timestamp: Mapped[datetime] = mapped_column(
        DateTime,
        default=datetime.utcnow,
        nullable=False,
    )

    # Actual time Sentinel processed/detected the threat
    detected_at: Mapped[datetime | None] = mapped_column(
        DateTime,
        default=datetime.utcnow,
        nullable=False,
    )

    # ============================================================
    # ORIGINAL SECURITY EVENT
    # ============================================================

    source_ip: Mapped[str] = mapped_column(
        String(45),
        nullable=False,
        index=True,
    )

    destination_ip: Mapped[str] = mapped_column(
        String(45),
        nullable=True,
    )

    username: Mapped[str] = mapped_column(
        String(255),
        nullable=True,
    )

    event: Mapped[str] = mapped_column(
        String(255),
        nullable=True,
    )

    failed_attempts: Mapped[int] = mapped_column(
        Integer,
        nullable=True,
    )

    country: Mapped[str] = mapped_column(
        String(100),
        nullable=True,
    )

    device: Mapped[str] = mapped_column(
        String(255),
        nullable=True,
    )

    # ============================================================
    # FINAL THREAT ANALYSIS
    # ============================================================

    score: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
    )

    severity: Mapped[str] = mapped_column(
        String(50),
        nullable=False,
    )

    attack: Mapped[str] = mapped_column(
        String(100),
        nullable=False,
    )

    confidence: Mapped[float] = mapped_column(
        Float,
        nullable=False,
    )

    recommendation: Mapped[str] = mapped_column(
        String(500),
        nullable=False,
    )

    # ============================================================
    # RISK FUSION / SCORE EXPLANATION
    # ============================================================

    score_breakdown: Mapped[dict] = mapped_column(
        JSON,
        nullable=True,
    )

    # ============================================================
    # IOC INTELLIGENCE
    # ============================================================

    malicious_ip: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=False,
    )

    abuse_score: Mapped[int] = mapped_column(
        Integer,
        nullable=True,
    )

    ioc_country: Mapped[str] = mapped_column(
        String(100),
        nullable=True,
    )

    isp: Mapped[str] = mapped_column(
        String(255),
        nullable=True,
    )

    intelligence_source: Mapped[str] = mapped_column(
        String(100),
        nullable=True,
    )

    # ============================================================
    # MACHINE LEARNING ANALYSIS
    # ============================================================

    ml_prediction: Mapped[str] = mapped_column(
        String(50),
        nullable=True,
    )

    ml_attack_probability: Mapped[float] = mapped_column(
        Float,
        nullable=True,
    )

    ml_confidence: Mapped[float] = mapped_column(
        Float,
        nullable=True,
    )

    ml_model_version: Mapped[str] = mapped_column(
        String(50),
        nullable=True,
    )

    ml_result_source: Mapped[str] = mapped_column(
        String(100),
        nullable=True,
    )
