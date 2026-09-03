from datetime import datetime
from typing import Dict
from pydantic import BaseModel


class ThreatResponse(BaseModel):

    # ============================================================
    # FINAL THREAT DECISION
    # ============================================================

    score: int
    severity: str
    attack: str
    confidence: float
    recommendation: str

    # ============================================================
    # DETECTION TIMESTAMP
    # ============================================================

    # Actual time Sentinel processed/detected the threat
    detected_at: datetime

    # ============================================================
    # RISK FUSION / SCORE BREAKDOWN
    # ============================================================

    score_breakdown: Dict[str, int]

    # ============================================================
    # IOC INTELLIGENCE
    # ============================================================

    malicious_ip: bool
    abuse_score: int
    country: str
    isp: str
    intelligence_source: str

    # ============================================================
    # MACHINE LEARNING ANALYSIS
    # ============================================================

    ml_prediction: str | None = None

    ml_attack_probability: float = 0.0

    ml_confidence: float = 0.0

    ml_model_version: str | None = None

    ml_result_source: str = "UNAVAILABLE"