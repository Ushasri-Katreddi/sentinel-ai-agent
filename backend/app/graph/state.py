"""
Sentinel AI - Graph State

GraphState is the shared memory passed between
LangGraph nodes.

Every node can read information from this state
and add its own results.
"""

from typing import TypedDict


class GraphState(TypedDict, total=False):

    # ========================================================
    # ORIGINAL SECURITY LOG
    # ========================================================

    log: object


    # ========================================================
    # NETWORK FLOW
    # ========================================================

    network_flow: dict


    # ========================================================
    # SUPERVISOR
    # ========================================================

    workflow_decision: str
    next_step: str


    # ========================================================
    # THREAT SCORING
    # ========================================================

    score: int

    score_breakdown: dict


    # ========================================================
    # IOC INTELLIGENCE
    # ========================================================

    malicious_ip: bool

    abuse_score: int

    country: str

    isp: str

    intelligence_source: str


    # ========================================================
    # ML DETECTION
    # ========================================================

    ml_prediction: str | None

    ml_attack_probability: float

    ml_confidence: float

    ml_model_version: str | None

    # MODEL or CACHE or ERROR or UNAVAILABLE
    ml_result_source: str

    # Error message when ML fails.
    ml_error: str | None


    # ========================================================
    # RISK CLASSIFICATION
    # ========================================================

    severity: str


    # ========================================================
    # ATTACK ANALYSIS
    # ========================================================

    attack: str

    confidence: float


    # ========================================================
    # RECOMMENDATION
    # ========================================================

    recommendation: str


    # ========================================================
    # LLM EXPLANATION
    # ========================================================

    llm_explanation: str

    # SUCCESS / ERROR / SKIPPED
    llm_status: str

    # Optional LLM error for observability/debugging.
    llm_error: str | None


    # ========================================================
    # NEXT STEP
    # ========================================================

    next_step: str