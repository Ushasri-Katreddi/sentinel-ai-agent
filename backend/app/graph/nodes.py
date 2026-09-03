"""
Sentinel AI - LangGraph Nodes

Purpose
-------
Individual nodes used by the Sentinel security analysis workflow.

Workflow
--------
Supervisor
    ↓
Threat Analysis
    ↓
IOC Intelligence
    ↓
ML Detection + Cache
    ↓
Risk Fusion
    ↓
Recommendation
    ↓
LLM Explanation
    ↓
Security Notification


Architecture Principle
----------------------
The LLM does NOT determine whether something is malicious.

Security decisions are produced from:

    Rule-based threat analysis
            +
    IOC intelligence
            +
    ML detection
            ↓
        Risk Agent

The ML model is a binary network-flow classifier:

    ATTACK
    BENIGN

The LLM only explains HIGH/CRITICAL results.
"""

# ============================================================
# AGENT IMPORTS
# ============================================================

from app.agents.threat_agent import ThreatAgent
from app.agents.risk_agent import RiskAgent
from app.agents.recommendation_agent import RecommendationAgent
from app.agents.supervisor import SupervisorAgent


# ============================================================
# ENGINE IMPORTS
# ============================================================

from app.engines.threat_engine import ThreatEngine


# ============================================================
# TOOL IMPORTS
# ============================================================

from app.tools.ioc_lookup import IOCLookup


# ============================================================
# SERVICE IMPORTS
# ============================================================

from app.services.llm_service import LLMService
from app.services.notification_service import NotificationService


# ============================================================
# CACHE
# ============================================================

from app.cache.ml_cache import MLCache


# ============================================================
# ML
# ============================================================

from ml.detector import ml_detector


# ============================================================
# ZEEK FEATURE EXTRACTION
# ============================================================

from app.ingestion.zeek_flow_features import ZeekFlowFeatureExtractor


# ============================================================
# LOGGER
# ============================================================

from app.utils.logger import logger


# ============================================================
# SUPERVISOR NODE
# ============================================================

def supervisor_node(state):
    """
    Initialize and control the Sentinel security workflow.
    """

    logger.info(
        "SUPERVISOR NODE | Starting Sentinel workflow"
    )

    state = SupervisorAgent.start(state)

    logger.info(
        f"SUPERVISOR NODE | "
        f"Workflow decision={state.get('next_step')}"
    )

    return state


# ============================================================
# THREAT NODE
# ============================================================

def threat_node(state):
    """
    Perform deterministic threat analysis.
    """

    logger.info(
        "THREAT NODE | Starting threat analysis"
    )

    log = state["log"]

    # --------------------------------------------------------
    # Base deterministic score
    # --------------------------------------------------------

    score = ThreatAgent.analyze(log)

    # --------------------------------------------------------
    # Explainable score breakdown
    # --------------------------------------------------------

    breakdown = ThreatEngine.calculate_score_breakdown(log)

    # --------------------------------------------------------
    # Store results
    # --------------------------------------------------------

    state["score"] = score
    state["score_breakdown"] = breakdown

    logger.info(
        f"THREAT NODE | Threat score calculated={score}"
    )

    logger.info(
        f"THREAT NODE | Score breakdown={breakdown}"
    )

    return state


# ============================================================
# IOC NODE
# ============================================================

def ioc_node(state):
    """
    Perform IP reputation / IOC intelligence lookup.

    Lookup order:

        Local IOC dataset
                ↓
        AbuseIPDB fallback
    """

    ip = state["log"].source_ip

    logger.info(
        f"IOC NODE | Checking IP reputation | IP={ip}"
    )

    # --------------------------------------------------------
    # IOC LOOKUP
    # --------------------------------------------------------

    result = IOCLookup.lookup(ip)

    # --------------------------------------------------------
    # STORE IOC INFORMATION
    # --------------------------------------------------------

    state["malicious_ip"] = result["is_malicious"]
    state["abuse_score"] = result["abuse_score"]
    state["country"] = result["country"]
    state["isp"] = result["isp"]
    state["intelligence_source"] = (
        result["intelligence_source"]
    )

    # --------------------------------------------------------
    # LOG IOC RESULT
    # --------------------------------------------------------

    logger.info(
        f"IOC NODE | "
        f"Intelligence source used="
        f"{result['intelligence_source']} | "
        f"IP={ip} | "
        f"malicious={result['is_malicious']} | "
        f"abuse_score={result['abuse_score']}"
    )

    # --------------------------------------------------------
    # IOC CONTRIBUTION
    # --------------------------------------------------------

    if result["is_malicious"]:

        state["score"] += 40

        state["score_breakdown"][
            "ioc_reputation"
        ] = 40

        logger.warning(
            f"IOC NODE | "
            f"MALICIOUS IP DETECTED | "
            f"IP={ip} | "
            f"Source={result['intelligence_source']} | "
            f"Score increased by 40 | "
            f"New score={state['score']}"
        )

    else:

        state["score_breakdown"][
            "ioc_reputation"
        ] = 0

        logger.info(
            f"IOC NODE | "
            f"IP not malicious | "
            f"IP={ip} | "
            f"Source={result['intelligence_source']}"
        )

    # --------------------------------------------------------
    # FINAL IOC LOG
    # --------------------------------------------------------

    logger.info(
        f"IOC NODE | "
        f"Final IOC analysis | "
        f"IP={ip} | "
        f"Source={result['intelligence_source']} | "
        f"malicious={result['is_malicious']} | "
        f"final_score={state['score']}"
    )

    logger.info(
        "IOC NODE | "
        f"Final score breakdown={state['score_breakdown']}"
    )

    return state


# ============================================================
# ML FEATURE PREPARATION
# ============================================================

def _prepare_ml_features(network_flow: dict) -> dict:
    """
    Prepare network-flow data for the ML detector.

    Supports:
    1. Raw Zeek connection records
    2. Already-extracted 70-feature ML vectors
    """

    if not network_flow:
        raise ValueError("network_flow is required for ML detection")

    expected_features = list(ml_detector.features)

    # ---------------------------------------------------------
    # CASE 1: Already-extracted 70-feature vector
    # ---------------------------------------------------------
    if all(feature in network_flow for feature in expected_features):

        logger.info(
            "ML FEATURES | Already-extracted feature vector detected | "
            "features=%s",
            len(expected_features),
        )

        return {
            feature: network_flow.get(feature, 0)
            for feature in expected_features
        }

    # ---------------------------------------------------------
    # CASE 2: Raw Zeek record
    # ---------------------------------------------------------
    logger.info(
        "ML FEATURES | Raw Zeek flow detected | "
        "running ZeekFlowFeatureExtractor"
    )

    features = ZeekFlowFeatureExtractor.extract(network_flow)

    if len(features) != len(expected_features):
        raise ValueError(
            f"ML feature contract violation: "
            f"expected {len(expected_features)} features, "
            f"got {len(features)}"
        )

    return features
def ml_detection_node(state):
    """
    Run Random Forest network-flow threat detection.

    Flow:

        Raw Zeek Flow
              ↓
        Feature Extraction
              ↓
          70 Features
              ↓
        Cache Lookup
           /      \
        HIT       MISS
         ↓          ↓
      Result     Random Forest
                    ↓
                 Result
                    ↓
                 Cache
                    ↓
              Graph State

    ML result:

        ATTACK
        BENIGN

    Result source:

        MODEL
        CACHE
        UNAVAILABLE
        ERROR
    """

    logger.info(
        "ML NODE | Starting ML threat detection"
    )

    # ========================================================
    # GET NETWORK FLOW
    # ========================================================

    network_flow = state.get("network_flow")

    if not network_flow:

        logger.warning(
            "ML NODE | No network flow available"
        )

        state["ml_prediction"] = None
        state["ml_attack_probability"] = 0.0
        state["ml_confidence"] = 0.0
        state["ml_model_version"] = None
        state["ml_result_source"] = "UNAVAILABLE"

        return state

    # ========================================================
    # CONVERT ZEEK FLOW → 70 FEATURES
    # ========================================================

    try:

        ml_features = _prepare_ml_features(
            network_flow
        )

    except Exception as exc:

        logger.exception(
            "ML NODE | Feature preparation failed"
        )

        state["ml_prediction"] = None
        state["ml_attack_probability"] = 0.0
        state["ml_confidence"] = 0.0
        state["ml_model_version"] = None
        state["ml_result_source"] = "ERROR"
        state["ml_error"] = str(exc)

        return state

    # ========================================================
    # CACHE
    # ========================================================

    logger.info(
        "ML NODE | Checking prediction cache"
    )

    cached_result = MLCache.get(
        ml_features
    )

    # ========================================================
    # CACHE HIT
    # ========================================================

    if cached_result is not None:

        logger.info(
            "ML NODE | "
            "CACHE HIT | "
            "Skipping ML model inference"
        )

        state["ml_prediction"] = (
            cached_result["prediction"]
        )

        state["ml_attack_probability"] = (
            cached_result["attack_probability"]
        )

        state["ml_confidence"] = (
            cached_result["confidence"]
        )

        state["ml_model_version"] = (
            cached_result["model_version"]
        )

        state["ml_result_source"] = "CACHE"

        logger.info(
            f"ML NODE | "
            f"Cached prediction="
            f"{state['ml_prediction']}"
        )

        return state

    # ========================================================
    # CACHE MISS
    # ========================================================

    logger.info(
        "ML NODE | "
        "CACHE MISS | "
        "Running Random Forest inference"
    )

    # ========================================================
    # RUN MODEL
    # ========================================================

    try:

        prediction_result = ml_detector.predict(
            ml_features
        )

    except Exception as exc:

        logger.exception(
            "ML NODE | ML inference failed"
        )

        state["ml_prediction"] = None
        state["ml_attack_probability"] = 0.0
        state["ml_confidence"] = 0.0
        state["ml_model_version"] = None
        state["ml_result_source"] = "ERROR"
        state["ml_error"] = str(exc)

        return state

    # ========================================================
    # EXTRACT RESULT
    # ========================================================

    prediction = prediction_result[
        "prediction"
    ]

    attack_probability = prediction_result[
        "attack_probability"
    ]

    confidence = prediction_result[
        "confidence"
    ]

    model_version = prediction_result[
        "model_version"
    ]

    # ========================================================
    # STORE ML RESULT
    # ========================================================

    state["ml_prediction"] = prediction

    state["ml_attack_probability"] = (
        attack_probability
    )

    state["ml_confidence"] = confidence

    state["ml_model_version"] = (
        model_version
    )

    state["ml_result_source"] = "MODEL"

    # ========================================================
    # CACHE RESULT
    # ========================================================

    MLCache.set(
        ml_features,
        {
            "prediction": prediction,
            "attack_probability": attack_probability,
            "confidence": confidence,
            "model_version": model_version,
        }
    )

    # ========================================================
    # LOG RESULT
    # ========================================================

    if prediction == "ATTACK":

        logger.warning(
            "ML NODE | "
            "!!! ATTACK DETECTED BY RANDOM FOREST !!! | "
            f"probability={attack_probability:.4f} | "
            f"confidence={confidence:.4f} | "
            f"model_version={model_version}"
        )

    else:

        logger.info(
            f"ML NODE | "
            f"Prediction={prediction} | "
            f"attack_probability="
            f"{attack_probability:.4f} | "
            f"confidence="
            f"{confidence:.4f}"
        )

    logger.info(
        f"ML NODE | "
        f"Result source=MODEL | "
        f"Model version={model_version}"
    )

    return state


# ============================================================
# RISK NODE
# ============================================================

def risk_node(state):
    """
    Combine:

        Rule-based evidence
        +
        IOC intelligence
        +
        ML evidence

    into the final Sentinel risk decision.
    """

    logger.info(
        "RISK NODE | "
        f"Starting risk fusion | "
        f"base_score={state['score']}"
    )

    ml_prediction = state.get(
        "ml_prediction"
    )

    ml_attack_probability = state.get(
        "ml_attack_probability",
        0.0
    )

    ml_confidence = state.get(
        "ml_confidence",
        0.0
    )

    malicious_ip = state.get(
        "malicious_ip",
        False
    )

    abuse_score = state.get(
        "abuse_score",
        0
    )

    # ========================================================
    # RUN RISK AGENT
    # ========================================================

    severity = RiskAgent.classify(

        score=state["score"],

        malicious_ip=malicious_ip,

        abuse_score=abuse_score,

        ml_prediction=ml_prediction,

        ml_attack_probability=(
            ml_attack_probability
        ),

        ml_confidence=(
            ml_confidence
        ),
    )

    # ========================================================
    # RECORD ML CONTRIBUTION
    # ========================================================

    if (
        ml_prediction == "ATTACK"
        and ml_attack_probability >= 0.80
        and ml_confidence >= 0.80
    ):

        state["score_breakdown"][
            "ml_detection"
        ] = 30

        logger.warning(
            "RISK NODE | "
            "High-confidence ML ATTACK contribution=30"
        )

    elif (
        ml_prediction == "ATTACK"
        and ml_attack_probability >= 0.60
    ):

        state["score_breakdown"][
            "ml_detection"
        ] = 15

        logger.warning(
            "RISK NODE | "
            "Moderate ML ATTACK contribution=15"
        )

    else:

        state["score_breakdown"][
            "ml_detection"
        ] = 0

    # ========================================================
    # IMPORTANT
    #
    # RiskAgent.classify() already calculates the final
    # severity using the ML contribution.
    #
    # We also expose the contribution in the breakdown.
    # ========================================================

    # Recalculate the visible final score so the analyst
    # view reflects the actual evidence fusion.

    ml_contribution = state[
        "score_breakdown"
    ].get(
        "ml_detection",
        0
    )

    # Base score already contains IOC contribution.
    #
    # Add only the ML contribution here.

    state["score"] = (
        state["score"] + ml_contribution
    )

    # --------------------------------------------------------
    # Prevent double-counting when RiskAgent already received
    # the original score.
    # --------------------------------------------------------

    state["severity"] = severity

    logger.info(
        f"RISK NODE | "
        f"Final score={state['score']} | "
        f"Severity={severity}"
    )

    logger.info(
        "RISK NODE | "
        f"Score breakdown={state['score_breakdown']}"
    )

    return state


# ============================================================
# RECOMMENDATION NODE
# ============================================================

def recommendation_node(state):
    """
    Generate the final security recommendation.

    LOW / MEDIUM
        ↓
    Deterministic recommendation

    HIGH / CRITICAL
        ↓
    LLM explanation
        ↓
    Security notification
    """

    severity = state["severity"]

    logger.info(
        f"RECOMMENDATION NODE | "
        f"Generating recommendation | "
        f"severity={severity}"
    )

    # ========================================================
    # DETERMINISTIC RECOMMENDATION
    # ========================================================

    recommendation = (
        RecommendationAgent.recommend(
            severity
        )
    )

    state["recommendation"] = recommendation

    # ========================================================
    # ML ATTACK / BENIGN RESULT
    # ========================================================

    ml_prediction = state.get(
        "ml_prediction"
    )

    ml_attack_probability = state.get(
        "ml_attack_probability",
        0.0
    )

    ml_confidence = state.get(
        "ml_confidence",
        0.0
    )

    # ========================================================
    # ML IS BINARY
    # ========================================================

    if ml_prediction == "ATTACK":

        state["attack"] = "ATTACK"

        state["confidence"] = (
            ml_confidence
        )

        logger.warning(
            "RECOMMENDATION NODE | "
            "!!! RANDOM FOREST CLASSIFIED FLOW AS ATTACK !!! | "
            f"probability="
            f"{ml_attack_probability:.4f} | "
            f"confidence="
            f"{ml_confidence:.4f}"
        )

    elif ml_prediction == "BENIGN":

        state["attack"] = "BENIGN"

        state["confidence"] = (
            ml_confidence
        )

        logger.info(
            "RECOMMENDATION NODE | "
            "Random Forest classified flow as BENIGN | "
            f"probability="
            f"{ml_attack_probability:.4f} | "
            f"confidence="
            f"{ml_confidence:.4f}"
        )

    else:

        state["attack"] = "UNKNOWN"

        state["confidence"] = 0.0

        logger.warning(
            "RECOMMENDATION NODE | "
            "ML result unavailable"
        )

    # ========================================================
    # LOW / MEDIUM
    # ========================================================

    if severity not in (
        "HIGH",
        "CRITICAL",
    ):

        logger.info(
            f"RECOMMENDATION NODE | "
            f"{severity} severity | "
            f"Skipping LLM explanation"
        )

        state["llm_explanation"] = (
            "LLM explanation not required "
            "for this severity level."
        )

        return _send_security_notification(
            state
        )

    # ========================================================
    # HIGH / CRITICAL
    # ========================================================

    logger.warning(
        "RECOMMENDATION NODE | "
        f"{severity} severity detected | "
        "Generating LLM security explanation"
    )

    ip = state["log"].source_ip

    llm_service = LLMService()

    # ========================================================
    # LLM EXPLANATION
    # ========================================================

    llm_explanation = (
        llm_service.generate_security_explanation(

            ip=ip,

            score=state["score"],

            severity=state["severity"],

            attack=state["attack"],

            confidence=state["confidence"],

            recommendation=state["recommendation"],

            malicious_ip=state["malicious_ip"],

            abuse_score=state["abuse_score"],

            country=state["country"],

            isp=state["isp"],

            intelligence_source=(
                state["intelligence_source"]
            ),
        )
    )

    state["llm_explanation"] = (
        llm_explanation
    )

    logger.info(
        "RECOMMENDATION NODE | "
        "LLM explanation generated successfully"
    )

    # ========================================================
    # SEND SECURITY ALERT
    # ========================================================

    return _send_security_notification(
        state
    )


# ============================================================
# SECURITY NOTIFICATION
# ============================================================

def _send_security_notification(state):
    """
    Send the final security alert email.
    """

    ip = state["log"].source_ip

    notification_service = (
        NotificationService()
    )

    notification_result = (
        notification_service.send_alert(

            ip=ip,

            malicious_ip=state[
                "malicious_ip"
            ],

            abuse_score=state[
                "abuse_score"
            ],

            country=state[
                "country"
            ],

            isp=state[
                "isp"
            ],

            intelligence_source=state[
                "intelligence_source"
            ],

            score=state[
                "score"
            ],

            severity=state[
                "severity"
            ],

            attack=state[
                "attack"
            ],

            confidence=state[
                "confidence"
            ],

            recommendation=state[
                "recommendation"
            ],

            llm_explanation=state[
                "llm_explanation"
            ],
        )
    )

    logger.info(
        "RECOMMENDATION NODE | "
        f"Security alert sent | "
        f"message_id="
        f"{notification_result.get('messageId')}"
    )

    return state