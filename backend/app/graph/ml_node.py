"""
Sentinel AI - ML Detection Node

Purpose:
--------
This LangGraph node connects Sentinel's ML detector
to the security-analysis workflow.

Responsibilities:
    1. Receive the current GraphState.
    2. Extract network-flow information.
    3. Call the trained ML detector.
    4. Store ML results in GraphState.

IMPORTANT:
-----------
The ML model does NOT determine the final severity.

It provides additional evidence to the Risk Agent.

Architecture:

    GraphState
        ↓
    ML Detection Node
        ↓
    Random Forest
        ↓
    ML prediction
        ↓
    GraphState
"""

# ============================================================
# IMPORTS
# ============================================================

from app.graph.state import GraphState

from ml.detector import ml_detector

from app.utils.logger import logger


# ============================================================
# ML NODE
# ============================================================

def ml_detection_node(state: GraphState) -> GraphState:
    """
    Run ML-based network attack detection.

    The ML result is stored inside GraphState so that
    downstream nodes can use it.
    """

    logger.info(
        "ML NODE | Starting ML threat detection"
    )

    # --------------------------------------------------------
    # Get the network-flow data from GraphState.
    # --------------------------------------------------------
    #
    # IMPORTANT:
    #
    # Our existing application security log does NOT contain
    # all 70 CIC-IDS network-flow features.
    #
    # Therefore this node expects a separate field called:
    #
    #     network_flow
    #
    # to be present when ML analysis is requested.
    #
    # We deliberately do NOT invent missing network features.
    #
    # --------------------------------------------------------

    network_flow = state.get(
        "network_flow"
    )

    # --------------------------------------------------------
    # If network-flow information isn't available, don't run
    # the ML model.
    # --------------------------------------------------------

    if not network_flow:

        logger.info(
            "ML NODE | No network-flow data available | "
            "Skipping ML detection"
        )

        state["ml_prediction"] = None

        state["ml_attack_probability"] = 0.0

        state["ml_confidence"] = 0.0

        state["ml_model_version"] = None

        return state

    # --------------------------------------------------------
    # Run the trained Random Forest.
    # --------------------------------------------------------

    result = ml_detector.predict(
        network_flow
    )

    # --------------------------------------------------------
    # Store ML prediction.
    # --------------------------------------------------------

    state["ml_prediction"] = (
        result["prediction"]
    )

    # --------------------------------------------------------
    # Store probability that traffic is an attack.
    # --------------------------------------------------------

    state["ml_attack_probability"] = (
        result["attack_probability"]
    )

    # --------------------------------------------------------
    # Store confidence.
    # --------------------------------------------------------

    state["ml_confidence"] = (
        result["confidence"]
    )

    # --------------------------------------------------------
    # Store model version.
    #
    # This becomes important later when we have multiple
    # deployed model versions.
    # --------------------------------------------------------

    state["ml_model_version"] = (
        result["model_version"]
    )

    # --------------------------------------------------------
    # Logging
    # --------------------------------------------------------

    logger.info(
        f"ML NODE | Prediction="
        f"{state['ml_prediction']}"
    )

    logger.info(
        f"ML NODE | Attack probability="
        f"{state['ml_attack_probability']}"
    )

    logger.info(
        f"ML NODE | Confidence="
        f"{state['ml_confidence']}"
    )

    logger.info(
        f"ML NODE | Model version="
        f"{state['ml_model_version']}"
    )

    return state