"""
Sentinel AI - Risk Fusion Test Suite

Purpose:
--------
Test how RiskAgent combines:

1. Deterministic threat score
2. IOC intelligence
3. ML prediction
4. ML attack probability
5. ML confidence

We test both agreement and disagreement between
different security signals.

IMPORTANT:
-----------
This file is intended to be executed from:

    backend/

using:

    python app/agents/test_risk_agent.py
"""

# ============================================================
# PROJECT ROOT SETUP
# ============================================================

import sys
from pathlib import Path


# ------------------------------------------------------------
# This file is located at:
#
# backend/app/agents/test_risk_agent.py
#
# Three parents up gives:
#
# backend/
#
# We add backend/ to Python's import path so that:
#
#     from app.agents.risk_agent import RiskAgent
#
# works correctly.
# ------------------------------------------------------------

PROJECT_ROOT = (
    Path(__file__)
    .resolve()
    .parent
    .parent
    .parent
)


if str(PROJECT_ROOT) not in sys.path:

    sys.path.insert(
        0,
        str(PROJECT_ROOT)
    )


# ============================================================
# IMPORT RISK AGENT
# ============================================================

from app.agents.risk_agent import RiskAgent


# ============================================================
# TEST HELPER
# ============================================================

def run_test(
    name,
    score,
    malicious_ip,
    abuse_score,
    ml_prediction,
    ml_attack_probability,
    ml_confidence,
):
    """
    Run one Risk Agent scenario.

    The function receives all available security evidence,
    sends it to RiskAgent, and prints the resulting severity.
    """

    print(
        "\n" + "=" * 70
    )

    print(
        f"TEST: {name}"
    )

    print(
        "=" * 70
    )

    # --------------------------------------------------------
    # Display deterministic threat evidence.
    # --------------------------------------------------------

    print(
        f"\nThreat score          : {score}"
    )

    # --------------------------------------------------------
    # Display IOC evidence.
    # --------------------------------------------------------

    print(
        f"Malicious IP          : {malicious_ip}"
    )

    print(
        f"IOC abuse score       : {abuse_score}"
    )

    # --------------------------------------------------------
    # Display ML evidence.
    # --------------------------------------------------------

    print(
        f"ML prediction         : {ml_prediction}"
    )

    print(
        f"ML attack probability : "
        f"{ml_attack_probability}"
    )

    print(
        f"ML confidence         : "
        f"{ml_confidence}"
    )

    # ========================================================
    # RUN RISK AGENT
    # ========================================================

    severity = RiskAgent.classify(

        # Existing deterministic threat score.
        score=score,

        # IOC information.
        malicious_ip=malicious_ip,

        abuse_score=abuse_score,

        # ML information.
        ml_prediction=ml_prediction,

        ml_attack_probability=(
            ml_attack_probability
        ),

        ml_confidence=(
            ml_confidence
        ),
    )

    # ========================================================
    # DISPLAY RESULT
    # ========================================================

    print(
        f"\nFINAL SEVERITY: {severity}"
    )

    return severity


# ============================================================
# START TEST SUITE
# ============================================================

print("=" * 70)

print(
    "SENTINEL AI - RISK FUSION TEST SUITE"
)

print("=" * 70)


# ============================================================
# TEST 1
# ============================================================
#
# Strong deterministic evidence
# +
# Malicious IOC
# +
# High-confidence ML attack
#
# All signals agree.
#
# Expected:
#
# CRITICAL
#
# ============================================================

severity_1 = run_test(

    name=(
        "Strong Threat + "
        "Malicious IOC + "
        "ML ATTACK"
    ),

    score=100,

    malicious_ip=True,

    abuse_score=100,

    ml_prediction="ATTACK",

    ml_attack_probability=0.98,

    ml_confidence=0.98,
)


# ============================================================
# TEST 2
# ============================================================
#
# Weak deterministic evidence
# +
# Clean IOC
# +
# Moderate ML attack probability
#
# ML should provide evidence, but should NOT automatically
# make the event critical.
#
# ============================================================

severity_2 = run_test(

    name=(
        "Weak Threat + "
        "Clean IOC + "
        "ML ATTACK"
    ),

    score=10,

    malicious_ip=False,

    abuse_score=0,

    ml_prediction="ATTACK",

    ml_attack_probability=0.65,

    ml_confidence=0.65,
)


# ============================================================
# TEST 3
# ============================================================
#
# Strong deterministic evidence
# +
# Malicious IOC
# +
# ML says BENIGN
#
# The ML result should NOT erase independent security
# evidence.
#
# ============================================================

severity_3 = run_test(

    name=(
        "Strong Threat + "
        "Malicious IOC + "
        "ML BENIGN"
    ),

    score=100,

    malicious_ip=True,

    abuse_score=100,

    ml_prediction="BENIGN",

    ml_attack_probability=0.05,

    ml_confidence=0.95,
)


# ============================================================
# TEST 4
# ============================================================
#
# Weak deterministic evidence
# +
# Clean IOC
# +
# ML says BENIGN
#
# Expected:
#
# LOW
#
# ============================================================

severity_4 = run_test(

    name=(
        "Weak Threat + "
        "Clean IOC + "
        "ML BENIGN"
    ),

    score=10,

    malicious_ip=False,

    abuse_score=0,

    ml_prediction="BENIGN",

    ml_attack_probability=0.02,

    ml_confidence=0.98,
)


# ============================================================
# SUMMARY
# ============================================================

print(
    "\n" + "=" * 70
)

print(
    "RISK FUSION TEST SUMMARY"
)

print(
    "=" * 70
)


print(
    f"\nTest 1 severity: {severity_1}"
)

print(
    f"Test 2 severity: {severity_2}"
)

print(
    f"Test 3 severity: {severity_3}"
)

print(
    f"Test 4 severity: {severity_4}"
)


# ============================================================
# COMPLETE
# ============================================================

print(
    "\n" + "=" * 70
)

print(
    "RISK FUSION TEST COMPLETE"
)

print(
    "=" * 70
)