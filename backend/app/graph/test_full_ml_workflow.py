"""
Sentinel AI - Full ML Workflow Test

Purpose:
--------
Test the complete LangGraph workflow after integrating
the ML Detection node.

Workflow:

    Supervisor
        ↓
    Threat
        ↓
    IOC
        ↓
    ML Detection
        ↓
    Risk
        ↓
    Recommendation
        ↓
       END

This test provides:

1. A valid ThreatLog for the existing Sentinel nodes.
2. A real network-flow record for the ML detector.

The ML model is NOT trained here.
We are testing inference and LangGraph integration.
"""

# ============================================================
# PROJECT ROOT SETUP
# ============================================================

import sys
from pathlib import Path


# ------------------------------------------------------------
# This file is:
#
# backend/app/graph/test_full_ml_workflow.py
#
# Three parents up gives us:
#
# backend/
#
# We add backend/ to sys.path so Python can import:
#
#     app
#     ml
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
# IMPORTS
# ============================================================

import pandas as pd

from app.graph.workflow import graph

from app.schemas.threat import ThreatLog


# ============================================================
# DATASET PATH
# ============================================================

DATASET_PATH = (
    PROJECT_ROOT.parent
    / "datasets"
    / "ml"
    / "processed"
    / "sentinel_network_traffic.csv"
)


# ============================================================
# START TEST
# ============================================================

print("=" * 70)

print(
    "SENTINEL AI - FULL ML WORKFLOW TEST"
)

print("=" * 70)


# ============================================================
# VERIFY DATASET
# ============================================================

print(
    "\nChecking dataset..."
)


if not DATASET_PATH.exists():

    raise FileNotFoundError(
        f"\nDataset not found:\n{DATASET_PATH}"
    )


# ============================================================
# FIND ATTACK RECORD
# ============================================================

print(
    "\nFinding an attack network-flow record..."
)


# ------------------------------------------------------------
# Read only the target column first.
#
# This avoids loading all 80 columns just to find an attack.
# ------------------------------------------------------------

labels = pd.read_csv(
    DATASET_PATH,
    usecols=["is_attack"]
)


# ------------------------------------------------------------
# Find all ATTACK record indexes.
# ------------------------------------------------------------

attack_indices = labels[
    labels["is_attack"] == 1
].index


if len(attack_indices) == 0:

    raise ValueError(
        "No ATTACK records found in dataset."
    )


# ------------------------------------------------------------
# Select the first attack record.
# ------------------------------------------------------------

attack_index = attack_indices[0]


print(
    f"Attack sample index: "
    f"{attack_index}"
)


# ============================================================
# LOAD ATTACK RECORD
# ============================================================

print(
    "\nLoading attack network-flow record..."
)


# ------------------------------------------------------------
# Load the processed dataset.
#
# We need all network-flow columns because the ML detector
# expects the trained feature set.
# ------------------------------------------------------------

df = pd.read_csv(
    DATASET_PATH
)


attack_record = df.iloc[
    attack_index
]


print(
    "Attack record loaded."
)


# ============================================================
# DISPLAY ORIGINAL ATTACK TYPE
# ============================================================

print(
    f"\nOriginal dataset label: "
    f"{attack_record['Label']}"
)


# ============================================================
# PREPARE NETWORK FLOW
# ============================================================

# ------------------------------------------------------------
# Remove target/leakage columns.
#
# The ML model must NEVER receive:
#
#     Label
#     is_attack
#
# because these contain the answer.
# ------------------------------------------------------------

network_flow = (
    attack_record
    .drop(
        labels=[
            "Label",
            "is_attack"
        ],
        errors="ignore"
    )
    .to_dict()
)


print(
    f"Network-flow fields available: "
    f"{len(network_flow)}"
)


# ============================================================
# CREATE VALID APPLICATION SECURITY LOG
# ============================================================
#
# IMPORTANT:
#
# ThreatLog requires all of these fields:
#
#     timestamp
#     source_ip
#     destination_ip
#     event
#     failed_attempts
#     device
#     username
#     country
#
# The previous version was missing:
#
#     username
#     country
#
# which caused the Pydantic validation error.
#
# ============================================================

print(
    "\nCreating application security log..."
)


security_log = ThreatLog(

    # --------------------------------------------------------
    # Timestamp of the security event.
    # --------------------------------------------------------

    timestamp=(
        "2026-08-19T19:20:00"
    ),

    # --------------------------------------------------------
    # Source IP generating the suspicious activity.
    # --------------------------------------------------------

    source_ip=(
        "185.220.101.1"
    ),

    # --------------------------------------------------------
    # Destination server.
    # --------------------------------------------------------

    destination_ip=(
        "10.0.0.10"
    ),

    # --------------------------------------------------------
    # Security event description.
    # --------------------------------------------------------

    event=(
        "Multiple failed login attempts"
    ),

    # --------------------------------------------------------
    # Number of failed authentication attempts.
    # --------------------------------------------------------

    failed_attempts=10,

    # --------------------------------------------------------
    # Device involved in the event.
    # --------------------------------------------------------

    device="server",

    # --------------------------------------------------------
    # Account involved in the authentication attempts.
    # --------------------------------------------------------

    username="admin",

    # --------------------------------------------------------
    # Country associated with the source.
    #
    # Unknown is deliberately used because our current
    # ThreatEngine treats an unknown country as suspicious.
    # --------------------------------------------------------

    country="Unknown",
)


print(
    "Security log created successfully."
)


# ============================================================
# CREATE INITIAL GRAPH STATE
# ============================================================
#
# GraphState is the shared memory passed between LangGraph
# nodes.
#
# We provide two independent pieces of information:
#
#     log
#         → Threat / IOC components
#
#     network_flow
#         → ML Detection component
#
# ============================================================

state = {

    # --------------------------------------------------------
    # Existing Sentinel security event.
    # --------------------------------------------------------

    "log": security_log,

    # --------------------------------------------------------
    # Real network-flow record.
    # --------------------------------------------------------

    "network_flow": network_flow,
}


# ============================================================
# RUN COMPLETE LANGGRAPH
# ============================================================

print(
    "\n" + "=" * 70
)

print(
    "RUNNING COMPLETE SENTINEL WORKFLOW"
)

print(
    "=" * 70
)


result = graph.invoke(
    state
)


# ============================================================
# DISPLAY ML RESULTS
# ============================================================

print(
    "\n" + "=" * 70
)

print(
    "ML RESULTS"
)

print(
    "=" * 70
)


print(
    f"\nML prediction          : "
    f"{result.get('ml_prediction')}"
)


print(
    f"ML attack probability : "
    f"{result.get('ml_attack_probability')}"
)


print(
    f"ML confidence         : "
    f"{result.get('ml_confidence')}"
)


print(
    f"ML model version      : "
    f"{result.get('ml_model_version')}"
)


# ============================================================
# DISPLAY SENTINEL RESULTS
# ============================================================

print(
    "\n" + "=" * 70
)

print(
    "SENTINEL SECURITY RESULTS"
)

print(
    "=" * 70
)


print(
    f"\nThreat score          : "
    f"{result.get('score')}"
)


print(
    f"Score breakdown       : "
    f"{result.get('score_breakdown')}"
)


print(
    f"Malicious IP          : "
    f"{result.get('malicious_ip')}"
)


print(
    f"IOC abuse score       : "
    f"{result.get('abuse_score')}"
)


print(
    f"Intelligence source   : "
    f"{result.get('intelligence_source')}"
)


print(
    f"Severity              : "
    f"{result.get('severity')}"
)


print(
    f"Attack                : "
    f"{result.get('attack')}"
)


print(
    f"Recommendation        : "
    f"{result.get('recommendation')}"
)


# ============================================================
# VALIDATE ML INTEGRATION
# ============================================================

print(
    "\n" + "=" * 70
)

print(
    "ML INTEGRATION VALIDATION"
)

print(
    "=" * 70
)


# ------------------------------------------------------------
# We selected a real ATTACK record.
#
# Therefore we expect the ML model to classify it as ATTACK.
# ------------------------------------------------------------

ml_passed = (
    result.get(
        "ml_prediction"
    )
    == "ATTACK"
)


if ml_passed:

    print(
        "\nML prediction: PASSED"
    )

else:

    print(
        "\nML prediction: FAILED"
    )


# ------------------------------------------------------------
# Verify that the attack probability reached GraphState.
# ------------------------------------------------------------

probability_exists = (
    result.get(
        "ml_attack_probability"
    ) is not None
)


if probability_exists:

    print(
        "ML probability stored in GraphState: PASSED"
    )

else:

    print(
        "ML probability stored in GraphState: FAILED"
    )


# ------------------------------------------------------------
# Verify that the model version reached GraphState.
# ------------------------------------------------------------

version_exists = (
    result.get(
        "ml_model_version"
    ) is not None
)


if version_exists:

    print(
        "ML model version stored in GraphState: PASSED"
    )

else:

    print(
        "ML model version stored in GraphState: FAILED"
    )


# ============================================================
# FINAL RESULT
# ============================================================

print(
    "\n" + "=" * 70
)

print(
    "FINAL TEST RESULT"
)

print(
    "=" * 70
)


if (
    ml_passed
    and probability_exists
    and version_exists
):

    print(
        "\nFULL ML WORKFLOW TEST: PASSED"
    )

    print(
        "\nThe ML result successfully travelled through "
        "the Sentinel LangGraph and was stored in GraphState."
    )

else:

    print(
        "\nFULL ML WORKFLOW TEST: FAILED"
    )

    print(
        "\nCheck the logs above to identify the failing stage."
    )


print(
    "\n" + "=" * 70
)

print(
    "TEST COMPLETE"
)

print(
    "=" * 70
)