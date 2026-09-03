"""
Sentinel AI - ML Node Test

Purpose:
--------
Test the ML LangGraph node independently before
connecting it to the complete Sentinel workflow.
"""

# ============================================================
# PROJECT ROOT
# ============================================================

import sys
from pathlib import Path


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

from app.graph.ml_node import (
    ml_detection_node
)


# ============================================================
# DATASET
# ============================================================

DATASET_PATH = (
    PROJECT_ROOT.parent
    / "datasets"
    / "ml"
    / "processed"
    / "sentinel_network_traffic.csv"
)


# ============================================================
# LOAD ONE ATTACK RECORD
# ============================================================

print("=" * 70)
print("SENTINEL AI - ML NODE TEST")
print("=" * 70)


print(
    "\nLoading attack sample..."
)


# Read target column first.
labels = pd.read_csv(
    DATASET_PATH,
    usecols=["is_attack"]
)


# Find an attack row.
attack_index = labels[
    labels["is_attack"] == 1
].index[0]


# Load the actual row.
df = pd.read_csv(
    DATASET_PATH
)


attack_record = df.iloc[
    attack_index
]


print(
    f"Attack sample index: "
    f"{attack_index}"
)


print(
    f"Original attack label: "
    f"{attack_record['Label']}"
)


# ============================================================
# PREPARE NETWORK FLOW
# ============================================================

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


# ============================================================
# CREATE GRAPH STATE
# ============================================================

state = {

    # No application security log is required
    # for this isolated ML-node test.
    "log": None,

    # Actual network-flow features.
    "network_flow": network_flow,
}


# ============================================================
# RUN ML NODE
# ============================================================

print(
    "\nRunning ML node..."
)


result_state = ml_detection_node(
    state
)


# ============================================================
# DISPLAY RESULT
# ============================================================

print(
    "\n" + "=" * 70
)

print(
    "ML NODE RESULT"
)

print(
    "=" * 70
)


print(
    f"\nML prediction          : "
    f"{result_state['ml_prediction']}"
)


print(
    f"Attack probability    : "
    f"{result_state['ml_attack_probability']}"
)


print(
    f"ML confidence         : "
    f"{result_state['ml_confidence']}"
)


print(
    f"ML model version      : "
    f"{result_state['ml_model_version']}"
)


print(
    "\n" + "=" * 70
)


# ============================================================
# VALIDATION
# ============================================================

if result_state["ml_prediction"] == "ATTACK":

    print(
        "ML NODE TEST: PASSED"
    )

else:

    print(
        "ML NODE TEST: FAILED"
    )


print(
    "=" * 70
)