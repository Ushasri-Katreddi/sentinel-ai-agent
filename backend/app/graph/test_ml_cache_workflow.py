"""
Sentinel AI - End-to-End ML Cache Workflow Test

Purpose:
--------
Verify that the ML cache is correctly integrated with
the actual Sentinel ML detection node.

Test flow:

    FIRST REQUEST
        ↓
    Cache MISS
        ↓
    ML Model
        ↓
    Prediction
        ↓
    Store in Cache


    SECOND IDENTICAL REQUEST
        ↓
    Cache HIT
        ↓
    ML Model is skipped
        ↓
    Cached Prediction Returned
"""

# ============================================================
# IMPORTS
# ============================================================

import os
import sys

import pandas as pd


# ============================================================
# PROJECT PATH
# ============================================================

# ------------------------------------------------------------
# This allows the test to be executed using:
#
# python app/graph/test_ml_cache_workflow.py
#
# from the backend directory.
# ------------------------------------------------------------

BACKEND_DIR = os.path.abspath(
    os.path.join(
        os.path.dirname(__file__),
        "..",
        "..",
    )
)


if BACKEND_DIR not in sys.path:

    sys.path.insert(
        0,
        BACKEND_DIR,
    )


# ============================================================
# SENTINEL IMPORTS
# ============================================================

from app.cache.ml_cache import MLCache

from app.graph.nodes import (
    ml_detection_node,
)


# ============================================================
# DATASET CONFIGURATION
# ============================================================

DATASET_PATH = os.path.abspath(
    os.path.join(
        BACKEND_DIR,
        "..",
        "datasets",
        "ml",
        "processed",
        "sentinel_network_traffic.csv",
    )
)


# ============================================================
# HEADER
# ============================================================

print("=" * 70)

print(
    "SENTINEL AI - END-TO-END ML CACHE WORKFLOW TEST"
)

print("=" * 70)


# ============================================================
# LOAD DATASET
# ============================================================

print(
    "\nLoading dataset..."
)


df = pd.read_csv(
    DATASET_PATH,
    nrows=50000,
)


print(
    f"Loaded {len(df):,} records."
)


# ============================================================
# FIND ATTACK RECORD
# ============================================================

print(
    "\nFinding attack network-flow record..."
)


attack_indices = df.index[
    df["is_attack"] == 1
]


if len(attack_indices) == 0:

    raise ValueError(
        "No ATTACK record found in dataset."
    )


attack_index = attack_indices[0]


print(
    f"Attack sample index: {attack_index}"
)


# ============================================================
# LOAD ATTACK RECORD
# ============================================================

attack_record = df.loc[
    attack_index
].copy()


print(
    "Original dataset label:",
    attack_record.get(
        "Label",
        "UNKNOWN",
    )
)


# ============================================================
# CREATE NETWORK FLOW
# ============================================================

print(
    "\nPreparing network-flow data..."
)


# ------------------------------------------------------------
# The ML detector should never receive the dataset labels.
#
# Label:
#     Original CIC-IDS attack name.
#
# is_attack:
#     Our binary target.
#
# Both are removed before inference.
# ------------------------------------------------------------

network_flow = attack_record.drop(
    labels=[
        "Label",
        "is_attack",
    ],
    errors="ignore",
).to_dict()


print(
    f"Network-flow features: {len(network_flow)}"
)


print(
    "Network-flow record prepared."
)


# ============================================================
# CLEAR CACHE
# ============================================================

print(
    "\nClearing ML cache..."
)


MLCache.clear()


print(
    f"Initial cache size: {MLCache.size()}"
)


if MLCache.size() != 0:

    raise AssertionError(
        "Cache was not successfully cleared."
    )


# ============================================================
# FIRST REQUEST
# ============================================================

print("\n" + "=" * 70)

print(
    "WORKFLOW 1 - EXPECTED CACHE MISS"
)

print("=" * 70)


# ------------------------------------------------------------
# GraphState containing the network flow.
# ------------------------------------------------------------

state_1 = {

    "network_flow": network_flow,

}


print(
    "\nRunning ML detection node for the first time..."
)


result_1 = ml_detection_node(
    state_1
)


# ============================================================
# FIRST RESULT
# ============================================================

print(
    "\nFIRST RESULT"
)

print(
    "-" * 70
)


print(
    "Prediction          :",
    result_1.get(
        "ml_prediction"
    ),
)


print(
    "Attack probability :",
    result_1.get(
        "ml_attack_probability"
    ),
)


print(
    "Confidence         :",
    result_1.get(
        "ml_confidence"
    ),
)


print(
    "Model version      :",
    result_1.get(
        "ml_model_version"
    ),
)


print(
    "Result source      :",
    result_1.get(
        "ml_result_source"
    ),
)


# ============================================================
# VERIFY FIRST REQUEST
# ============================================================

if result_1.get(
    "ml_result_source"
) != "MODEL":

    raise AssertionError(
        "FIRST REQUEST FAILED: "
        "Expected result source to be MODEL."
    )


print(
    "\nFIRST REQUEST: PASSED"
)


print(
    "The ML model generated the prediction."
)


# ============================================================
# VERIFY CACHE AFTER FIRST REQUEST
# ============================================================

print(
    "\nCache size after first request:",
    MLCache.size()
)


if MLCache.size() != 1:

    raise AssertionError(
        "FIRST REQUEST FAILED: "
        "Prediction was not stored in cache."
    )


print(
    "Prediction successfully stored in cache."
)


# ============================================================
# SECOND IDENTICAL REQUEST
# ============================================================

print("\n" + "=" * 70)

print(
    "WORKFLOW 2 - EXPECTED CACHE HIT"
)

print("=" * 70)


# ------------------------------------------------------------
# IMPORTANT:
#
# We intentionally create a new state object.
#
# The network flow itself is identical.
#
# This simulates another request containing exactly
# the same network-flow information.
# ------------------------------------------------------------

state_2 = {

    "network_flow": network_flow,

}


print(
    "\nRunning ML detection node with "
    "the IDENTICAL network flow..."
)


result_2 = ml_detection_node(
    state_2
)


# ============================================================
# SECOND RESULT
# ============================================================

print(
    "\nSECOND RESULT"
)

print(
    "-" * 70
)


print(
    "Prediction          :",
    result_2.get(
        "ml_prediction"
    ),
)


print(
    "Attack probability :",
    result_2.get(
        "ml_attack_probability"
    ),
)


print(
    "Confidence         :",
    result_2.get(
        "ml_confidence"
    ),
)


print(
    "Model version      :",
    result_2.get(
        "ml_model_version"
    ),
)


print(
    "Result source      :",
    result_2.get(
        "ml_result_source"
    ),
)


# ============================================================
# VERIFY CACHE HIT
# ============================================================

if result_2.get(
    "ml_result_source"
) != "CACHE":

    raise AssertionError(
        "SECOND REQUEST FAILED: "
        "Expected result source to be CACHE."
    )


print(
    "\nSECOND REQUEST: PASSED"
)


print(
    "The cached ML prediction was reused."
)


# ============================================================
# VERIFY PREDICTION CONSISTENCY
# ============================================================

print(
    "\nComparing first and second predictions..."
)


# ------------------------------------------------------------
# Prediction must remain identical.
# ------------------------------------------------------------

if (
    result_1.get(
        "ml_prediction"
    )
    != result_2.get(
        "ml_prediction"
    )
):

    raise AssertionError(
        "Prediction mismatch between "
        "MODEL and CACHE results."
    )


# ------------------------------------------------------------
# Attack probability must remain identical.
# ------------------------------------------------------------

if (
    result_1.get(
        "ml_attack_probability"
    )
    != result_2.get(
        "ml_attack_probability"
    )
):

    raise AssertionError(
        "Attack probability mismatch between "
        "MODEL and CACHE results."
    )


# ------------------------------------------------------------
# Confidence must remain identical.
# ------------------------------------------------------------

if (
    result_1.get(
        "ml_confidence"
    )
    != result_2.get(
        "ml_confidence"
    )
):

    raise AssertionError(
        "Confidence mismatch between "
        "MODEL and CACHE results."
    )


# ------------------------------------------------------------
# Model version must remain identical.
# ------------------------------------------------------------

if (
    result_1.get(
        "ml_model_version"
    )
    != result_2.get(
        "ml_model_version"
    )
):

    raise AssertionError(
        "Model version mismatch between "
        "MODEL and CACHE results."
    )


print(
    "Prediction consistency: PASSED"
)


# ============================================================
# VERIFY CACHE SIZE
# ============================================================

print(
    "\nFinal cache size:",
    MLCache.size()
)


if MLCache.size() != 1:

    raise AssertionError(
        "Unexpected cache size."
    )


# ============================================================
# FINAL SUMMARY
# ============================================================

print("\n" + "=" * 70)

print(
    "ML CACHE INTEGRATION SUMMARY"
)

print("=" * 70)


print(
    "First request       : MODEL"
)


print(
    "Second request      : CACHE"
)


print(
    "Prediction match    : PASSED"
)


print(
    "Probability match   : PASSED"
)


print(
    "Confidence match    : PASSED"
)


print(
    "Model version match: PASSED"
)


print(
    "Cache integration   : PASSED"
)


# ============================================================
# FINAL RESULT
# ============================================================

print("\n" + "=" * 70)

print(
    "END-TO-END ML CACHE TEST: PASSED"
)

print("=" * 70)