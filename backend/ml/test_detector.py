"""
Sentinel AI - ML Detector Validation

Purpose:
--------
Validate the trained Random Forest using:

    1. One real BENIGN network-flow record.
    2. One real ATTACK network-flow record.

The records come directly from the processed dataset.

This test does NOT train the model.
It only validates inference.
"""

# ============================================================
# PROJECT ROOT SETUP
# ============================================================

import sys
from pathlib import Path


# test_detector.py:
#
# backend/ml/test_detector.py
#
# Project root:
#
# backend/

PROJECT_ROOT = (
    Path(__file__)
    .resolve()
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

from ml.detector import ml_detector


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
# HELPER FUNCTION
# ============================================================

def prepare_record(row):
    """
    Convert one dataset row into the format expected
    by the ML detector.

    We remove the target/leakage columns because the model
    must make its prediction without seeing the answer.
    """

    network_data = row.to_dict()

    # Original attack label.
    network_data.pop(
        "Label",
        None
    )

    # Binary target.
    network_data.pop(
        "is_attack",
        None
    )

    return network_data


# ============================================================
# START
# ============================================================

print("=" * 70)
print("SENTINEL AI - ML DETECTOR VALIDATION")
print("=" * 70)


# ============================================================
# VERIFY DATASET
# ============================================================

print("\nChecking dataset...")

if not DATASET_PATH.exists():

    raise FileNotFoundError(
        f"Dataset not found:\n{DATASET_PATH}"
    )


# ============================================================
# FIND SAMPLE INDICES
# ============================================================

print(
    "\nFinding BENIGN and ATTACK samples..."
)


# ------------------------------------------------------------
# We only read the target column here.
#
# This is much lighter than loading all 80 columns.
# ------------------------------------------------------------

labels = pd.read_csv(
    DATASET_PATH,
    usecols=["is_attack"]
)


# ------------------------------------------------------------
# Locate one BENIGN record.
# ------------------------------------------------------------

benign_index = labels[
    labels["is_attack"] == 0
].index[0]


# ------------------------------------------------------------
# Locate one ATTACK record.
# ------------------------------------------------------------

attack_index = labels[
    labels["is_attack"] == 1
].index[0]


print(
    f"BENIGN sample index : "
    f"{benign_index}"
)

print(
    f"ATTACK sample index : "
    f"{attack_index}"
)


# ============================================================
# LOAD THE TWO RECORDS
# ============================================================

print(
    "\nLoading selected records..."
)


# ------------------------------------------------------------
# Read the complete dataset.
#
# This is okay for this validation step because the dataset
# has already been prepared and we are only doing this once.
#
# Later we can make this more memory efficient.
# ------------------------------------------------------------

df = pd.read_csv(
    DATASET_PATH
)


# ------------------------------------------------------------
# Select our two records.
# ------------------------------------------------------------

benign_record = df.iloc[
    benign_index
]


attack_record = df.iloc[
    attack_index
]


print(
    "Selected records successfully."
)


# ============================================================
# VERIFY ORIGINAL LABELS
# ============================================================

print(
    "\nOriginal labels:"
)

print(
    f"BENIGN sample: "
    f"{benign_record['Label']}"
)

print(
    f"ATTACK sample: "
    f"{attack_record['Label']}"
)


# ============================================================
# PREPARE BENIGN INPUT
# ============================================================

benign_input = prepare_record(
    benign_record
)


# ============================================================
# PREPARE ATTACK INPUT
# ============================================================

attack_input = prepare_record(
    attack_record
)


# ============================================================
# TEST 1 — BENIGN
# ============================================================

print("\n")
print("=" * 70)
print("TEST 1 - BENIGN NETWORK FLOW")
print("=" * 70)


print(
    "\nExpected classification: BENIGN"
)


benign_result = ml_detector.predict(
    benign_input
)


print(
    "\nActual ML result:"
)

print(
    f"Prediction          : "
    f"{benign_result['prediction']}"
)

print(
    f"Attack probability : "
    f"{benign_result['attack_probability']}"
)

print(
    f"Confidence          : "
    f"{benign_result['confidence']}"
)

print(
    f"Benign probability : "
    f"{benign_result['benign_probability']}"
)


# ------------------------------------------------------------
# Validate.
# ------------------------------------------------------------

benign_passed = (
    benign_result["prediction"]
    == "BENIGN"
)


if benign_passed:

    print(
        "\nBENIGN TEST: PASSED"
    )

else:

    print(
        "\nBENIGN TEST: FAILED"
    )


# ============================================================
# TEST 2 — ATTACK
# ============================================================

print("\n")
print("=" * 70)
print("TEST 2 - ATTACK NETWORK FLOW")
print("=" * 70)


print(
    "\nExpected classification: ATTACK"
)


attack_result = ml_detector.predict(
    attack_input
)


print(
    "\nActual ML result:"
)

print(
    f"Prediction          : "
    f"{attack_result['prediction']}"
)

print(
    f"Attack probability : "
    f"{attack_result['attack_probability']}"
)

print(
    f"Confidence          : "
    f"{attack_result['confidence']}"
)

print(
    f"Benign probability : "
    f"{attack_result['benign_probability']}"
)


# ------------------------------------------------------------
# Validate.
# ------------------------------------------------------------

attack_passed = (
    attack_result["prediction"]
    == "ATTACK"
)


if attack_passed:

    print(
        "\nATTACK TEST: PASSED"
    )

else:

    print(
        "\nATTACK TEST: FAILED"
    )


# ============================================================
# FINAL SUMMARY
# ============================================================

print("\n")
print("=" * 70)
print("ML DETECTOR VALIDATION SUMMARY")
print("=" * 70)


print(
    f"\nBENIGN detection : "
    f"{'PASSED' if benign_passed else 'FAILED'}"
)


print(
    f"ATTACK detection : "
    f"{'PASSED' if attack_passed else 'FAILED'}"
)


# ============================================================
# OVERALL RESULT
# ============================================================

if benign_passed and attack_passed:

    print(
        "\nOVERALL RESULT: PASSED"
    )

    print(
        "\nThe ML detector successfully classified "
        "both BENIGN and ATTACK network traffic."
    )

else:

    print(
        "\nOVERALL RESULT: FAILED"
    )

    print(
        "\nThe detector needs further investigation "
        "before integration."
    )


print(
    "\n" + "=" * 70
)

print(
    "ML DETECTOR VALIDATION COMPLETE"
)

print(
    "=" * 70
)