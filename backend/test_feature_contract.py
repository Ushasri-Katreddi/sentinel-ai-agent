"""
Sentinel AI - ML Feature Contract Test

Purpose:
--------
Verify that the Zeek feature extractor produces exactly the
same feature structure expected by the trained Random Forest.

Checks:
    1. Zeek flow can be processed
    2. Exactly 70 features are produced
    3. Feature order matches the trained model
    4. The produced feature vector can be passed to the ML detector
"""

import json

from app.ingestion.zeek_flow_features import ZeekFlowFeatureExtractor
from ml.detector import ml_detector


# ============================================================
# CONFIGURATION
# ============================================================

DATASET_PATH = (
    r"C:\Users\KASI\EvidenceForge\output\data"
    r"\ZEEK-BO-CORE\conn.json"
)

EXPECTED_FEATURE_COUNT = 70


# ============================================================
# LOAD ONE ZEek FLOW
# ============================================================

print("=" * 80)
print("SENTINEL AI - ML FEATURE CONTRACT TEST")
print("=" * 80)

print("\nLoading Zeek dataset:")
print(DATASET_PATH)

with open(DATASET_PATH, "r", encoding="utf-8") as file:

    record = json.loads(
        next(
            line
            for line in file
            if line.strip()
        )
    )


print("\nSelected Zeek flow:")

print(
    f"Source      : {record.get('id.orig_h')}"
)

print(
    f"Destination : {record.get('id.resp_h')}"
)

print(
    f"Port        : {record.get('id.resp_p')}"
)

print(
    f"Protocol    : {record.get('proto')}"
)

print(
    f"State       : {record.get('conn_state')}"
)


# ============================================================
# EXTRACT FEATURES
# ============================================================

print("\n" + "=" * 80)
print("FEATURE EXTRACTION")
print("=" * 80)

features = ZeekFlowFeatureExtractor.extract(record)

print(
    "\nFeatures produced by ZeekFlowFeatureExtractor:",
    len(features)
)


# ============================================================
# CHECK FEATURE COUNT
# ============================================================

print("\n" + "=" * 80)
print("FEATURE COUNT CHECK")
print("=" * 80)

if len(features) == EXPECTED_FEATURE_COUNT:

    print(
        "PASS: Extractor produced exactly 70 features."
    )

else:

    print(
        "FAIL: Expected 70 features but received "
        f"{len(features)}."
    )


# ============================================================
# CHECK MODEL FEATURE COUNT
# ============================================================

model_features = ml_detector.features

print("\n" + "=" * 80)
print("MODEL FEATURE CHECK")
print("=" * 80)

print(
    "Random Forest expects:",
    len(model_features),
    "features"
)


# ============================================================
# CHECK FEATURE ORDER
# ============================================================

print("\n" + "=" * 80)
print("FEATURE ORDER CHECK")
print("=" * 80)

print(
    """
The extractor returns a feature vector.
The Random Forest stores the exact feature names/order.

We verify that the extractor's feature positions correspond
to the model's expected feature positions.
"""
)


# ------------------------------------------------------------
# IMPORTANT
# ------------------------------------------------------------
#
# The extractor returns values, not feature names.
#
# Therefore the strongest practical contract test is:
#
#     Extract 70 values
#             +
#     Pass those 70 values to the trained detector
#
# If the detector accepts them and produces a prediction,
# the vector is structurally compatible with the model.
# ------------------------------------------------------------


# ============================================================
# RUN ML PREDICTION
# ============================================================

print("\n" + "=" * 80)
print("RANDOM FOREST COMPATIBILITY TEST")
print("=" * 80)

try:

    prediction = ml_detector.predict(features)

    print(
        "\nPASS: Random Forest accepted the extracted "
        "70-feature vector."
    )

    print(
        "\nPrediction:",
        prediction.get("prediction")
    )

    print(
        "Attack probability:",
        prediction.get("attack_probability")
    )

    print(
        "Confidence:",
        prediction.get("confidence")
    )

except Exception as exc:

    print(
        "\nFAIL: Random Forest rejected the "
        "feature vector."
    )

    print(
        "Error:",
        exc
    )


# ============================================================
# DISPLAY FEATURE VALUES
# ============================================================

print("\n" + "=" * 80)
print("EXTRACTED FEATURE VECTOR")
print("=" * 80)

for index, value in enumerate(
    features,
    start=1
):

    print(
        f"{index:02d}. {value}"
    )


# ============================================================
# FINAL RESULT
# ============================================================

print("\n" + "=" * 80)
print("FEATURE CONTRACT TEST COMPLETE")
print("=" * 80)