"""
Sentinel AI - Inspect Trained ML Features

Purpose:
--------
Show the exact features expected by the trained
Random Forest model.

This verifies the feature contract between:

    Network Flow
        ↓
    Feature Extraction
        ↓
    70 Features
        ↓
    Random Forest
"""

from ml.detector import ml_detector


print("=" * 80)
print("SENTINEL AI - TRAINED MODEL FEATURE INSPECTION")
print("=" * 80)


# ------------------------------------------------------------
# MODEL INFORMATION
# ------------------------------------------------------------

print("\nModel version:")
print("1.0")

print("\nExpected feature count:")
print(len(ml_detector.features))


# ------------------------------------------------------------
# EXACT FEATURE ORDER
# ------------------------------------------------------------

print("\n" + "=" * 80)
print("EXACT FEATURES EXPECTED BY RANDOM FOREST")
print("=" * 80)

for index, feature in enumerate(
    ml_detector.features,
    start=1
):
    print(
        f"{index:02d}. {feature}"
    )


# ------------------------------------------------------------
# FINAL CHECK
# ------------------------------------------------------------

print("\n" + "=" * 80)
print("FEATURE CONTRACT CHECK")
print("=" * 80)

if len(ml_detector.features) == 70:

    print(
        "PASS: Random Forest expects exactly 70 features."
    )

else:

    print(
        "WARNING: Random Forest expects "
        f"{len(ml_detector.features)} features."
    )


print("\nInspection complete.")