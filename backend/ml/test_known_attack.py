import sys
from pathlib import Path

import joblib
import pandas as pd


# ============================================================
# PROJECT ROOT
# ============================================================

PROJECT_ROOT = Path(__file__).resolve().parents[1]

if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))


# ============================================================
# PATHS
# ============================================================

DATASET_PATH = (
    PROJECT_ROOT.parent
    / "datasets"
    / "ml"
    / "processed"
    / "sentinel_network_traffic.csv"
)

MODEL_PATH = (
    PROJECT_ROOT
    / "ml"
    / "models"
    / "sentinel_rf_detector.joblib"
)


# ============================================================
# HEADER
# ============================================================

print("=" * 80)
print("SENTINEL AI - KNOWN ATTACK SAMPLE ML TEST")
print("=" * 80)


# ============================================================
# LOAD MODEL
# ============================================================

print("\nLoading trained Random Forest...")

package = joblib.load(MODEL_PATH)

model = package["model"]
features = package["features"]
version = package["version"]

print("Model version :", version)
print("Expected features :", len(features))


# ============================================================
# LOAD DATASET
# ============================================================

print("\nLoading training dataset...")

df = pd.read_csv(DATASET_PATH)

print("Total rows :", len(df))
print("Columns    :", len(df.columns))


# ============================================================
# FIND ATTACK ROW
# ============================================================

print("\nSearching for a genuine ATTACK-labelled row...")

attack_rows = df[df["is_attack"].astype(str).isin(["1", "ATTACK"])]

if attack_rows.empty:
    raise RuntimeError("No ATTACK rows found in dataset.")


print("ATTACK rows found :", len(attack_rows))


# ============================================================
# SELECT FIRST ATTACK
# ============================================================

attack_row = attack_rows.iloc[0]

print("\nSelected sample:")
print("-" * 80)

print("Original label :", attack_row.get("Label"))
print("is_attack      :", attack_row["is_attack"])


# ============================================================
# PREPARE FEATURES EXACTLY LIKE TRAINING
# ============================================================

sample = attack_row.drop(labels=["is_attack"], errors="ignore")

# Prevent target leakage.
sample = sample.drop(labels=["Label"], errors="ignore")


# Keep only the features used by the trained model.
sample = sample[features]


# Replace invalid values.
sample = sample.replace(
    [float("inf"), float("-inf")],
    0
)

sample = sample.fillna(0)


# Convert to one-row dataframe.
X = pd.DataFrame(
    [sample.values],
    columns=features
)


# ============================================================
# DISPLAY FEATURE CONTRACT
# ============================================================

print("\nFeature vector:")
print("-" * 80)

print("Features supplied :", X.shape[1])
print("Features expected :", len(features))


if X.shape[1] != len(features):
    raise RuntimeError(
        f"Feature mismatch: supplied={X.shape[1]}, "
        f"expected={len(features)}"
    )


print("PASS: Feature contract satisfied.")


# ============================================================
# RUN RANDOM FOREST
# ============================================================

print("\nRunning Random Forest...")
print("-" * 80)

prediction = model.predict(X)[0]

probability = model.predict_proba(X)[0][1]


# ============================================================
# RESULT
# ============================================================

prediction_text = (
    "ATTACK"
    if int(prediction) == 1
    else "BENIGN"
)


print("\n" + "=" * 80)
print("ML RESULT")
print("=" * 80)

print(f"Prediction         : {prediction_text}")
print(f"Attack Probability : {probability:.4f}")
print(f"ML Confidence      : {max(probability, 1 - probability):.4f}")

print("=" * 80)


# ============================================================
# EXPECTED RESULT
# ============================================================

if prediction_text == "ATTACK":
    print("\nSUCCESS")
    print("The trained Random Forest detected an ATTACK sample.")
else:
    print("\nWARNING")
    print(
        "The selected row is labelled ATTACK in the dataset, "
        "but the model classified it as BENIGN."
    )