"""
Sentinel AI - ML Dataset Analysis

Purpose:
    Analyze the cleaned CIC-IDS2017 dataset before training
    our first machine-learning model.

IMPORTANT:
    This script DOES NOT modify the dataset.
    It only reads the processed CSV and reports:

    1. Dataset shape
    2. Data types
    3. Missing values
    4. Infinite values
    5. Constant features
    6. Feature ranges
    7. Target distribution
    8. Attack distribution
"""


from pathlib import Path

import numpy as np
import pandas as pd


# ============================================================
# 1. FIND THE PROCESSED DATASET
# ============================================================

# This file is located at:
#
# backend/analyze_dataset.py
#
# parents[1] gives us:
#
# sentinel-ai-agent/
#
# Then we move to:
#
# datasets/ml/processed/

BASE_DIR = Path(__file__).resolve().parents[1]

DATASET_PATH = (
    BASE_DIR
    / "datasets"
    / "ml"
    / "processed"
    / "sentinel_network_traffic.csv"
)


print("=" * 70)
print("SENTINEL AI - ML DATASET ANALYSIS")
print("=" * 70)

print(f"\nDataset:")
print(DATASET_PATH)


# ============================================================
# 2. CHECK THAT DATASET EXISTS
# ============================================================

if not DATASET_PATH.exists():

    raise FileNotFoundError(
        f"\nDataset not found:\n{DATASET_PATH}"
    )


# ============================================================
# 3. LOAD DATASET
# ============================================================

print("\nLoading dataset...")

df = pd.read_csv(DATASET_PATH)

print("Dataset loaded successfully.")


# ============================================================
# 4. BASIC DATASET INFORMATION
# ============================================================

print("\n" + "=" * 70)
print("1. BASIC INFORMATION")
print("=" * 70)

print(f"Rows    : {df.shape[0]:,}")
print(f"Columns : {df.shape[1]:,}")


# ============================================================
# 5. TARGET DISTRIBUTION
# ============================================================

print("\n" + "=" * 70)
print("2. TARGET DISTRIBUTION")
print("=" * 70)

if "is_attack" in df.columns:

    target_counts = df["is_attack"].value_counts()

    print("\nCounts:")

    print(
        target_counts
        .rename(
            index={
                0: "BENIGN",
                1: "ATTACK"
            }
        )
    )

    print("\nPercentages:")

    target_percentages = (
        df["is_attack"]
        .value_counts(normalize=True)
        * 100
    )

    print(
        target_percentages
        .rename(
            index={
                0: "BENIGN",
                1: "ATTACK"
            }
        )
        .round(2)
    )

else:

    print("ERROR: is_attack column not found.")


# ============================================================
# 6. ORIGINAL ATTACK LABEL DISTRIBUTION
# ============================================================

print("\n" + "=" * 70)
print("3. ORIGINAL ATTACK LABEL DISTRIBUTION")
print("=" * 70)

if "Label" in df.columns:

    label_counts = (
        df["Label"]
        .value_counts()
    )

    print(label_counts)

else:

    print("Label column not found.")


# ============================================================
# 7. DATA TYPES
# ============================================================

print("\n" + "=" * 70)
print("4. DATA TYPES")
print("=" * 70)

print(
    df.dtypes.value_counts()
)


# ============================================================
# 8. NON-NUMERIC FEATURES
# ============================================================

print("\n" + "=" * 70)
print("5. NON-NUMERIC FEATURES")
print("=" * 70)

non_numeric_columns = (
    df.select_dtypes(
        exclude=np.number
    )
    .columns
    .tolist()
)

if non_numeric_columns:

    for column in non_numeric_columns:
        print(f"- {column}")

else:

    print("No non-numeric feature columns found.")


# ============================================================
# 9. MISSING VALUES
# ============================================================

print("\n" + "=" * 70)
print("6. MISSING VALUES")
print("=" * 70)

missing_values = (
    df.isna()
    .sum()
)

total_missing = missing_values.sum()

print(
    f"Total missing values: {total_missing:,}"
)

if total_missing > 0:

    print("\nColumns with missing values:")

    print(
        missing_values[
            missing_values > 0
        ]
        .sort_values(
            ascending=False
        )
    )

else:

    print("No missing values found.")


# ============================================================
# 10. INFINITE VALUES
# ============================================================

print("\n" + "=" * 70)
print("7. INFINITE VALUES")
print("=" * 70)

# Select only numeric columns because
# infinity is relevant to numerical data.

numeric_df = df.select_dtypes(
    include=np.number
)

infinite_counts = np.isinf(
    numeric_df
).sum()

total_infinite = infinite_counts.sum()

print(
    f"Total infinite values: "
    f"{total_infinite:,}"
)

if total_infinite > 0:

    print("\nColumns containing infinity:")

    print(
        infinite_counts[
            infinite_counts > 0
        ]
        .sort_values(
            ascending=False
        )
    )

else:

    print("No infinite values found.")


# ============================================================
# 11. CONSTANT FEATURES
# ============================================================

print("\n" + "=" * 70)
print("8. CONSTANT FEATURES")
print("=" * 70)

# A constant feature has only one unique value.
#
# Example:
#
# Feature:
#     X = [1, 1, 1, 1, 1]
#
# It cannot help the model distinguish
# BENIGN from ATTACK.

feature_columns = [
    column
    for column in numeric_df.columns
    if column not in {
        "is_attack"
    }
]

constant_features = []

for column in feature_columns:

    if df[column].nunique(
        dropna=False
    ) <= 1:

        constant_features.append(
            column
        )


if constant_features:

    for column in constant_features:
        print(f"- {column}")

else:

    print("No constant features found.")


# ============================================================
# 12. FEATURE STATISTICS
# ============================================================

print("\n" + "=" * 70)
print("9. FEATURE STATISTICS")
print("=" * 70)

# We don't print all 78 feature statistics because
# the output would become enormous.
#
# Instead, we calculate useful information.

feature_stats = pd.DataFrame({
    "min": numeric_df.min(),
    "max": numeric_df.max(),
    "mean": numeric_df.mean(),
    "std": numeric_df.std(),
})


print(
    feature_stats
    .head(15)
    .to_string()
)


print(
    "\nShowing first 15 numeric features only."
)


# ============================================================
# 13. FEATURES WITH VERY LARGE RANGES
# ============================================================

print("\n" + "=" * 70)
print("10. FEATURES WITH LARGE MAXIMUM VALUES")
print("=" * 70)

large_features = (
    feature_stats["max"]
    .sort_values(
        ascending=False
    )
    .head(15)
)

print(large_features)


# ============================================================
# 14. CORRELATION WITH TARGET
# ============================================================

print("\n" + "=" * 70)
print("11. FEATURE CORRELATION WITH TARGET")
print("=" * 70)

# Correlation helps us identify features
# that have a relationship with our binary target.
#
# IMPORTANT:
# Correlation does NOT mean causation.
#
# We are only using this as an exploratory
# analysis step.

if "is_attack" in df.columns:

    correlations = (
        numeric_df
        .corr()["is_attack"]
        .drop("is_attack")
        .abs()
        .sort_values(
            ascending=False
        )
    )

    print(
        correlations.head(15)
    )

else:

    print(
        "is_attack column not found."
    )


# ============================================================
# 15. FINAL SUMMARY
# ============================================================

print("\n" + "=" * 70)
print("12. ANALYSIS SUMMARY")
print("=" * 70)

print(
    f"""
Rows:
    {df.shape[0]:,}

Columns:
    {df.shape[1]:,}

Numeric columns:
    {len(numeric_df.columns)}

Non-numeric columns:
    {len(non_numeric_columns)}

Missing values:
    {total_missing:,}

Infinite values:
    {total_infinite:,}

Constant features:
    {len(constant_features)}
"""
)


print("=" * 70)
print("DATASET ANALYSIS COMPLETE")
print("=" * 70)