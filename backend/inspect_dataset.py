"""
Sentinel AI - Dataset Inspection

Purpose:
    This script helps us understand the CIC-IDS2017
    machine-learning datasets before training a model.

We are NOT modifying the datasets here.

We are only:
    1. Finding all CSV files
    2. Loading them
    3. Checking their shape
    4. Looking at their columns
    5. Identifying the target/label column
    6. Checking class distribution
    7. Checking missing values
"""

from pathlib import Path

import pandas as pd


# ============================================================
# 1. DATASET DIRECTORY
# ============================================================

# __file__ points to this Python file:
#
# backend/inspect_dataset.py
#
# parents[1] takes us to:
#
# sentinel-ai-agent/
#
# Then we enter:
#
# datasets/ml/

BASE_DIR = Path(__file__).resolve().parents[1]

DATASET_DIR = BASE_DIR / "datasets" / "ml"


print("=" * 70)
print("SENTINEL AI - DATASET INSPECTION")
print("=" * 70)

print(f"\nDataset directory:")
print(DATASET_DIR)


# ============================================================
# 2. FIND ALL CSV FILES
# ============================================================

csv_files = sorted(DATASET_DIR.glob("*.csv"))


print("\n" + "=" * 70)
print(f"CSV FILES FOUND: {len(csv_files)}")
print("=" * 70)


for file in csv_files:
    print(f"- {file.name}")


# ============================================================
# 3. CHECK WHETHER DATASETS EXIST
# ============================================================

if not csv_files:

    print("\nERROR: No CSV files found.")

    print("\nExpected location:")
    print(DATASET_DIR)

    raise SystemExit(1)


# ============================================================
# 4. INSPECT EACH DATASET
# ============================================================

for file in csv_files:

    print("\n")
    print("=" * 70)
    print(f"DATASET: {file.name}")
    print("=" * 70)

    try:

        # ----------------------------------------------------
        # Read CSV
        # ----------------------------------------------------

        df = pd.read_csv(file)

        # ----------------------------------------------------
        # Dataset size
        # ----------------------------------------------------

        print("\nShape:")
        print(f"Rows    : {df.shape[0]}")
        print(f"Columns : {df.shape[1]}")

        # ----------------------------------------------------
        # Column names
        # ----------------------------------------------------

        print("\nColumns:")

        for column in df.columns:
            print(f"  - {column}")

        # ----------------------------------------------------
        # Check for possible label column
        # ----------------------------------------------------

        possible_labels = [
            column
            for column in df.columns
            if column.strip().lower() in {
                "label",
                "class",
                "attack",
                "target"
            }
        ]

        print("\nPossible target columns:")

        if possible_labels:

            for label in possible_labels:
                print(f"  - {label}")

        else:

            print("  None detected automatically.")

        # ----------------------------------------------------
        # Missing values
        # ----------------------------------------------------

        missing_values = df.isnull().sum()

        total_missing = missing_values.sum()

        print("\nMissing values:")
        print(f"Total missing values: {total_missing}")

        if total_missing > 0:

            print("\nColumns containing missing values:")

            print(
                missing_values[
                    missing_values > 0
                ].sort_values(
                    ascending=False
                ).head(10)
            )

        # ----------------------------------------------------
        # Duplicate rows
        # ----------------------------------------------------

        duplicate_count = df.duplicated().sum()

        print("\nDuplicate rows:")
        print(duplicate_count)

        # ----------------------------------------------------
        # If Label exists, inspect class distribution
        # ----------------------------------------------------

        label_column = None

        for column in df.columns:

            if column.strip().lower() == "label":

                label_column = column
                break

        if label_column:

            print("\nLABEL DISTRIBUTION:")

            print(
                df[label_column]
                .value_counts(dropna=False)
                .head(20)
            )

        # ----------------------------------------------------
        # Show first 3 rows
        # ----------------------------------------------------

        print("\nFirst 3 rows:")

        print(
            df.head(3).to_string()
        )

    except Exception as error:

        print(
            f"\nERROR while reading {file.name}:"
        )

        print(error)


# ============================================================
# 5. FINISHED
# ============================================================

print("\n")
print("=" * 70)
print("DATASET INSPECTION COMPLETE")
print("=" * 70)