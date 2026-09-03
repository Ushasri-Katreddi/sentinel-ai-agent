from pathlib import Path

import pandas as pd


# ============================================================
# FIND DATASET
# ============================================================

BASE_DIR = Path(__file__).resolve().parents[1]

DATASET_PATH = (
    BASE_DIR
    / "datasets"
    / "ml"
    / "processed"
    / "sentinel_network_traffic.csv"
)


# ============================================================
# LOAD DATASET
# ============================================================

print("Loading dataset...")

df = pd.read_csv(DATASET_PATH)

print("Dataset loaded.")


# ============================================================
# FEATURES WE WANT TO INVESTIGATE
# ============================================================

columns_to_check = [
    "Flow Duration",
    "Flow Bytes/s",
]


# ============================================================
# INSPECT SUSPICIOUS VALUES
# ============================================================

for column in columns_to_check:

    print("\n" + "=" * 70)
    print(f"ANALYZING: {column}")
    print("=" * 70)

    if column not in df.columns:

        print("Column not found.")
        continue

    # Find negative values
    negative_rows = df[
        df[column] < 0
    ]

    print(
        f"Negative values: "
        f"{len(negative_rows):,}"
    )

    if len(negative_rows) > 0:

        print("\nSample negative values:")

        print(
            negative_rows[
                [
                    column,
                    "Label",
                    "is_attack"
                ]
            ]
            .head(10)
            .to_string(
                index=False
            )
        )

    # Show minimum and maximum
    print(
        f"\nMinimum: "
        f"{df[column].min()}"
    )

    print(
        f"Maximum: "
        f"{df[column].max()}"
    )


print("\n" + "=" * 70)
print("ANOMALY CHECK COMPLETE")
print("=" * 70)