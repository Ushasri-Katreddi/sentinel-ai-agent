import os
import pandas as pd


# ============================================================
# CONFIGURATION
# ============================================================

DATASET_DIR = "../datasets/ml"
OUTPUT_DIR = "../datasets/ml/processed"

CSV_FILES = [
    "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv",
    "Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv",
    "Friday-WorkingHours-Morning.pcap_ISCX.csv",
    "Monday-WorkingHours.pcap_ISCX.csv",
    "Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv",
    "Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv",
    "Tuesday-WorkingHours.pcap_ISCX.csv",
    "Wednesday-workingHours.pcap_ISCX.csv",
]


# ============================================================
# CREATE OUTPUT DIRECTORY
# ============================================================

os.makedirs(OUTPUT_DIR, exist_ok=True)


# ============================================================
# LOAD DATASETS
# ============================================================

dataframes = []

for filename in CSV_FILES:

    filepath = os.path.join(DATASET_DIR, filename)

    print("\n" + "=" * 70)
    print(f"Loading: {filename}")
    print("=" * 70)

    try:
        df = pd.read_csv(
            filepath,
            encoding="utf-8"
        )
    except UnicodeDecodeError:
        print("UTF-8 failed. Trying latin-1...")
        df = pd.read_csv(
            filepath,
            encoding="latin-1"
        )

    print(f"Original shape: {df.shape}")

    dataframes.append(df)


# ============================================================
# COMBINE ALL DATASETS
# ============================================================

print("\nCombining datasets...")

combined_df = pd.concat(
    dataframes,
    ignore_index=True
)

print(f"Combined shape: {combined_df.shape}")


# ============================================================
# CLEAN COLUMN NAMES
# ============================================================

combined_df.columns = (
    combined_df.columns
    .str.strip()
)


# ============================================================
# CHECK TARGET COLUMN
# ============================================================

if "Label" not in combined_df.columns:
    raise ValueError(
        "Label column not found!"
    )


# ============================================================
# CLEAN LABEL VALUES
# ============================================================

combined_df["Label"] = (
    combined_df["Label"]
    .astype(str)
    .str.strip()
)


print("\nOriginal label distribution:")
print(combined_df["Label"].value_counts())


# ============================================================
# REMOVE DUPLICATES
# ============================================================

before_duplicates = len(combined_df)

combined_df = combined_df.drop_duplicates()

after_duplicates = len(combined_df)

print(
    f"\nRemoved duplicates: "
    f"{before_duplicates - after_duplicates}"
)


# ============================================================
# REPLACE INF / -INF
# ============================================================

combined_df = combined_df.replace(
    [float("inf"), float("-inf")],
    pd.NA
)


# ============================================================
# CONVERT FEATURES TO NUMERIC
# ============================================================

feature_columns = [
    column
    for column in combined_df.columns
    if column != "Label"
]

for column in feature_columns:

    combined_df[column] = pd.to_numeric(
        combined_df[column],
        errors="coerce"
    )


# ============================================================
# HANDLE MISSING VALUES
# ============================================================

missing_before = combined_df.isna().sum().sum()

print(
    f"\nMissing values before cleaning: "
    f"{missing_before}"
)

combined_df[feature_columns] = (
    combined_df[feature_columns]
    .fillna(0)
)

missing_after = combined_df.isna().sum().sum()

print(
    f"Missing values after cleaning: "
    f"{missing_after}"
)


# ============================================================
# CREATE BINARY TARGET
# ============================================================

combined_df["is_attack"] = (
    combined_df["Label"]
    .ne("BENIGN")
    .astype(int)
)


# ============================================================
# DISPLAY FINAL DISTRIBUTION
# ============================================================

print("\nFinal attack distribution:")

print(
    combined_df["is_attack"]
    .value_counts()
)


print("\nOriginal attack labels:")

print(
    combined_df["Label"]
    .value_counts()
)


# ============================================================
# SAVE CLEAN DATASET
# ============================================================

output_path = os.path.join(
    OUTPUT_DIR,
    "sentinel_network_traffic.csv"
)

combined_df.to_csv(
    output_path,
    index=False
)


print("\n" + "=" * 70)
print("DATASET PREPARATION COMPLETE")
print("=" * 70)

print(f"Saved to: {output_path}")
print(f"Final shape: {combined_df.shape}")