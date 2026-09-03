"""
Sentinel AI - Suspicious vs Benign ML Flow Test

Purpose:
--------
Evaluate how the trained Random Forest behaves on two groups
of real Zeek flows from EvidenceForge:

    1. Suspicious-looking network flows
    2. Benign-looking network flows

IMPORTANT:
----------
These groups are selected using network-flow characteristics.
They are NOT ground-truth labels.

Therefore this test measures model behaviour, not formal accuracy.
"""

import json
from collections import Counter

from app.ingestion.zeek_flow_features import ZeekFlowFeatureExtractor
from ml.detector import ml_detector


# ============================================================
# CONFIGURATION
# ============================================================

DATASET_PATH = (
    r"C:\Users\KASI\EvidenceForge\output\data"
    r"\ZEEK-BO-CORE\conn.json"
)

FLOWS_PER_GROUP = 10

SUSPICIOUS_PORTS = {
    22,      # SSH
    23,      # Telnet
    135,     # RPC
    139,     # NetBIOS
    445,     # SMB
    3389,    # RDP
    8080,
    2323,
}


SUSPICIOUS_EXTERNAL_PREFIXES = (
    "37.",
    "45.",
    "65.",
    "86.",
    "145.",
    "156.",
    "175.",
    "176.",
    "206.",
)


# ============================================================
# LOAD DATASET
# ============================================================

print("=" * 90)
print("SENTINEL AI - SUSPICIOUS VS BENIGN ML TEST")
print("=" * 90)

print("\nLoading dataset:")
print(DATASET_PATH)

with open(DATASET_PATH, "r", encoding="utf-8") as file:
    records = [
        json.loads(line)
        for line in file
        if line.strip()
    ]

print("\nTotal Zeek records:", len(records))


# ============================================================
# SELECT SUSPICIOUS-LOOKING FLOWS
# ============================================================

suspicious = []

for record in records:

    source_ip = str(record.get("id.orig_h", ""))
    destination_port = record.get("id.resp_p")
    connection_state = record.get("conn_state")

    external_source = source_ip.startswith(
        SUSPICIOUS_EXTERNAL_PREFIXES
    )

    suspicious_state = connection_state in {
        "S0",
        "REJ",
        "RSTR",
    }

    suspicious_port = destination_port in SUSPICIOUS_PORTS

    if (
        external_source
        and suspicious_state
        and suspicious_port
    ):
        suspicious.append(record)


# ============================================================
# SELECT BENIGN-LOOKING FLOWS
# ============================================================

benign = []

for record in records:

    source_ip = str(record.get("id.orig_h", ""))
    destination_ip = str(record.get("id.resp_h", ""))
    connection_state = record.get("conn_state")

    internal_source = source_ip.startswith("10.")
    internal_destination = destination_ip.startswith("10.")

    established_connection = connection_state == "SF"

    if (
        internal_source
        and internal_destination
        and established_connection
    ):
        benign.append(record)


# ============================================================
# LIMIT TEST SIZE
# ============================================================

suspicious = suspicious[:FLOWS_PER_GROUP]
benign = benign[:FLOWS_PER_GROUP]

print("\nSelected suspicious-looking flows:", len(suspicious))
print("Selected benign-looking flows:", len(benign))


# ============================================================
# ML TEST FUNCTION
# ============================================================

def test_group(records, group_name):

    results = []

    print("\n")
    print("=" * 90)
    print(group_name)
    print("=" * 90)

    for index, record in enumerate(records, start=1):

        try:

            # ------------------------------------------------
            # Extract the same 70 features used by the model
            # ------------------------------------------------

            features = ZeekFlowFeatureExtractor.extract(record)

            if len(features) != 70:

                print(
                    f"Flow {index}: "
                    f"SKIPPED - {len(features)} features"
                )

                continue

            # ------------------------------------------------
            # Run Random Forest
            # ------------------------------------------------

            prediction = ml_detector.predict(features)

            result = {
                "source_ip": record.get("id.orig_h"),
                "destination_ip": record.get("id.resp_h"),
                "destination_port": record.get("id.resp_p"),
                "state": record.get("conn_state"),
                "prediction": prediction.get("prediction"),
                "attack_probability": prediction.get(
                    "attack_probability",
                    0.0,
                ),
                "confidence": prediction.get(
                    "confidence",
                    0.0,
                ),
            }

            results.append(result)

            print(
                f"{index:02d}. "
                f"{result['source_ip']} -> "
                f"{result['destination_ip']} | "
                f"Port={result['destination_port']} | "
                f"State={result['state']} | "
                f"{result['prediction']} | "
                f"Attack Probability="
                f"{result['attack_probability']:.4f} | "
                f"Confidence="
                f"{result['confidence']:.4f}"
            )

        except Exception as exc:

            print(
                f"Flow {index}: ERROR - {exc}"
            )

    return results


# ============================================================
# RUN BOTH GROUPS
# ============================================================

suspicious_results = test_group(
    suspicious,
    "SUSPICIOUS-LOOKING FLOWS",
)

benign_results = test_group(
    benign,
    "BENIGN-LOOKING FLOWS",
)


# ============================================================
# SUMMARY FUNCTION
# ============================================================

def print_summary(name, results):

    print("\n")
    print("-" * 90)
    print(name)
    print("-" * 90)

    print("Flows tested:", len(results))

    if not results:
        print("No results.")
        return

    distribution = Counter(
        result["prediction"]
        for result in results
    )

    print("\nPrediction distribution:")

    for prediction, count in distribution.items():

        print(
            f"  {prediction}: {count}"
        )

    probabilities = [
        result["attack_probability"]
        for result in results
    ]

    average_probability = (
        sum(probabilities) / len(probabilities)
    )

    print(
        f"\nAverage attack probability: "
        f"{average_probability:.4f}"
    )


# ============================================================
# FINAL SUMMARY
# ============================================================

print_summary(
    "SUSPICIOUS-LOOKING GROUP",
    suspicious_results,
)

print_summary(
    "BENIGN-LOOKING GROUP",
    benign_results,
)


# ============================================================
# OVERALL RESULT
# ============================================================

all_results = (
    suspicious_results
    + benign_results
)

print("\n")
print("=" * 90)
print("OVERALL ML TEST RESULT")
print("=" * 90)

print(
    "Total flows tested:",
    len(all_results),
)

if all_results:

    overall_distribution = Counter(
        result["prediction"]
        for result in all_results
    )

    for prediction, count in overall_distribution.items():

        print(
            f"{prediction}: {count}"
        )

print("\n")
print("=" * 90)
print("TEST COMPLETE")
print("=" * 90)