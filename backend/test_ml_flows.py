import json
import logging
from collections import Counter

from app.ingestion.zeek_flow_features import ZeekFlowFeatureExtractor
from ml.detector import ml_detector


# ---------------------------------------------------------
# Disable verbose ML logging for this test
# ---------------------------------------------------------
logging.getLogger().setLevel(logging.WARNING)
logging.getLogger("ml").setLevel(logging.WARNING)
logging.getLogger("ML DETECTOR").setLevel(logging.WARNING)


# ---------------------------------------------------------
# Configuration
# ---------------------------------------------------------
FILE_PATH = r"C:\Users\KASI\EvidenceForge\output\data\ZEEK-BO-CORE\conn.json"

NUMBER_OF_FLOWS = 30


# ---------------------------------------------------------
# Load Zeek flows
# ---------------------------------------------------------
with open(FILE_PATH, "r", encoding="utf-8") as file:
    records = [json.loads(line) for line in file]


selected = records[:NUMBER_OF_FLOWS]

print(f"\nTesting {len(selected)} Zeek flows...\n")


# ---------------------------------------------------------
# Run ML predictions
# ---------------------------------------------------------
results = []

for record in selected:

    features = ZeekFlowFeatureExtractor.extract(record)

    prediction = ml_detector.predict(features)

    results.append(
        {
            "source_ip": record.get("id.orig_h"),
            "destination_ip": record.get("id.resp_h"),
            "destination_port": record.get("id.resp_p"),
            "state": record.get("conn_state"),
            "prediction": prediction.get("prediction"),
            "attack_probability": prediction.get("attack_probability", 0.0),
        }
    )


# ---------------------------------------------------------
# Display results
# ---------------------------------------------------------
print(
    f"{'SOURCE IP':<21}"
    f"{'DESTINATION IP':<21}"
    f"{'PORT':<7}"
    f"{'STATE':<7}"
    f"{'PREDICTION':<12}"
    f"{'ATTACK PROB':<12}"
)

print("-" * 80)


for result in results:

    print(
        f"{str(result['source_ip']):<21}"
        f"{str(result['destination_ip']):<21}"
        f"{str(result['destination_port']):<7}"
        f"{str(result['state']):<7}"
        f"{str(result['prediction']):<12}"
        f"{result['attack_probability']:.4f}"
    )


# ---------------------------------------------------------
# Prediction distribution
# ---------------------------------------------------------
distribution = Counter(
    result["prediction"]
    for result in results
)

print("\nPrediction Distribution")
print("-----------------------")

for prediction, count in distribution.items():

    print(
        f"{prediction}: {count}"
    )


# ---------------------------------------------------------
# Highest-risk flows
# ---------------------------------------------------------
highest_risk = sorted(
    results,
    key=lambda x: x["attack_probability"],
    reverse=True
)


print("\nTop 5 Highest Attack Probabilities")
print("----------------------------------")


for result in highest_risk[:5]:

    print(
        f"{result['source_ip']} -> "
        f"{result['destination_ip']} : "
        f"{result['destination_port']} | "
        f"{result['prediction']} | "
        f"probability="
        f"{result['attack_probability']:.4f}"
    )


print("\nML flow test completed successfully.")