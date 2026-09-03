import json

from app.ingestion.zeek_flow_features import ZeekFlowFeatureExtractor
from ml.detector import ml_detector


DATASET_PATH = (
    r"C:\Users\KASI\EvidenceForge\output\data"
    r"\ZEEK-BO-CORE\conn.json"
)


TARGET_IP = "175.29.181.188"
TARGET_DESTINATION = "10.44.30.10"
TARGET_PORT = 3389


print("=" * 90)
print("SENTINEL AI - ATTACK-LIKE FLOW ML TEST")
print("=" * 90)


# ------------------------------------------------------------
# Load Zeek records
# ------------------------------------------------------------

with open(DATASET_PATH, "r", encoding="utf-8") as file:

    records = [
        json.loads(line)
        for line in file
        if line.strip()
    ]


# ------------------------------------------------------------
# Find target flow
# ------------------------------------------------------------

record = next(
    r
    for r in records
    if (
        r.get("id.orig_h") == TARGET_IP
        and r.get("id.resp_h") == TARGET_DESTINATION
        and r.get("id.resp_p") == TARGET_PORT
        and r.get("conn_state") == "S0"
    )
)


print("\nSELECTED ZEEK FLOW")
print("-" * 90)

print("Source IP       :", record.get("id.orig_h"))
print("Destination IP  :", record.get("id.resp_h"))
print("Destination Port:", record.get("id.resp_p"))
print("Protocol        :", record.get("proto"))
print("Connection State:", record.get("conn_state"))
print("History         :", record.get("history"))
print("Origin Packets  :", record.get("orig_pkts"))
print("Response Packets:", record.get("resp_pkts"))
print("Origin Bytes    :", record.get("orig_bytes"))
print("Response Bytes  :", record.get("resp_bytes"))


# ------------------------------------------------------------
# Convert Zeek flow → 70 ML features
# ------------------------------------------------------------

features = ZeekFlowFeatureExtractor.extract(record)


print("\nFEATURE EXTRACTION")
print("-" * 90)

print("Features produced:", len(features))


if len(features) != 70:

    raise ValueError(
        f"Expected 70 features but received {len(features)}"
    )


# ------------------------------------------------------------
# Random Forest prediction
# ------------------------------------------------------------

print("\nRUNNING RANDOM FOREST")
print("-" * 90)

result = ml_detector.predict(features)


# ------------------------------------------------------------
# Display result
# ------------------------------------------------------------

print("\n" + "=" * 90)
print("ML RESULT")
print("=" * 90)

print("Prediction        :", result.get("prediction"))
print(
    "Attack Probability:",
    result.get("attack_probability")
)

print(
    "Confidence        :",
    result.get("confidence")
)

print("=" * 90)
print("TEST COMPLETE")
print("=" * 90)