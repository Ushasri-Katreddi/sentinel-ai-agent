import json

from app.ingestion.zeek_flow_features import ZeekFlowFeatureExtractor
from ml.detector import ml_detector


DATASET_PATH = (
    r"C:\Users\KASI\EvidenceForge\output\data"
    r"\ZEEK-BO-CORE\conn.json"
)


print("=" * 90)
print("SENTINEL AI - SEARCHING FOR ML ATTACK PREDICTION")
print("=" * 90)

print("\nLoading Zeek dataset...")

with open(DATASET_PATH, "r", encoding="utf-8") as file:
    records = [
        json.loads(line)
        for line in file
        if line.strip()
    ]

print("Total Zeek flows:", len(records))
print("\nRunning Random Forest against flows...")
print("We will stop when the model predicts ATTACK.\n")


highest_probability = None
highest_record = None
highest_result = None


for index, record in enumerate(records, start=1):

    try:

        features = ZeekFlowFeatureExtractor.extract(record)

        if len(features) != 70:
            continue

        result = ml_detector.predict(features)

        probability = result.get(
            "attack_probability",
            0.0
        )

        prediction = result.get(
            "prediction"
        )

        # Keep track of the most suspicious
        # flow even if no ATTACK prediction appears.
        if (
            highest_probability is None
            or probability > highest_probability
        ):
            highest_probability = probability
            highest_record = record
            highest_result = result

        if prediction == "ATTACK":

            print("=" * 90)
            print("FOUND A FLOW PREDICTED AS ATTACK")
            print("=" * 90)

            print("\nFlow number:", index)

            print("\nSOURCE / DESTINATION")
            print("-" * 90)

            print(
                "Source IP       :",
                record.get("id.orig_h")
            )

            print(
                "Destination IP  :",
                record.get("id.resp_h")
            )

            print(
                "Destination Port:",
                record.get("id.resp_p")
            )

            print(
                "Protocol        :",
                record.get("proto")
            )

            print(
                "Connection State:",
                record.get("conn_state")
            )

            print(
                "History         :",
                record.get("history")
            )

            print(
                "Origin Packets  :",
                record.get("orig_pkts")
            )

            print(
                "Response Packets:",
                record.get("resp_pkts")
            )

            print(
                "Origin Bytes    :",
                record.get("orig_bytes")
            )

            print(
                "Response Bytes  :",
                record.get("resp_bytes")
            )

            print("\n" + "=" * 90)
            print("RANDOM FOREST RESULT")
            print("=" * 90)

            print(
                "Prediction        :",
                result.get("prediction")
            )

            print(
                "Attack Probability:",
                result.get("attack_probability")
            )

            print(
                "Confidence        :",
                result.get("confidence")
            )

            print("=" * 90)
            print("ATTACK FLOW FOUND")
            print("=" * 90)

            break

        if index % 100 == 0:
            print(
                f"Checked {index}/{len(records)} flows..."
            )

    except Exception:
        continue

else:

    print("\n" + "=" * 90)
    print("NO DIRECT ATTACK PREDICTION FOUND")
    print("=" * 90)

    print(
        "\nThe Random Forest did not classify any "
        "Zeek flow as ATTACK."
    )

    print(
        "\nMost suspicious flow according to "
        "attack probability:"
    )

    print("-" * 90)

    if highest_record is not None:

        print(
            "Source IP       :",
            highest_record.get("id.orig_h")
        )

        print(
            "Destination IP  :",
            highest_record.get("id.resp_h")
        )

        print(
            "Destination Port:",
            highest_record.get("id.resp_p")
        )

        print(
            "Protocol        :",
            highest_record.get("proto")
        )

        print(
            "Connection State:",
            highest_record.get("conn_state")
        )

        print(
            "History         :",
            highest_record.get("history")
        )

        print(
            "Prediction      :",
            highest_result.get("prediction")
        )

        print(
            "Attack Probability:",
            highest_result.get("attack_probability")
        )

        print(
            "Confidence      :",
            highest_result.get("confidence")
        )

print("\nSearch complete.")