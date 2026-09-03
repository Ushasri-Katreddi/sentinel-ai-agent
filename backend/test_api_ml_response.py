import json
import requests

from app.ingestion.evidenceforge_adapter import EvidenceForgeAdapter


# ============================================================
# CONFIGURATION
# ============================================================

DATASET_PATH = (
    r"C:\Users\KASI\EvidenceForge\output\data"
    r"\ZEEK-BO-CORE\conn.json"
)

API_URL = "http://127.0.0.1:8000/analyze-log"


# ============================================================
# LOAD ZEEK DATA
# ============================================================

with open(DATASET_PATH, "r", encoding="utf-8") as file:
    records = [
        json.loads(line)
        for line in file
        if line.strip()
    ]


# ============================================================
# SELECT ONE ZEEK FLOW
# ============================================================

record = next(
    r
    for r in records
    if r.get("id.orig_h") == "175.29.181.188"
    and r.get("id.resp_h") == "10.44.30.10"
    and r.get("id.resp_p") == 3389
    and r.get("conn_state") == "S0"
)


# ============================================================
# CONVERT ZEEK FLOW INTO SENTINEL EVENT
# ============================================================

event = EvidenceForgeAdapter.normalize_conn_event(record)


# ============================================================
# SEND TO FASTAPI
# ============================================================

payload = event.model_dump(mode="json")

print("=" * 80)
print("SENTINEL AI - END-TO-END API TEST")
print("=" * 80)

print("\nSending event:")
print("Source      :", event.source_ip)
print("Destination :", event.destination_ip)
print("Port        :", record.get("id.resp_p"))
print("Protocol    :", record.get("proto"))
print("State       :", record.get("conn_state"))

print("\nCalling:")
print(API_URL)

response = requests.post(
    API_URL,
    json=payload,
    timeout=120,
)


# ============================================================
# CHECK RESPONSE
# ============================================================

print("\nHTTP Status:", response.status_code)

response.raise_for_status()

result = response.json()


# ============================================================
# DISPLAY FINAL RESULT
# ============================================================

print("\n")
print("=" * 80)
print("API RESPONSE")
print("=" * 80)

print("Final Score        :", result.get("score"))
print("Severity           :", result.get("severity"))
print("Attack             :", result.get("attack"))
print("Confidence         :", result.get("confidence"))
print("Recommendation     :", result.get("recommendation"))

print("\n")
print("-" * 80)
print("IOC ANALYSIS")
print("-" * 80)

print("Malicious IP       :", result.get("malicious_ip"))
print("Abuse Score        :", result.get("abuse_score"))
print("Country            :", result.get("country"))
print("ISP                :", result.get("isp"))
print("Intelligence Source:", result.get("intelligence_source"))

print("\n")
print("-" * 80)
print("ML ANALYSIS")
print("-" * 80)

print("Prediction         :", result.get("ml_prediction"))
print("Attack Probability :", result.get("ml_attack_probability"))
print("ML Confidence      :", result.get("ml_confidence"))
print("Model Version      :", result.get("ml_model_version"))
print("Result Source      :", result.get("ml_result_source"))

print("\n")
print("-" * 80)
print("RISK FUSION")
print("-" * 80)

print("Score Breakdown    :", result.get("score_breakdown"))

print("\n")
print("=" * 80)
print("END-TO-END API TEST COMPLETE")
print("=" * 80)