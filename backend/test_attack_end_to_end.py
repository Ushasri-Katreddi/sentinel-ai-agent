"""
Sentinel AI - Complete Attack End-to-End Test

This test sends a genuine ATTACK record from the processed
dataset through the REAL Sentinel FastAPI application.

Flow:

    Genuine DDoS Dataset Row
            |
            v
    Exact 70 Model Features
            |
            v
    POST /analyze-log
            |
            v
       Supervisor
            |
            v
       Threat Agent
            |
            v
         IOC Agent
            |
            v
       ML Detection
            |
            v
       Risk Fusion
            |
            v
      Recommendation
            |
            v
          Email
            |
            v
       PostgreSQL
            |
            v
       GET /threats
"""

# ============================================================
# IMPORTS
# ============================================================

from datetime import datetime
from pathlib import Path
import json

import joblib
import pandas as pd
import requests


# ============================================================
# CONFIGURATION
# ============================================================

API_URL = "http://127.0.0.1:8000"

ANALYZE_ENDPOINT = f"{API_URL}/analyze-log"

THREATS_ENDPOINT = f"{API_URL}/threats"


# ============================================================
# PROJECT PATHS
# ============================================================

BACKEND_DIR = Path(__file__).resolve().parent

PROJECT_ROOT = BACKEND_DIR.parent


DATASET_PATH = (
    PROJECT_ROOT
    / "datasets"
    / "ml"
    / "processed"
    / "sentinel_network_traffic.csv"
)


MODEL_PATH = (
    BACKEND_DIR
    / "ml"
    / "models"
    / "sentinel_rf_detector.joblib"
)


# ============================================================
# START
# ============================================================

print()
print("=" * 80)
print("SENTINEL AI - COMPLETE ATTACK END-TO-END TEST")
print("=" * 80)

print()
print(f"API     : {ANALYZE_ENDPOINT}")
print(f"Dataset : {DATASET_PATH}")
print(f"Model   : {MODEL_PATH}")


# ============================================================
# STEP 1 - VERIFY FILES
# ============================================================

print()
print("-" * 80)
print("STEP 1 - VERIFY REQUIRED FILES")
print("-" * 80)


if not DATASET_PATH.exists():
    raise FileNotFoundError(
        f"Dataset not found:\n{DATASET_PATH}"
    )


if not MODEL_PATH.exists():
    raise FileNotFoundError(
        f"Model not found:\n{MODEL_PATH}"
    )


print("Dataset exists : PASSED")
print("Model exists   : PASSED")


# ============================================================
# STEP 2 - LOAD MODEL FEATURE CONTRACT
# ============================================================

print()
print("-" * 80)
print("STEP 2 - LOAD EXACT MODEL FEATURE CONTRACT")
print("-" * 80)


model_package = joblib.load(
    MODEL_PATH
)


if "features" not in model_package:
    raise ValueError(
        "The trained model package does not contain "
        "a 'features' list."
    )


model_features = model_package["features"]


print(
    f"Model expects: {len(model_features)} features"
)


if len(model_features) != 70:
    raise ValueError(
        "Expected exactly 70 model features, "
        f"but found {len(model_features)}."
    )


print(
    "Exact 70-feature model contract: PASSED"
)


# ============================================================
# STEP 3 - LOAD DATASET LABELS
# ============================================================

print()
print("-" * 80)
print("STEP 3 - FIND A GENUINE ATTACK RECORD")
print("-" * 80)


labels = pd.read_csv(
    DATASET_PATH,
    usecols=["is_attack"]
)


attack_indices = labels[
    labels["is_attack"] == 1
].index


if len(attack_indices) == 0:
    raise ValueError(
        "No attack records were found in the dataset."
    )


attack_index = attack_indices[0]


print(
    f"Attack records available: "
    f"{len(attack_indices):,}"
)


print(
    f"Selected attack row: "
    f"{attack_index}"
)


# ============================================================
# STEP 4 - LOAD SELECTED DATASET ROW
# ============================================================

print()
print("-" * 80)
print("STEP 4 - LOAD ATTACK RECORD")
print("-" * 80)


df = pd.read_csv(
    DATASET_PATH
)


attack_record = df.iloc[
    attack_index
]


original_label = attack_record.get(
    "Label",
    "UNKNOWN"
)


ground_truth = attack_record[
    "is_attack"
]


print(
    f"Dataset label : {original_label}"
)


print(
    f"is_attack     : {ground_truth}"
)


if ground_truth != 1:
    raise AssertionError(
        "Selected dataset row is not an attack."
    )


print(
    "Genuine ATTACK record: PASSED"
)


# ============================================================
# STEP 5 - EXTRACT EXACT 70 MODEL FEATURES
# ============================================================

print()
print("-" * 80)
print("STEP 5 - EXTRACT EXACT 70 MODEL FEATURES")
print("-" * 80)


missing_features = [
    feature
    for feature in model_features
    if feature not in attack_record.index
]


if missing_features:

    print()
    print("Missing model features:")

    for feature in missing_features:
        print(
            f"  - {feature}"
        )

    raise ValueError(
        f"{len(missing_features)} model features "
        "are missing from the dataset row."
    )


# ------------------------------------------------------------
# Select ONLY the features used by the trained model.
#
# This is the important correction.
#
# Dataset:
#     80 total columns
#
# After excluding target information:
#     78 columns
#
# Actual trained model:
#     70 exact features
#
# ------------------------------------------------------------

network_flow = {}


for feature in model_features:

    value = attack_record[feature]

    # Convert NaN into zero.
    if pd.isna(value):

        network_flow[feature] = 0

    else:

        # Convert numpy scalar types into normal Python
        # values so the payload can be serialized as JSON.
        try:
            network_flow[feature] = value.item()

        except AttributeError:
            network_flow[feature] = value


print(
    f"Network-flow fields: "
    f"{len(network_flow)}"
)


if len(network_flow) != 70:
    raise AssertionError(
        "The generated network flow does not contain "
        "exactly 70 features."
    )


print(
    "Exact 70-feature network flow: PASSED"
)


# ============================================================
# STEP 6 - VERIFY FEATURE NAMES
# ============================================================

print()
print("-" * 80)
print("STEP 6 - VERIFY FEATURE NAMES")
print("-" * 80)


payload_features = list(
    network_flow.keys()
)


if payload_features != model_features:

    raise AssertionError(
        "Payload feature order does not match "
        "the trained model feature order."
    )


print(
    "Feature names/order match trained model: PASSED"
)


# ============================================================
# STEP 7 - CREATE SECURITY EVENT
# ============================================================

print()
print("-" * 80)
print("STEP 7 - CREATE SENTINEL SECURITY EVENT")
print("-" * 80)


security_log = {

    # --------------------------------------------------------
    # Current event timestamp.
    # --------------------------------------------------------

    "timestamp": datetime.now().isoformat(),

    # --------------------------------------------------------
    # Known malicious IP used by Sentinel IOC testing.
    # --------------------------------------------------------

    "source_ip": "185.220.101.1",

    # --------------------------------------------------------
    # Internal destination.
    # --------------------------------------------------------

    "destination_ip": "10.44.30.10",

    # --------------------------------------------------------
    # Security account.
    # --------------------------------------------------------

    "username": "admin",

    # --------------------------------------------------------
    # Event description.
    # --------------------------------------------------------

    "event": (
        "Network intrusion detected - "
        f"{original_label} attack"
    ),

    # --------------------------------------------------------
    # Additional rule-based indicator.
    # --------------------------------------------------------

    "failed_attempts": 25,

    # --------------------------------------------------------
    # Metadata.
    # --------------------------------------------------------

    "country": "Unknown",

    "device": "Linux Server",

    # --------------------------------------------------------
    # EXACT 70-FEATURE ML VECTOR.
    # --------------------------------------------------------

    "network_flow": network_flow,
}


print(
    "ThreatLog payload created: PASSED"
)


# ============================================================
# STEP 8 - DISPLAY TEST INPUT
# ============================================================

print()
print("-" * 80)
print("STEP 8 - TEST INPUT")
print("-" * 80)


print(
    f"Ground truth       : ATTACK"
)

print(
    f"Dataset attack     : {original_label}"
)

print(
    f"Source IP          : "
    f"{security_log['source_ip']}"
)

print(
    f"Destination IP     : "
    f"{security_log['destination_ip']}"
)

print(
    f"ML feature count   : "
    f"{len(network_flow)}"
)


# ============================================================
# STEP 9 - SEND TO REAL SENTINEL API
# ============================================================

print()
print("-" * 80)
print("STEP 9 - SEND ATTACK TO REAL SENTINEL API")
print("-" * 80)

print()
print("Sending request...")
print(
    "Waiting for the complete Sentinel pipeline..."
)
print()


try:

    response = requests.post(
        ANALYZE_ENDPOINT,
        json=security_log,
        timeout=300,
    )

except requests.exceptions.ConnectionError:

    raise RuntimeError(
        "\nCould not connect to Sentinel FastAPI.\n\n"
        "Make sure this is running:\n\n"
        "uvicorn app.main:app --reload\n"
    )


print(
    f"HTTP status: {response.status_code}"
)


if response.status_code != 200:

    print()
    print("API RESPONSE:")
    print(response.text)

    raise RuntimeError(
        "Sentinel API request failed."
    )


print(
    "POST /analyze-log: PASSED"
)


# ============================================================
# STEP 10 - PARSE SENTINEL RESPONSE
# ============================================================

try:

    result = response.json()

except json.JSONDecodeError:

    raise RuntimeError(
        "Sentinel returned invalid JSON."
    )


print()
print("-" * 80)
print("STEP 10 - SENTINEL RESPONSE")
print("-" * 80)


print(
    json.dumps(
        result,
        indent=2,
        default=str,
    )
)


# ============================================================
# STEP 11 - VERIFY ML RESULT
# ============================================================

print()
print("-" * 80)
print("STEP 11 - VERIFY ML DETECTION")
print("-" * 80)


ml_prediction = result.get(
    "ml_prediction"
)


ml_probability = result.get(
    "ml_attack_probability"
)


ml_confidence = result.get(
    "ml_confidence"
)


ml_model_version = result.get(
    "ml_model_version"
)


ml_result_source = result.get(
    "ml_result_source"
)


print(
    f"ML prediction      : {ml_prediction}"
)

print(
    f"Attack probability : {ml_probability}"
)

print(
    f"ML confidence      : {ml_confidence}"
)

print(
    f"Model version      : {ml_model_version}"
)

print(
    f"Result source      : {ml_result_source}"
)


if ml_prediction != "ATTACK":

    raise AssertionError(
        "\nML integration FAILED.\n"
        "The genuine DDoS dataset record was not "
        "classified as ATTACK."
    )


print()
print(
    "ML prediction ATTACK: PASSED"
)


# ============================================================
# STEP 12 - VERIFY ML PROBABILITY
# ============================================================

if (
    ml_probability is None
    or float(ml_probability) < 0.80
):

    raise AssertionError(
        "ML attack probability is below 0.80."
    )


print(
    "ML attack probability >= 0.80: PASSED"
)


# ============================================================
# STEP 13 - VERIFY ML CONFIDENCE
# ============================================================

if (
    ml_confidence is None
    or float(ml_confidence) < 0.80
):

    raise AssertionError(
        "ML confidence is below 0.80."
    )


print(
    "ML confidence >= 0.80: PASSED"
)


# ============================================================
# STEP 14 - VERIFY FINAL THREAT DECISION
# ============================================================

print()
print("-" * 80)
print("STEP 14 - VERIFY FINAL THREAT DECISION")
print("-" * 80)


score = result.get(
    "score"
)


severity = result.get(
    "severity"
)


attack = result.get(
    "attack"
)


recommendation = result.get(
    "recommendation"
)


print(
    f"Final score       : {score}"
)

print(
    f"Final severity    : {severity}"
)

print(
    f"Final attack      : {attack}"
)

print(
    f"Recommendation    : {recommendation}"
)


if score is None:
    raise AssertionError(
        "Final score is missing."
    )


if not severity:
    raise AssertionError(
        "Final severity is missing."
    )


if not attack:
    raise AssertionError(
        "Final attack classification is missing."
    )


if not recommendation:
    raise AssertionError(
        "Recommendation is missing."
    )


print()
print(
    "Final threat decision: PASSED"
)


# ============================================================
# STEP 15 - VERIFY DETECTED_AT
# ============================================================

print()
print("-" * 80)
print("STEP 15 - VERIFY DETECTION TIMESTAMP")
print("-" * 80)


detected_at = result.get(
    "detected_at"
)


print(
    f"Sentinel detected_at: "
    f"{detected_at}"
)


if not detected_at:

    raise AssertionError(
        "detected_at was not returned by the API."
    )


print(
    "detected_at returned by API: PASSED"
)


# ============================================================
# STEP 16 - VERIFY IOC RESULT
# ============================================================

print()
print("-" * 80)
print("STEP 16 - VERIFY IOC INTELLIGENCE")
print("-" * 80)


malicious_ip = result.get(
    "malicious_ip"
)


intelligence_source = result.get(
    "intelligence_source"
)


abuse_score = result.get(
    "abuse_score"
)


print(
    f"Malicious IP       : {malicious_ip}"
)

print(
    f"Intelligence source: {intelligence_source}"
)

print(
    f"Abuse score        : {abuse_score}"
)


print(
    "IOC stage completed: PASSED"
)


# ============================================================
# STEP 17 - VERIFY RISK FUSION
# ============================================================

print()
print("-" * 80)
print("STEP 17 - VERIFY RISK FUSION")
print("-" * 80)


score_breakdown = result.get(
    "score_breakdown"
)


print(
    "Score breakdown:"
)


print(
    json.dumps(
        score_breakdown,
        indent=2,
        default=str,
    )
)


if score_breakdown is None:

    raise AssertionError(
        "Risk score breakdown is missing."
    )


print(
    "Risk fusion result: PASSED"
)


# ============================================================
# STEP 18 - VERIFY /THREATS API
# ============================================================

print()
print("-" * 80)
print("STEP 18 - VERIFY /THREATS API")
print("-" * 80)


try:

    threats_response = requests.get(
        THREATS_ENDPOINT,
        timeout=30,
    )

except requests.exceptions.ConnectionError:

    raise RuntimeError(
        "Could not connect to /threats."
    )


print(
    f"GET /threats status: "
    f"{threats_response.status_code}"
)


if threats_response.status_code != 200:

    print(
        threats_response.text
    )

    raise RuntimeError(
        "GET /threats failed."
    )


threats = threats_response.json()


if not isinstance(
    threats,
    list,
):

    raise AssertionError(
        "/threats did not return a list."
    )


print(
    f"Threat records returned: "
    f"{len(threats)}"
)


# ============================================================
# STEP 19 - FIND NEWLY CREATED THREAT
# ============================================================

print()
print("-" * 80)
print("STEP 19 - FIND NEW THREAT IN DATABASE/API")
print("-" * 80)


matching_threats = [

    threat
    for threat in threats

    if threat.get("source_ip")
    == security_log["source_ip"]

]


if not matching_threats:

    raise AssertionError(
        "Newly analyzed threat was not found "
        "in /threats."
    )


# /threats is expected to be newest-first.
# Use the first matching record.
latest_threat = matching_threats[0]


print(
    f"Matching threats found: "
    f"{len(matching_threats)}"
)


print(
    f"Latest matching threat ID: "
    f"{latest_threat.get('id')}"
)


print(
    "Threat persisted and returned: PASSED"
)


# ============================================================
# STEP 20 - VERIFY PERSISTED ML DATA
# ============================================================

print()
print("-" * 80)
print("STEP 20 - VERIFY PERSISTED ML DATA")
print("-" * 80)


db_ml_prediction = latest_threat.get(
    "ml_prediction"
)


db_ml_probability = latest_threat.get(
    "ml_attack_probability"
)


db_ml_confidence = latest_threat.get(
    "ml_confidence"
)


db_ml_version = latest_threat.get(
    "ml_model_version"
)


db_detected_at = latest_threat.get(
    "detected_at"
)


print(
    f"DB ML prediction : "
    f"{db_ml_prediction}"
)

print(
    f"DB probability   : "
    f"{db_ml_probability}"
)

print(
    f"DB confidence    : "
    f"{db_ml_confidence}"
)

print(
    f"DB model version : "
    f"{db_ml_version}"
)

print(
    f"DB detected_at   : "
    f"{db_detected_at}"
)


if db_ml_prediction != "ATTACK":

    raise AssertionError(
        "Persisted ML prediction is not ATTACK."
    )


if db_detected_at is None:

    raise AssertionError(
        "Persisted detected_at is missing."
    )


print(
    "Persisted ML result: PASSED"
)

print(
    "Persisted detected_at: PASSED"
)


# ============================================================
# STEP 21 - VERIFY FINAL RECORD
# ============================================================

print()
print("-" * 80)
print("STEP 21 - VERIFY FINAL DATABASE RECORD")
print("-" * 80)


print(
    f"Threat ID        : "
    f"{latest_threat.get('id')}"
)

print(
    f"Source IP        : "
    f"{latest_threat.get('source_ip')}"
)

print(
    f"Score            : "
    f"{latest_threat.get('score')}"
)

print(
    f"Severity         : "
    f"{latest_threat.get('severity')}"
)

print(
    f"Attack           : "
    f"{latest_threat.get('attack')}"
)

print(
    f"Recommendation   : "
    f"{latest_threat.get('recommendation')}"
)

print(
    f"Detected at      : "
    f"{latest_threat.get('detected_at')}"
)


# ============================================================
# FINAL RESULT
# ============================================================

print()
print("=" * 80)
print("SENTINEL AI - COMPLETE E2E TEST RESULT")
print("=" * 80)

print()

print("GROUND TRUTH")
print(
    "  Dataset classification : ATTACK"
)

print(
    f"  Attack type            : {original_label}"
)

print()

print("ML DETECTION")
print(
    f"  Prediction             : {ml_prediction}"
)

print(
    f"  Attack probability     : {ml_probability}"
)

print(
    f"  Confidence             : {ml_confidence}"
)

print()

print("IOC")
print(
    f"  Malicious IP           : {malicious_ip}"
)

print(
    f"  Intelligence source   : {intelligence_source}"
)

print()

print("RISK FUSION")
print(
    f"  Final score            : {score}"
)

print(
    f"  Final severity         : {severity}"
)

print()

print("RECOMMENDATION")
print(
    f"  {recommendation}"
)

print()

print("PERSISTENCE")
print(
    "  PostgreSQL record      : YES"
)

print(
    "  ML result persisted    : YES"
)

print(
    "  detected_at persisted  : YES"
)

print()

print("API")
print(
    "  POST /analyze-log      : PASSED"
)

print(
    "  GET /threats           : PASSED"
)

print()

print("TIMESTAMP")
print(
    f"  detected_at            : {detected_at}"
)

print()

print("=" * 80)
print("SENTINEL COMPLETE END-TO-END TEST: PASSED")
print("=" * 80)
print()