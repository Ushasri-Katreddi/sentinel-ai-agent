"""
Sentinel AI - ML Cache Test

Purpose:
--------
Test the ML prediction cache independently.

We verify:

1. Empty cache produces MISS
2. ML result can be stored
3. Same network flow produces HIT
4. Cached result matches original result
5. Cache can be cleared
6. Cleared cache produces MISS again
"""

# ============================================================
# PROJECT ROOT SETUP
# ============================================================

import sys
from pathlib import Path


# ------------------------------------------------------------
# This file is located at:
#
# backend/app/cache/test_ml_cache.py
#
# We add backend/ to Python's import path so that imports
# such as "from app.cache.ml_cache import MLCache" work when
# this file is executed directly.
# ------------------------------------------------------------

PROJECT_ROOT = (
    Path(__file__)
    .resolve()
    .parent
    .parent
    .parent
)


if str(PROJECT_ROOT) not in sys.path:

    sys.path.insert(
        0,
        str(PROJECT_ROOT)
    )


# ============================================================
# IMPORT CACHE
# ============================================================

from app.cache.ml_cache import MLCache


# ============================================================
# START TEST
# ============================================================

print("=" * 70)

print(
    "SENTINEL AI - ML CACHE TEST"
)

print("=" * 70)


# ============================================================
# STEP 1 - CLEAR CACHE
# ============================================================

print(
    "\n1. Clearing cache..."
)

MLCache.clear()

print(
    f"Cache size: {MLCache.size()}"
)


# ============================================================
# STEP 2 - CREATE SAMPLE NETWORK FLOW
# ============================================================

print(
    "\n2. Creating sample network flow..."
)


network_flow = {

    "Destination Port": 80,

    "Flow Duration": 120000,

    "Total Fwd Packets": 10,

    "Total Backward Packets": 8,

    "Packet Length Mean": 450.5,

    "Flow Bytes/s": 12500.0,
}


print(
    "Network flow created."
)


# ============================================================
# STEP 3 - FIRST CACHE LOOKUP
# ============================================================
#
# Nothing has been stored yet.
#
# Expected:
#
# CACHE MISS
#
# ============================================================

print(
    "\n3. Performing first cache lookup..."
)


first_result = MLCache.get(
    network_flow
)


if first_result is None:

    print(
        "First lookup: CACHE MISS - PASSED"
    )

else:

    print(
        "First lookup: UNEXPECTED CACHE HIT - FAILED"
    )


# ============================================================
# STEP 4 - CREATE SAMPLE ML RESULT
# ============================================================
#
# In the real application this result will come from our
# Random Forest ML detector.
#
# Here we are simply simulating that result.
# ============================================================

print(
    "\n4. Creating sample ML result..."
)


ml_result = {

    "prediction": "ATTACK",

    "attack_probability": 0.97,

    "confidence": 0.97,

    "model_version": "1.0",
}


print(
    "ML result created."
)


# ============================================================
# STEP 5 - STORE RESULT
# ============================================================

print(
    "\n5. Storing ML result in cache..."
)


MLCache.set(
    network_flow,
    ml_result
)


print(
    f"Cache size: {MLCache.size()}"
)


# ============================================================
# STEP 6 - SECOND CACHE LOOKUP
# ============================================================
#
# We use exactly the same network flow.
#
# Therefore the generated SHA-256 fingerprint should also
# be exactly the same.
#
# Expected:
#
# CACHE HIT
#
# ============================================================

print(
    "\n6. Performing second cache lookup..."
)


second_result = MLCache.get(
    network_flow
)


if second_result is not None:

    print(
        "Second lookup: CACHE HIT - PASSED"
    )

else:

    print(
        "Second lookup: CACHE MISS - FAILED"
    )


# ============================================================
# STEP 7 - VERIFY CACHED DATA
# ============================================================

print(
    "\n7. Verifying cached result..."
)


if second_result == ml_result:

    print(
        "Cached result matches original result - PASSED"
    )

else:

    print(
        "Cached result does NOT match original result - FAILED"
    )


# ============================================================
# STEP 8 - DISPLAY CACHED RESULT
# ============================================================

print(
    "\nCached ML result:"
)


print(
    f"Prediction          : "
    f"{second_result.get('prediction')}"
)


print(
    f"Attack probability  : "
    f"{second_result.get('attack_probability')}"
)


print(
    f"Confidence          : "
    f"{second_result.get('confidence')}"
)


print(
    f"Model version       : "
    f"{second_result.get('model_version')}"
)


# ============================================================
# STEP 9 - CLEAR CACHE
# ============================================================

print(
    "\n8. Clearing cache..."
)


MLCache.clear()


print(
    f"Cache size after clear: "
    f"{MLCache.size()}"
)


# ============================================================
# STEP 10 - VERIFY CACHE CLEAR
# ============================================================

print(
    "\n9. Verifying cache was cleared..."
)


final_result = MLCache.get(
    network_flow
)


if final_result is None:

    print(
        "Cache clear verification - PASSED"
    )

else:

    print(
        "Cache clear verification - FAILED"
    )


# ============================================================
# FINAL RESULT
# ============================================================

print(
    "\n" + "=" * 70
)

print(
    "ML CACHE TEST COMPLETE"
)

print(
    "=" * 70
)