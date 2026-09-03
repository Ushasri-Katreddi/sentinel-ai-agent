"""
Sentinel AI - ML Prediction Cache

Purpose:
--------
Store previously generated ML predictions so that
identical network-flow data does not require repeated
model inference.

Current implementation:
-----------------------
In-memory cache.

This is intentionally our first implementation.

Later production architecture:
--------------------------------
Redis / distributed cache.

Example:

    Network Flow
         ↓
    Fingerprint
         ↓
       Cache
      /     \
    HIT     MISS
    ↓         ↓
  Result    ML Model
              ↓
            Cache
"""

# ============================================================
# IMPORTS
# ============================================================

import hashlib
import json
import time

from app.utils.logger import logger


# ============================================================
# CACHE CONFIGURATION
# ============================================================

# ------------------------------------------------------------
# Maximum amount of time a cached prediction remains valid.
#
# 3600 seconds = 1 hour
#
# We use a TTL because security intelligence can become stale.
# ------------------------------------------------------------

CACHE_TTL_SECONDS = 3600


# ============================================================
# INTERNAL CACHE
# ============================================================

# ------------------------------------------------------------
# Dictionary structure:
#
# {
#     fingerprint: {
#         "timestamp": ...,
#         "result": {...}
#     }
# }
#
# ------------------------------------------------------------

_cache = {}


# ============================================================
# ML CACHE CLASS
# ============================================================

class MLCache:
    """
    Simple in-memory cache for ML predictions.
    """

    # ========================================================
    # CREATE FINGERPRINT
    # ========================================================

    @staticmethod
    def create_fingerprint(
        network_flow: dict
    ) -> str:
        """
        Create a deterministic hash for a network flow.

        Why?

        We don't want to store the entire network-flow
        dictionary as the cache key.

        Instead:

            network_flow
                  ↓
            normalized JSON
                  ↓
              SHA-256
                  ↓
             fingerprint

        The same input produces the same fingerprint.
        """

        # ----------------------------------------------------
        # Sort keys so dictionary ordering does not affect
        # the generated fingerprint.
        # ----------------------------------------------------

        normalized_flow = json.dumps(
            network_flow,
            sort_keys=True,
            default=str,
        )

        # ----------------------------------------------------
        # Generate SHA-256 fingerprint.
        # ----------------------------------------------------

        fingerprint = hashlib.sha256(
            normalized_flow.encode(
                "utf-8"
            )
        ).hexdigest()

        return fingerprint

    # ========================================================
    # GET
    # ========================================================

    @staticmethod
    def get(
        network_flow: dict
    ):
        """
        Retrieve a cached ML result.

        Returns:
            Cached result if available and valid.
            None if cache miss or expired.
        """

        fingerprint = (
            MLCache.create_fingerprint(
                network_flow
            )
        )

        # ----------------------------------------------------
        # Check whether fingerprint exists.
        # ----------------------------------------------------

        entry = _cache.get(
            fingerprint
        )

        if entry is None:

            logger.info(
                "ML CACHE | MISS"
            )

            return None

        # ----------------------------------------------------
        # Calculate cache age.
        # ----------------------------------------------------

        age = (
            time.time()
            - entry["timestamp"]
        )

        # ----------------------------------------------------
        # Check TTL.
        # ----------------------------------------------------

        if age > CACHE_TTL_SECONDS:

            logger.info(
                "ML CACHE | EXPIRED"
            )

            # Remove stale entry.
            del _cache[
                fingerprint
            ]

            return None

        # ----------------------------------------------------
        # Cache hit.
        # ----------------------------------------------------

        logger.info(
            f"ML CACHE | HIT | age={age:.2f}s"
        )

        return entry["result"]

    # ========================================================
    # SET
    # ========================================================

    @staticmethod
    def set(
        network_flow: dict,
        result: dict
    ):
        """
        Store an ML prediction in the cache.
        """

        fingerprint = (
            MLCache.create_fingerprint(
                network_flow
            )
        )

        # ----------------------------------------------------
        # Store prediction together with creation timestamp.
        # ----------------------------------------------------

        _cache[
            fingerprint
        ] = {

            "timestamp": time.time(),

            "result": result,
        }

        logger.info(
            "ML CACHE | Stored prediction"
        )

    # ========================================================
    # CLEAR
    # ========================================================

    @staticmethod
    def clear():
        """
        Clear all cached predictions.

        Useful for:
            - testing
            - model updates
            - debugging
        """

        _cache.clear()

        logger.info(
            "ML CACHE | Cache cleared"
        )

    # ========================================================
    # SIZE
    # ========================================================

    @staticmethod
    def size() -> int:
        """
        Return number of cached predictions.
        """

        return len(_cache)