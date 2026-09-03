"""
Sentinel AI - ML Threat Detector

Purpose:
--------
This module loads the trained Random Forest model and
performs inference on new network-flow data.

Responsibilities:
    1. Load the trained model.
    2. Load the feature metadata.
    3. Preprocess incoming network data.
    4. Generate BENIGN / ATTACK prediction.
    5. Calculate attack probability.
    6. Return a clean result to Sentinel.

This module does NOT:
    - calculate the existing Sentinel threat score
    - classify final severity
    - generate recommendations
    - call the LLM
    - send emails

Those responsibilities remain outside the ML detector.
"""

# ============================================================
# IMPORTS
# ============================================================

import os
import joblib

from app.utils.logger import logger

from ml.preprocess import MLPreprocessor


# ============================================================
# MODEL PATH
# ============================================================

# detector.py is located at:
#
# backend/ml/detector.py
#
# Therefore the trained model is:
#
# backend/ml/models/sentinel_rf_detector.joblib

MODEL_PATH = os.path.join(
    os.path.dirname(__file__),
    "models",
    "sentinel_rf_detector.joblib",
)


# ============================================================
# ML DETECTOR
# ============================================================

class MLThreatDetector:
    """
    Loads the trained Random Forest model and performs
    network attack detection.
    """

    def __init__(self):
        """
        Initialize the ML detector.

        The model is loaded once when the detector is created.
        """

        logger.info(
            "ML DETECTOR | Initializing ML threat detector"
        )

        # ----------------------------------------------------
        # Verify that the trained model exists.
        # ----------------------------------------------------

        if not os.path.exists(MODEL_PATH):

            raise FileNotFoundError(
                f"ML model not found:\n{MODEL_PATH}\n"
                "Run train_detector.py first."
            )

        # ----------------------------------------------------
        # Load the saved model package.
        # ----------------------------------------------------
        #
        # Remember:
        #
        # train_detector.py saved:
        #
        # {
        #     "model": trained Random Forest,
        #     "features": exact feature order,
        #     "version": "1.0",
        #     ...
        # }
        #
        # ----------------------------------------------------

        self.model_package = joblib.load(
            MODEL_PATH
        )

        # ----------------------------------------------------
        # Extract trained model.
        # ----------------------------------------------------

        self.model = self.model_package["model"]

        # ----------------------------------------------------
        # Extract exact feature order.
        # ----------------------------------------------------

        self.features = self.model_package["features"]

        # ----------------------------------------------------
        # Extract model version.
        # ----------------------------------------------------

        self.version = self.model_package.get(
            "version",
            "unknown"
        )

        # ----------------------------------------------------
        # Create preprocessor.
        # ----------------------------------------------------
        #
        # The preprocessor receives the exact feature list
        # that the model expects.
        #
        # ----------------------------------------------------

        self.preprocessor = MLPreprocessor(
            expected_features=self.features
        )

        logger.info(
            "ML DETECTOR | Model loaded successfully"
        )

        logger.info(
            f"ML DETECTOR | Model version={self.version}"
        )

        logger.info(
            f"ML DETECTOR | Expected features={len(self.features)}"
        )

    # ========================================================
    # PREDICT
    # ========================================================

    def predict(
        self,
        network_data: dict
    ) -> dict:
        """
        Predict whether network traffic is BENIGN or ATTACK.

        Parameters:
            network_data:
                Dictionary containing network-flow features.

        Returns:
            Dictionary containing:
                prediction
                attack_probability
                confidence
                model_version
        """

        logger.info(
            "ML DETECTOR | Starting prediction"
        )

        # ----------------------------------------------------
        # STEP 1
        # Preprocess incoming data.
        # ----------------------------------------------------

        features = self.preprocessor.prepare(
            network_data
        )

        logger.info(
            "ML DETECTOR | Input preprocessing completed"
        )

        # ----------------------------------------------------
        # STEP 2
        # Generate prediction.
        # ----------------------------------------------------
        #
        # Random Forest returns:
        #
        # 0 -> BENIGN
        # 1 -> ATTACK
        #
        # ----------------------------------------------------

        prediction = self.model.predict(
            features
        )[0]

        # ----------------------------------------------------
        # STEP 3
        # Generate probabilities.
        # ----------------------------------------------------
        #
        # predict_proba() gives:
        #
        # probability of BENIGN
        # probability of ATTACK
        #
        # Example:
        #
        # [0.03, 0.97]
        #
        # means:
        #
        # BENIGN = 3%
        # ATTACK = 97%
        #
        # ----------------------------------------------------

        probabilities = self.model.predict_proba(
            features
        )[0]

        benign_probability = float(
            probabilities[0]
        )

        attack_probability = float(
            probabilities[1]
        )

        # ----------------------------------------------------
        # STEP 4
        # Convert numeric prediction into readable result.
        # ----------------------------------------------------

        if int(prediction) == 1:

            prediction_label = "ATTACK"

            confidence = attack_probability

        else:

            prediction_label = "BENIGN"

            confidence = benign_probability

        # ----------------------------------------------------
        # STEP 5
        # Build clean result.
        # ----------------------------------------------------

        result = {

            # Final ML prediction.
            "prediction": prediction_label,

            # Probability that traffic is malicious.
            "attack_probability": round(
                attack_probability,
                4
            ),

            # Confidence in the selected prediction.
            "confidence": round(
                confidence,
                4
            ),

            # Individual probabilities.
            "benign_probability": round(
                benign_probability,
                4
            ),

            "model_version": self.version,
        }

        logger.info(
            f"ML DETECTOR | Prediction={prediction_label}"
        )

        logger.info(
            f"ML DETECTOR | Attack probability="
            f"{attack_probability:.4f}"
        )

        logger.info(
            f"ML DETECTOR | Confidence="
            f"{confidence:.4f}"
        )

        return result


# ============================================================
# SINGLE DETECTOR INSTANCE
# ============================================================

# We create one detector instance.
#
# This means the model is loaded once instead of loading
# the .joblib file for every prediction.
#
# This becomes important when Sentinel starts receiving
# many security events.

ml_detector = MLThreatDetector()