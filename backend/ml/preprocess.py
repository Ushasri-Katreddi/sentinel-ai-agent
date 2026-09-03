"""
Sentinel AI - ML Preprocessing

Purpose:
--------
Prepare incoming network-flow data so that it can be
passed safely to the trained Random Forest model.

IMPORTANT:
The preprocessing performed during inference must match
the preprocessing used during training.
"""

# ============================================================
# IMPORTS
# ============================================================

import numpy as np
import pandas as pd


# ============================================================
# PREPROCESSOR
# ============================================================

class MLPreprocessor:
    """
    Handles preprocessing of network traffic before
    ML prediction.
    """

    def __init__(self, expected_features):
        """
        expected_features:
            The exact feature order used during model training.

        This comes from the metadata saved inside:

            sentinel_rf_detector.joblib
        """

        self.expected_features = expected_features

    # ========================================================
    # PREPARE INPUT
    # ========================================================

    def prepare(self, network_data: dict) -> pd.DataFrame:
        """
        Convert incoming network data into the exact
        DataFrame structure expected by the ML model.
        """

        # ----------------------------------------------------
        # Convert dictionary into a DataFrame.
        # ----------------------------------------------------

        df = pd.DataFrame(
            [network_data]
        )

        # ----------------------------------------------------
        # Remove fields that were NOT used during training.
        # ----------------------------------------------------

        #
        # Label is the original attack name.
        #
        # We must never allow it into inference because
        # it was removed during training.
        #

        if "Label" in df.columns:

            df = df.drop(
                columns=["Label"]
            )

        # ----------------------------------------------------
        # Keep only the features expected by the model.
        # ----------------------------------------------------

        #
        # Reindex is extremely important.
        #
        # It guarantees that the columns appear in EXACTLY
        # the same order as during training.
        #

        df = df.reindex(
            columns=self.expected_features
        )

        # ----------------------------------------------------
        # Convert everything to numeric.
        # ----------------------------------------------------

        #
        # If a value cannot be converted,
        # pandas produces NaN.
        #

        for column in df.columns:

            df[column] = pd.to_numeric(
                df[column],
                errors="coerce"
            )

        # ----------------------------------------------------
        # Replace infinite values.
        # ----------------------------------------------------

        df = df.replace(
            [np.inf, -np.inf],
            np.nan
        )

        # ----------------------------------------------------
        # Handle missing values.
        # ----------------------------------------------------

        #
        # For our first baseline inference layer,
        # missing values are replaced with 0.
        #
        # Later we will improve this by storing the exact
        # training medians and using them here.
        #

        df = df.fillna(0)

        return df