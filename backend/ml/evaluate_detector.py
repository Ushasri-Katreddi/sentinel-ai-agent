"""
Sentinel AI - ML Detector Evaluation

Purpose:
--------
Evaluate the already-trained Random Forest detector on
a large set of unseen network-flow records.

IMPORTANT:
This script DOES NOT train the model.

It:
    1. Loads the trained model.
    2. Loads unseen dataset records.
    3. Prepares the records.
    4. Runs ML predictions.
    5. Calculates security-focused metrics.
    6. Displays the confusion matrix.

Why this matters:
-----------------
A model that works on two examples is not enough.

We need to understand how it behaves across thousands
of network-flow records.
"""

# ============================================================
# PROJECT ROOT SETUP
# ============================================================

import sys
from pathlib import Path


# This file is located at:
#
# backend/ml/evaluate_detector.py
#
# Therefore:
#
# parent        -> backend/ml
# parent.parent -> backend

PROJECT_ROOT = (
    Path(__file__)
    .resolve()
    .parent
    .parent
)


# Add backend/ to Python's import path.
if str(PROJECT_ROOT) not in sys.path:

    sys.path.insert(
        0,
        str(PROJECT_ROOT)
    )


# ============================================================
# IMPORTS
# ============================================================

import numpy as np
import pandas as pd

from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    roc_auc_score,
    confusion_matrix,
    classification_report,
)

from ml.detector import ml_detector


# ============================================================
# CONFIGURATION
# ============================================================

DATASET_PATH = (
    PROJECT_ROOT.parent
    / "datasets"
    / "ml"
    / "processed"
    / "sentinel_network_traffic.csv"
)


# ------------------------------------------------------------
# Number of records used for evaluation.
#
# We don't need all 2.5M records for this first evaluation.
#
# 100,000 gives us a substantial evaluation set while keeping
# the process reasonably manageable.
# ------------------------------------------------------------

EVALUATION_ROWS = 100_000


# ============================================================
# LOAD DATASET
# ============================================================

def load_evaluation_data():
    """
    Load a large evaluation sample from the dataset.
    """

    print("=" * 70)
    print("SENTINEL AI - ML DETECTOR EVALUATION")
    print("=" * 70)

    print(
        "\nDataset:"
    )

    print(
        DATASET_PATH
    )

    if not DATASET_PATH.exists():

        raise FileNotFoundError(
            f"\nDataset not found:\n{DATASET_PATH}"
        )

    print(
        "\nLoading evaluation data..."
    )

    # --------------------------------------------------------
    # Read a manageable evaluation set.
    # --------------------------------------------------------

    df = pd.read_csv(
        DATASET_PATH,
        nrows=EVALUATION_ROWS
    )

    print(
        f"\nLoaded "
        f"{len(df):,} records."
    )

    return df


# ============================================================
# PREPARE FEATURES
# ============================================================

def prepare_data(df):
    """
    Separate target labels from network-flow features.

    The target is kept separately because we need it to
    compare the model's predictions against the actual answer.
    """

    print(
        "\n" + "=" * 70
    )

    print(
        "PREPARING EVALUATION DATA"
    )

    print(
        "=" * 70
    )

    # --------------------------------------------------------
    # Store the actual target.
    # --------------------------------------------------------

    y_true = df[
        "is_attack"
    ].astype(int)

    # --------------------------------------------------------
    # Remove target/leakage columns.
    # --------------------------------------------------------

    X = df.drop(
        columns=[
            "is_attack",
            "Label",
        ],
        errors="ignore"
    )

    # --------------------------------------------------------
    # Keep only numeric columns.
    # --------------------------------------------------------

    X = X.select_dtypes(
        include=[np.number]
    )

    # --------------------------------------------------------
    # Replace infinite values.
    # --------------------------------------------------------

    X = X.replace(
        [np.inf, -np.inf],
        np.nan
    )

    # --------------------------------------------------------
    # Replace missing values.
    # --------------------------------------------------------

    X = X.fillna(0)

    print(
        f"Evaluation features: "
        f"{X.shape[1]}"
    )

    print(
        "\nActual target distribution:"
    )

    print(
        y_true.value_counts()
    )

    return X, y_true


# ============================================================
# ALIGN FEATURES WITH MODEL
# ============================================================

def align_features(X):
    """
    Make sure evaluation features exactly match the features
    used when the Random Forest was trained.

    This is one of the most important safety checks in our
    ML pipeline.
    """

    print(
        "\n" + "=" * 70
    )

    print(
        "ALIGNING FEATURES"
    )

    print(
        "=" * 70
    )

    expected_features = (
        ml_detector.features
    )

    # --------------------------------------------------------
    # Check for missing expected features.
    # --------------------------------------------------------

    missing_features = [
        feature
        for feature in expected_features
        if feature not in X.columns
    ]

    if missing_features:

        raise ValueError(
            "Evaluation data is missing "
            "required model features:\n"
            + "\n".join(
                missing_features
            )
        )

    # --------------------------------------------------------
    # Reorder columns exactly as during training.
    # --------------------------------------------------------

    X = X.reindex(
        columns=expected_features
    )

    print(
        f"Final evaluation feature count: "
        f"{X.shape[1]}"
    )

    return X


# ============================================================
# RUN MODEL
# ============================================================

def run_predictions(X):
    """
    Generate predictions and attack probabilities.
    """

    print(
        "\n" + "=" * 70
    )

    print(
        "RUNNING ML PREDICTIONS"
    )

    print(
        "=" * 70
    )

    print(
        "\nRunning predictions..."
    )

    # --------------------------------------------------------
    # Prediction:
    #
    # 0 -> BENIGN
    # 1 -> ATTACK
    # --------------------------------------------------------

    predictions = (
        ml_detector.model
        .predict(X)
    )

    # --------------------------------------------------------
    # Probability of ATTACK.
    # --------------------------------------------------------

    probabilities = (
        ml_detector.model
        .predict_proba(X)[:, 1]
    )

    print(
        "Predictions completed."
    )

    return predictions, probabilities


# ============================================================
# CALCULATE METRICS
# ============================================================

def calculate_metrics(
    y_true,
    predictions,
    probabilities
):
    """
    Calculate classification metrics.

    We especially care about:

        Recall
        False negatives
        False positives

    because this is a cybersecurity detector.
    """

    print(
        "\n" + "=" * 70
    )

    print(
        "MODEL PERFORMANCE"
    )

    print(
        "=" * 70
    )

    # --------------------------------------------------------
    # Accuracy
    # --------------------------------------------------------

    accuracy = accuracy_score(
        y_true,
        predictions
    )

    # --------------------------------------------------------
    # Precision
    # --------------------------------------------------------

    precision = precision_score(
        y_true,
        predictions,
        zero_division=0
    )

    # --------------------------------------------------------
    # Recall
    # --------------------------------------------------------

    recall = recall_score(
        y_true,
        predictions,
        zero_division=0
    )

    # --------------------------------------------------------
    # F1 score
    # --------------------------------------------------------

    f1 = f1_score(
        y_true,
        predictions,
        zero_division=0
    )

    # --------------------------------------------------------
    # ROC-AUC
    # --------------------------------------------------------

    auc = roc_auc_score(
        y_true,
        probabilities
    )

    # --------------------------------------------------------
    # Display
    # --------------------------------------------------------

    print(
        f"\nAccuracy : {accuracy:.4f}"
    )

    print(
        f"Precision: {precision:.4f}"
    )

    print(
        f"Recall   : {recall:.4f}"
    )

    print(
        f"F1 Score : {f1:.4f}"
    )

    print(
        f"ROC-AUC  : {auc:.4f}"
    )

    return (
        accuracy,
        precision,
        recall,
        f1,
        auc
    )


# ============================================================
# CONFUSION MATRIX
# ============================================================

def display_confusion_matrix(
    y_true,
    predictions
):
    """
    Display the confusion matrix and derive:

        True Negatives
        False Positives
        False Negatives
        True Positives
    """

    print(
        "\n" + "=" * 70
    )

    print(
        "CONFUSION MATRIX"
    )

    print(
        "=" * 70
    )

    matrix = confusion_matrix(
        y_true,
        predictions
    )

    print(
        "\n                 Predicted"
    )

    print(
        "              BENIGN  ATTACK"
    )

    print(
        f"Actual BENIGN  "
        f"{matrix[0][0]:7d}  "
        f"{matrix[0][1]:6d}"
    )

    print(
        f"Actual ATTACK  "
        f"{matrix[1][0]:7d}  "
        f"{matrix[1][1]:6d}"
    )

    # --------------------------------------------------------
    # Extract values.
    # --------------------------------------------------------

    true_negative = matrix[0][0]

    false_positive = matrix[0][1]

    false_negative = matrix[1][0]

    true_positive = matrix[1][1]

    print(
        "\nInterpretation:"
    )

    print(
        f"True Negatives  : {true_negative:,}"
    )

    print(
        f"False Positives : {false_positive:,}"
    )

    print(
        f"False Negatives : {false_negative:,}"
    )

    print(
        f"True Positives  : {true_positive:,}"
    )

    # --------------------------------------------------------
    # Security-specific interpretation.
    # --------------------------------------------------------

    print(
        "\nSecurity interpretation:"
    )

    print(
        "False Positive = BENIGN traffic incorrectly "
        "flagged as ATTACK."
    )

    print(
        "False Negative = ATTACK traffic incorrectly "
        "classified as BENIGN."
    )

    return matrix


# ============================================================
# CLASSIFICATION REPORT
# ============================================================

def display_classification_report(
    y_true,
    predictions
):
    """
    Display detailed precision, recall and F1 metrics
    for both BENIGN and ATTACK classes.
    """

    print(
        "\n" + "=" * 70
    )

    print(
        "CLASSIFICATION REPORT"
    )

    print(
        "=" * 70
    )

    report = classification_report(
        y_true,
        predictions,
        target_names=[
            "BENIGN",
            "ATTACK",
        ],
        zero_division=0
    )

    print(
        "\n"
        + report
    )


# ============================================================
# MAIN
# ============================================================

def main():

    # --------------------------------------------------------
    # STEP 1
    # Load evaluation dataset.
    # --------------------------------------------------------

    df = load_evaluation_data()

    # --------------------------------------------------------
    # STEP 2
    # Prepare X and y.
    # --------------------------------------------------------

    X, y_true = prepare_data(
        df
    )

    # --------------------------------------------------------
    # STEP 3
    # Align features with trained model.
    # --------------------------------------------------------

    X = align_features(
        X
    )

    # --------------------------------------------------------
    # STEP 4
    # Generate predictions.
    # --------------------------------------------------------

    predictions, probabilities = (
        run_predictions(X)
    )

    # --------------------------------------------------------
    # STEP 5
    # Calculate metrics.
    # --------------------------------------------------------

    calculate_metrics(
        y_true,
        predictions,
        probabilities
    )

    # --------------------------------------------------------
    # STEP 6
    # Confusion matrix.
    # --------------------------------------------------------

    display_confusion_matrix(
        y_true,
        predictions
    )

    # --------------------------------------------------------
    # STEP 7
    # Detailed report.
    # --------------------------------------------------------

    display_classification_report(
        y_true,
        predictions
    )

    # --------------------------------------------------------
    # DONE
    # --------------------------------------------------------

    print(
        "\n" + "=" * 70
    )

    print(
        "ML DETECTOR EVALUATION COMPLETE"
    )

    print(
        "=" * 70
    )


# ============================================================
# SCRIPT ENTRY POINT
# ============================================================

if __name__ == "__main__":

    main()