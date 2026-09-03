"""
Sentinel AI - ML Threat Detection Model Training

Purpose:
--------
This script trains the first Machine Learning model for Sentinel AI.

The model learns from network traffic features and predicts:

    0 -> BENIGN traffic
    1 -> ATTACK traffic

The trained model will later be used by:

    detector.py
        ↓
    Sentinel ML Detection Node
        ↓
    Risk Analysis
        ↓
    Supervisor Agent
"""


# ============================================================
# PROJECT ROOT SETUP
# ============================================================
#
# IMPORTANT:
# This file is located at:
#
#     backend/ml/train_detector.py
#
# But our existing Sentinel application is located at:
#
#     backend/app/
#
# When Python executes this file directly, it may not know
# that "backend" is the project root.
#
# Therefore, we explicitly add backend/ to Python's import path.
#
# This fixes:
#
#     ModuleNotFoundError: No module named 'app'
#
# ============================================================

import sys
from pathlib import Path


# __file__ = backend/ml/train_detector.py
#
# .parent       = backend/ml
# .parent.parent = backend
#
PROJECT_ROOT = Path(__file__).resolve().parent.parent


# Add backend/ to Python's module search path.
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))


# ============================================================
# IMPORTS
# ============================================================

import os
import time
import joblib
import numpy as np
import pandas as pd

from sklearn.ensemble import RandomForestClassifier

from sklearn.model_selection import train_test_split

from sklearn.metrics import (
    classification_report,
    confusion_matrix,
    accuracy_score,
    roc_auc_score,
)

# Existing Sentinel logger.
#
# This import now works because backend/ was added to sys.path.
from app.utils.logger import logger


# ============================================================
# CONFIGURATION
# ============================================================

# ------------------------------------------------------------
# DATASET PATH
# ------------------------------------------------------------
#
# Our processed dataset is located at:
#
# sentinel-ai-agent/
# ├── backend/
# │   └── ml/
# │       └── train_detector.py
# │
# └── datasets/
#     └── ml/
#         └── processed/
#             └── sentinel_network_traffic.csv
#
# From backend/ml/ we go:
#
# ..        -> backend
# ../..     -> sentinel-ai-agent
#
# Then:
#
# datasets/ml/processed/sentinel_network_traffic.csv
#
# ------------------------------------------------------------

DATASET_PATH = os.path.abspath(
    os.path.join(
        os.path.dirname(__file__),
        "..",
        "..",
        "datasets",
        "ml",
        "processed",
        "sentinel_network_traffic.csv",
    )
)


# ============================================================
# MODEL DIRECTORY
# ============================================================

# Trained models will be stored inside:
#
# backend/ml/models/
#
MODEL_DIR = os.path.join(
    os.path.dirname(__file__),
    "models",
)


# ============================================================
# FINAL MODEL PATH
# ============================================================

# This is the actual model file that detector.py will later load.
#
# Example:
#
# backend/ml/models/
#     sentinel_rf_detector.joblib
#
MODEL_PATH = os.path.join(
    MODEL_DIR,
    "sentinel_rf_detector.joblib",
)


# ============================================================
# TRAINING SETTINGS
# ============================================================

# Our dataset contains more than 2.5 million rows.
#
# We don't need to use every row for our first baseline model.
#
# A 400,000-row stratified sample:
#
# - makes training faster
# - reduces memory usage
# - preserves BENIGN/ATTACK proportions
#
# Later we can experiment with larger datasets.
MAX_TRAINING_ROWS = 400_000


# Random seed.
#
# This makes our experiment reproducible.
#
# If we run the same training process again,
# we should get approximately the same result.
RANDOM_STATE = 42


# ============================================================
# LOAD DATASET
# ============================================================

def load_dataset():
    """
    Load the processed Sentinel network traffic dataset.
    """

    print("=" * 70)
    print("SENTINEL AI - ML MODEL TRAINING")
    print("=" * 70)

    print("\nLoading dataset:")
    print(DATASET_PATH)

    # --------------------------------------------------------
    # Verify that the dataset actually exists.
    # --------------------------------------------------------

    if not os.path.exists(DATASET_PATH):

        raise FileNotFoundError(
            f"\nDataset not found:\n{DATASET_PATH}\n"
            "\nPlease make sure the processed dataset exists."
        )

    # --------------------------------------------------------
    # Load CSV using pandas.
    # --------------------------------------------------------

    df = pd.read_csv(DATASET_PATH)

    print("\nDataset loaded successfully.")

    print(f"Rows    : {df.shape[0]:,}")
    print(f"Columns : {df.shape[1]}")

    return df


# ============================================================
# PREPARE FEATURES
# ============================================================

def prepare_features(df):
    """
    Prepare X (features) and y (target).

    X:
        Network traffic features.

    y:
        0 = BENIGN
        1 = ATTACK
    """

    print("\n" + "=" * 70)
    print("PREPARING FEATURES")
    print("=" * 70)

    # --------------------------------------------------------
    # TARGET COLUMN
    # --------------------------------------------------------

    target_column = "is_attack"

    if target_column not in df.columns:

        raise ValueError(
            f"Target column '{target_column}' not found."
        )

    # --------------------------------------------------------
    # CONVERT TARGET TO NUMERIC
    # --------------------------------------------------------
    #
    # Our processed dataset currently contains:
    #
    # BENIGN -> 0
    # ATTACK -> 1
    #
    # --------------------------------------------------------

    if df[target_column].dtype == object:

        df[target_column] = (
            df[target_column]
            .map(
                {
                    "BENIGN": 0,
                    "ATTACK": 1,
                }
            )
        )

    # --------------------------------------------------------
    # Remove rows where target conversion failed.
    # --------------------------------------------------------

    df = df.dropna(
        subset=[target_column]
    )

    # --------------------------------------------------------
    # Separate target from features.
    # --------------------------------------------------------

    y = df[target_column].astype(int)

    X = df.drop(
        columns=[target_column]
    )

    # --------------------------------------------------------
    # REMOVE ORIGINAL LABEL COLUMN
    # --------------------------------------------------------
    #
    # This is extremely important.
    #
    # "Label" contains the original attack class:
    #
    # DoS Hulk
    # DDoS
    # PortScan
    # BENIGN
    # etc.
    #
    # If we give Label to the model, the model would effectively
    # be given the answer.
    #
    # This is called TARGET LEAKAGE.
    #
    # Therefore we remove it.
    #
    # --------------------------------------------------------

    if "Label" in X.columns:

        X = X.drop(
            columns=["Label"]
        )

        print(
            "\nRemoved target-leaking column: Label"
        )

    # --------------------------------------------------------
    # KEEP ONLY NUMERIC FEATURES
    # --------------------------------------------------------
    #
    # Random Forest expects numerical input.
    #
    # Therefore we ignore any remaining non-numeric columns.
    #
    # --------------------------------------------------------

    numeric_columns = X.select_dtypes(
        include=[np.number]
    ).columns

    X = X[numeric_columns]

    print(
        f"\nNumeric features available: "
        f"{len(numeric_columns)}"
    )

    # --------------------------------------------------------
    # REPLACE INFINITE VALUES
    # --------------------------------------------------------
    #
    # Network datasets can sometimes contain:
    #
    # inf
    # -inf
    #
    # These values can cause ML algorithms to fail.
    #
    # --------------------------------------------------------

    X = X.replace(
        [np.inf, -np.inf],
        np.nan
    )

    # --------------------------------------------------------
    # FILL MISSING VALUES
    # --------------------------------------------------------
    #
    # Our dataset was already cleaned.
    #
    # This is an additional safety layer.
    #
    # --------------------------------------------------------

    X = X.fillna(0)

    # --------------------------------------------------------
    # REMOVE CONSTANT FEATURES
    # --------------------------------------------------------
    #
    # A constant feature has the same value for every row.
    #
    # Such a feature cannot help the model distinguish
    # BENIGN traffic from ATTACK traffic.
    #
    # --------------------------------------------------------

    constant_columns = [
        column
        for column in X.columns
        if X[column].nunique() <= 1
    ]

    if constant_columns:

        print(
            "\nRemoving constant features:"
        )

        for column in constant_columns:

            print(
                f" - {column}"
            )

        X = X.drop(
            columns=constant_columns
        )

    print(
        f"\nFinal feature count: "
        f"{X.shape[1]}"
    )

    # --------------------------------------------------------
    # TARGET DISTRIBUTION
    # --------------------------------------------------------

    print("\nTarget distribution:")

    print(
        y.value_counts()
    )

    print("\nTarget percentages:")

    print(
        (
            y.value_counts(
                normalize=True
            )
            * 100
        ).round(2)
    )

    return X, y


# ============================================================
# CREATE TRAINING SAMPLE
# ============================================================

def create_training_sample(X, y):
    """
    Create a stratified training sample.

    Our dataset is heavily imbalanced:

        BENIGN > ATTACK

    Stratified sampling preserves approximately the same
    BENIGN/ATTACK ratio in the sample.
    """

    print("\n" + "=" * 70)
    print("CREATING TRAINING SAMPLE")
    print("=" * 70)

    total_rows = len(X)

    # --------------------------------------------------------
    # If dataset is already small enough,
    # use the complete dataset.
    # --------------------------------------------------------

    if total_rows <= MAX_TRAINING_ROWS:

        print(
            f"\nDataset contains "
            f"{total_rows:,} rows."
        )

        print(
            "Using complete dataset."
        )

        return X, y

    # --------------------------------------------------------
    # Stratified sampling
    # --------------------------------------------------------

    print(
        f"\nDataset contains "
        f"{total_rows:,} rows."
    )

    print(
        f"Sampling "
        f"{MAX_TRAINING_ROWS:,} rows."
    )

    # train_test_split is being used here only as a convenient
    # way to create a stratified sample.
    #
    # We will later perform another proper train/test split.
    X_sample, _, y_sample, _ = train_test_split(
        X,
        y,
        train_size=MAX_TRAINING_ROWS,
        stratify=y,
        random_state=RANDOM_STATE,
    )

    print(
        f"Training sample created: "
        f"{len(X_sample):,} rows"
    )

    print(
        "\nSample target distribution:"
    )

    print(
        y_sample.value_counts()
    )

    return X_sample, y_sample


# ============================================================
# TRAIN MODEL
# ============================================================

def train_model(X_train, y_train):
    """
    Train the Random Forest classifier.

    Random Forest is our first baseline because:

    - It handles nonlinear relationships.
    - It works well with tabular cybersecurity data.
    - It does not require feature scaling.
    - It provides feature importance.
    - It is relatively easy to explain.
    """

    print("\n" + "=" * 70)
    print("TRAINING RANDOM FOREST")
    print("=" * 70)

    print("\nTraining model...")

    start_time = time.time()

    # --------------------------------------------------------
    # CREATE RANDOM FOREST
    # --------------------------------------------------------

    model = RandomForestClassifier(

        # Number of decision trees.
        n_estimators=100,

        # Limit tree depth to control model size
        # and reduce unnecessary complexity.
        max_depth=20,

        # Minimum samples required in a leaf.
        min_samples_leaf=2,

        # Helps deal with BENIGN/ATTACK class imbalance.
        class_weight="balanced_subsample",

        # Use all available CPU cores.
        n_jobs=-1,

        # Reproducible training.
        random_state=RANDOM_STATE,
    )

    # --------------------------------------------------------
    # TRAIN
    # --------------------------------------------------------

    model.fit(
        X_train,
        y_train
    )

    training_time = time.time() - start_time

    print(
        f"\nTraining completed in "
        f"{training_time:.2f} seconds."
    )

    return model


# ============================================================
# EVALUATE MODEL
# ============================================================

def evaluate_model(model, X_test, y_test):
    """
    Evaluate the trained model using unseen test data.
    """

    print("\n" + "=" * 70)
    print("MODEL EVALUATION")
    print("=" * 70)

    # --------------------------------------------------------
    # PREDICTIONS
    # --------------------------------------------------------

    predictions = model.predict(
        X_test
    )

    # Probability of class 1 = ATTACK.
    #
    # We will later use this probability as the ML confidence
    # score in Sentinel.
    probabilities = model.predict_proba(
        X_test
    )[:, 1]

    # --------------------------------------------------------
    # ACCURACY
    # --------------------------------------------------------

    accuracy = accuracy_score(
        y_test,
        predictions
    )

    print(
        f"\nAccuracy: "
        f"{accuracy:.4f}"
    )

    # --------------------------------------------------------
    # ROC-AUC
    # --------------------------------------------------------

    auc = roc_auc_score(
        y_test,
        probabilities
    )

    print(
        f"ROC-AUC : "
        f"{auc:.4f}"
    )

    # --------------------------------------------------------
    # CLASSIFICATION REPORT
    # --------------------------------------------------------

    print(
        "\nClassification Report:"
    )

    print(
        classification_report(
            y_test,
            predictions,
            target_names=[
                "BENIGN",
                "ATTACK",
            ],
        )
    )

    # --------------------------------------------------------
    # CONFUSION MATRIX
    # --------------------------------------------------------

    print(
        "Confusion Matrix:"
    )

    print(
        confusion_matrix(
            y_test,
            predictions
        )
    )

    return accuracy, auc


# ============================================================
# FEATURE IMPORTANCE
# ============================================================

def display_feature_importance(
    model,
    feature_names
):
    """
    Display the most important network features.

    This helps us understand which network traffic
    characteristics the model considers useful for
    detecting attacks.
    """

    print("\n" + "=" * 70)
    print("TOP ML FEATURES")
    print("=" * 70)

    # --------------------------------------------------------
    # Extract feature importance from Random Forest.
    # --------------------------------------------------------

    importance = pd.Series(
        model.feature_importances_,
        index=feature_names
    )

    # --------------------------------------------------------
    # Sort from most important to least important.
    # --------------------------------------------------------

    importance = importance.sort_values(
        ascending=False
    )

    print(
        "\nTop 20 features:\n"
    )

    print(
        importance.head(20)
    )


# ============================================================
# SAVE MODEL
# ============================================================

def save_model(
    model,
    feature_names
):
    """
    Save the trained model and feature information.

    We save both because detector.py MUST use exactly
    the same feature order that was used during training.
    """

    print("\n" + "=" * 70)
    print("SAVING MODEL")
    print("=" * 70)

    # --------------------------------------------------------
    # Create model directory if it doesn't exist.
    # --------------------------------------------------------

    os.makedirs(
        MODEL_DIR,
        exist_ok=True
    )

    # --------------------------------------------------------
    # Package model + metadata.
    # --------------------------------------------------------

    model_package = {

        # Actual trained Random Forest.
        "model": model,

        # Exact feature order used during training.
        "features": list(feature_names),

        # Model version.
        "version": "1.0",

        # Target mapping.
        "target_mapping": {
            "BENIGN": 0,
            "ATTACK": 1,
        },

        # Algorithm information.
        "algorithm": "RandomForestClassifier",

        # Training seed.
        "random_state": RANDOM_STATE,
    }

    # --------------------------------------------------------
    # Save using joblib.
    # --------------------------------------------------------

    joblib.dump(
        model_package,
        MODEL_PATH
    )

    print(
        "\nModel saved successfully:"
    )

    print(
        MODEL_PATH
    )


# ============================================================
# MAIN TRAINING PIPELINE
# ============================================================

def main():

    # --------------------------------------------------------
    # STEP 1
    # Load dataset
    # --------------------------------------------------------

    df = load_dataset()

    # --------------------------------------------------------
    # STEP 2
    # Prepare features
    # --------------------------------------------------------

    X, y = prepare_features(
        df
    )

    # --------------------------------------------------------
    # STEP 3
    # Create manageable training sample
    # --------------------------------------------------------

    X, y = create_training_sample(
        X,
        y
    )

    # --------------------------------------------------------
    # STEP 4
    # Split into train/test
    # --------------------------------------------------------
    #
    # 80% -> training
    # 20% -> testing
    #
    # The test set is NOT used for training.
    #
    # This allows us to evaluate how well the model
    # performs on unseen network traffic.
    #
    # --------------------------------------------------------

    print("\n" + "=" * 70)
    print("TRAIN / TEST SPLIT")
    print("=" * 70)

    X_train, X_test, y_train, y_test = train_test_split(
        X,
        y,

        # 20% reserved for testing.
        test_size=0.20,

        # Preserve BENIGN/ATTACK ratio.
        stratify=y,

        # Reproducibility.
        random_state=RANDOM_STATE,
    )

    print(
        f"\nTraining rows: "
        f"{len(X_train):,}"
    )

    print(
        f"Testing rows : "
        f"{len(X_test):,}"
    )

    # --------------------------------------------------------
    # STEP 5
    # Train model
    # --------------------------------------------------------

    model = train_model(
        X_train,
        y_train
    )

    # --------------------------------------------------------
    # STEP 6
    # Evaluate model
    # --------------------------------------------------------

    evaluate_model(
        model,
        X_test,
        y_test
    )

    # --------------------------------------------------------
    # STEP 7
    # Show important features
    # --------------------------------------------------------

    display_feature_importance(
        model,
        X.columns
    )

    # --------------------------------------------------------
    # STEP 8
    # Save trained model
    # --------------------------------------------------------

    save_model(
        model,
        X.columns
    )

    # --------------------------------------------------------
    # DONE
    # --------------------------------------------------------

    print("\n" + "=" * 70)
    print("SENTINEL AI ML TRAINING COMPLETE")
    print("=" * 70)

    print(
        "\nNext stage:"
    )

    print(
        "Connect the saved model to detector.py"
    )


# ============================================================
# SCRIPT ENTRY POINT
# ============================================================

if __name__ == "__main__":

    main()