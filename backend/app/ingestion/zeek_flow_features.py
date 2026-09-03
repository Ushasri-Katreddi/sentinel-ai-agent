"""
Sentinel AI - Zeek Flow Feature Extraction

Purpose:
--------
Converts one Zeek conn.json record into the network-flow
feature structure expected by Sentinel's ML detector.

This module is responsible ONLY for feature extraction.

It does NOT:
    - run the ML model
    - calculate threat scores
    - perform IOC lookup
    - determine severity
    - generate recommendations
    - call the LLM

Architecture:

    EvidenceForge
          |
          v
    Zeek conn.json
          |
          v
    ZeekFlowFeatureExtractor
          |
          v
    70 ML Features
          |
          v
    MLPreprocessor
          |
          v
    Random Forest
"""


# ============================================================
# IMPORTS
# ============================================================

from __future__ import annotations

import math


# ============================================================
# ZEek FLOW FEATURE EXTRACTOR
# ============================================================

class ZeekFlowFeatureExtractor:
    """
    Extract network-flow features from a Zeek conn.json record.

    The output feature names must match the exact feature names
    expected by Sentinel's trained Random Forest model.
    """

    # ========================================================
    # SAFE FLOAT CONVERSION
    # ========================================================

    @staticmethod
    def _safe_float(
        value,
        default=0.0
    ) -> float:
        """
        Safely convert a value into a float.

        If conversion fails or the value is not finite,
        return the supplied default value.
        """

        try:

            if value is None:
                return default

            result = float(value)

            if not math.isfinite(result):
                return default

            return result

        except (
            TypeError,
            ValueError
        ):

            return default

    # ========================================================
    # SAFE INTEGER CONVERSION
    # ========================================================

    @staticmethod
    def _safe_int(
        value,
        default=0
    ) -> int:
        """
        Safely convert a value into an integer.
        """

        try:

            return int(
                float(value)
            )

        except (
            TypeError,
            ValueError
        ):

            return default

    # ========================================================
    # EXTRACT
    # ========================================================

    @classmethod
    def extract(
        cls,
        record: dict
    ) -> dict:
        """
        Convert one Zeek conn.json record into the
        70-feature network-flow dictionary expected
        by the ML detector.
        """

        # ====================================================
        # BASIC CONNECTION INFORMATION
        # ====================================================

        destination_port = cls._safe_int(
            record.get(
                "id.resp_p"
            )
        )

        duration_seconds = cls._safe_float(
            record.get(
                "duration"
            )
        )

        # ----------------------------------------------------
        # Forward packets
        # ----------------------------------------------------

        total_fwd_packets = cls._safe_int(
            record.get(
                "orig_pkts"
            )
        )

        # ----------------------------------------------------
        # Backward packets
        # ----------------------------------------------------

        total_bwd_packets = cls._safe_int(
            record.get(
                "resp_pkts"
            )
        )

        # ----------------------------------------------------
        # Forward bytes
        # ----------------------------------------------------

        total_fwd_bytes = cls._safe_int(
            record.get(
                "orig_bytes"
            )
        )

        # ----------------------------------------------------
        # Backward bytes
        # ----------------------------------------------------

        total_bwd_bytes = cls._safe_int(
            record.get(
                "resp_bytes"
            )
        )

        # ====================================================
        # DERIVED BASIC VALUES
        # ====================================================

        total_packets = (
            total_fwd_packets
            + total_bwd_packets
        )

        total_bytes = (
            total_fwd_bytes
            + total_bwd_bytes
        )

        # ----------------------------------------------------
        # Prevent division by zero.
        # ----------------------------------------------------

        duration_for_rate = max(
            duration_seconds,
            0.000001
        )

        # ====================================================
        # FLOW RATES
        # ====================================================

        flow_bytes_per_second = (
            total_bytes
            / duration_for_rate
        )

        flow_packets_per_second = (
            total_packets
            / duration_for_rate
        )

        # ====================================================
        # PACKET LENGTH ESTIMATES
        # ====================================================
        #
        # Zeek conn.json gives us total bytes and packet
        # counts, but not every individual packet length.
        #
        # Therefore:
        #
        #     average packet size
        #
        # can be derived reliably.
        #
        # True min/max/std values cannot be reconstructed
        # from conn.json alone.
        #
        # We use conservative defaults for those unavailable
        # measurements instead of inventing values.
        #
        # ====================================================

        if total_fwd_packets > 0:

            fwd_packet_mean = (
                total_fwd_bytes
                / total_fwd_packets
            )

        else:

            fwd_packet_mean = 0.0

        if total_bwd_packets > 0:

            bwd_packet_mean = (
                total_bwd_bytes
                / total_bwd_packets
            )

        else:

            bwd_packet_mean = 0.0

        # ----------------------------------------------------
        # Combined packet statistics
        # ----------------------------------------------------

        if total_packets > 0:

            total_packet_mean = (
                total_bytes
                / total_packets
            )

        else:

            total_packet_mean = 0.0

        min_packet_length = min(
            fwd_packet_mean,
            bwd_packet_mean
        )

        max_packet_length = max(
            fwd_packet_mean,
            bwd_packet_mean
        )

        # ====================================================
        # ZEek CONNECTION HISTORY
        # ====================================================
        #
        # Zeek history contains characters representing
        # connection activity.
        #
        # Common indicators:
        #
        #     S -> SYN
        #     A -> ACK
        #     F -> FIN
        #     R -> RST
        #     P -> PUSH
        #     U -> URG
        #
        # ====================================================

        history = str(
            record.get(
                "history",
                ""
            )
        )

        # ----------------------------------------------------
        # SYN
        # ----------------------------------------------------

        syn_flag_count = (
            1
            if "S" in history
            else 0
        )

        # ----------------------------------------------------
        # ACK
        # ----------------------------------------------------

        ack_flag_count = (
            1
            if "A" in history
            else 0
        )

        # ----------------------------------------------------
        # FIN
        # ----------------------------------------------------

        fin_flag_count = (
            1
            if "F" in history
            else 0
        )

        # ----------------------------------------------------
        # RST
        # ----------------------------------------------------

        rst_flag_count = (
            1
            if "R" in history
            else 0
        )

        # ----------------------------------------------------
        # PSH
        # ----------------------------------------------------

        psh_flag_count = (
            1
            if "P" in history
            else 0
        )

        # ----------------------------------------------------
        # URG
        # ----------------------------------------------------

        urg_flag_count = (
            1
            if "U" in history
            else 0
        )

        # ====================================================
        # DIRECTION RATIO
        # ====================================================

        if total_fwd_packets > 0:

            down_up_ratio = (
                total_bwd_packets
                / total_fwd_packets
            )

        else:

            down_up_ratio = 0.0

        # ====================================================
        # HEADER LENGTH
        # ====================================================
        #
        # Zeek conn.json does not directly expose the exact
        # CIC-IDS header-length measurements.
        #
        # We therefore use zero instead of pretending that
        # another value represents the header length.
        #
        # ====================================================

        fwd_header_length = 0
        bwd_header_length = 0

        # ====================================================
        # SUBFLOW FEATURES
        # ====================================================

        subflow_fwd_packets = (
            total_fwd_packets
        )

        subflow_fwd_bytes = (
            total_fwd_bytes
        )

        subflow_bwd_packets = (
            total_bwd_packets
        )

        subflow_bwd_bytes = (
            total_bwd_bytes
        )

        # ====================================================
        # BUILD EXACT 70-FEATURE DICTIONARY
        # ====================================================
        #
        # IMPORTANT:
        #
        # These names correspond to the exact feature list
        # loaded from:
        #
        #     sentinel_rf_detector.joblib
        #
        # We intentionally DO NOT include:
        #
        #     Bwd PSH Flags
        #     Bwd URG Flags
        #
        # because your trained model does not expect them.
        #
        # ====================================================

        features = {

            # ------------------------------------------------
            # 01
            # ------------------------------------------------

            "Destination Port":
                destination_port,

            # ------------------------------------------------
            # 02
            # ------------------------------------------------

            "Flow Duration":
                duration_seconds,

            # ------------------------------------------------
            # 03
            # ------------------------------------------------

            "Total Fwd Packets":
                total_fwd_packets,

            # ------------------------------------------------
            # 04
            # ------------------------------------------------

            "Total Backward Packets":
                total_bwd_packets,

            # ------------------------------------------------
            # 05
            # ------------------------------------------------

            "Total Length of Fwd Packets":
                total_fwd_bytes,

            # ------------------------------------------------
            # 06
            # ------------------------------------------------

            "Total Length of Bwd Packets":
                total_bwd_bytes,

            # ------------------------------------------------
            # 07
            # ------------------------------------------------

            "Fwd Packet Length Max":
                fwd_packet_mean,

            # ------------------------------------------------
            # 08
            # ------------------------------------------------

            "Fwd Packet Length Min":
                fwd_packet_mean,

            # ------------------------------------------------
            # 09
            # ------------------------------------------------

            "Fwd Packet Length Mean":
                fwd_packet_mean,

            # ------------------------------------------------
            # 10
            # ------------------------------------------------

            "Fwd Packet Length Std":
                0.0,

            # ------------------------------------------------
            # 11
            # ------------------------------------------------

            "Bwd Packet Length Max":
                bwd_packet_mean,

            # ------------------------------------------------
            # 12
            # ------------------------------------------------

            "Bwd Packet Length Min":
                bwd_packet_mean,

            # ------------------------------------------------
            # 13
            # ------------------------------------------------

            "Bwd Packet Length Mean":
                bwd_packet_mean,

            # ------------------------------------------------
            # 14
            # ------------------------------------------------

            "Bwd Packet Length Std":
                0.0,

            # ------------------------------------------------
            # 15
            # ------------------------------------------------

            "Flow Bytes/s":
                flow_bytes_per_second,

            # ------------------------------------------------
            # 16
            # ------------------------------------------------

            "Flow Packets/s":
                flow_packets_per_second,

            # ------------------------------------------------
            # 17
            # ------------------------------------------------

            "Flow IAT Mean":
                0.0,

            # ------------------------------------------------
            # 18
            # ------------------------------------------------

            "Flow IAT Std":
                0.0,

            # ------------------------------------------------
            # 19
            # ------------------------------------------------

            "Flow IAT Max":
                0.0,

            # ------------------------------------------------
            # 20
            # ------------------------------------------------

            "Flow IAT Min":
                0.0,

            # ------------------------------------------------
            # 21
            # ------------------------------------------------

            "Fwd IAT Total":
                0.0,

            # ------------------------------------------------
            # 22
            # ------------------------------------------------

            "Fwd IAT Mean":
                0.0,

            # ------------------------------------------------
            # 23
            # ------------------------------------------------

            "Fwd IAT Std":
                0.0,

            # ------------------------------------------------
            # 24
            # ------------------------------------------------

            "Fwd IAT Max":
                0.0,

            # ------------------------------------------------
            # 25
            # ------------------------------------------------

            "Fwd IAT Min":
                0.0,

            # ------------------------------------------------
            # 26
            # ------------------------------------------------

            "Bwd IAT Total":
                0.0,

            # ------------------------------------------------
            # 27
            # ------------------------------------------------

            "Bwd IAT Mean":
                0.0,

            # ------------------------------------------------
            # 28
            # ------------------------------------------------

            "Bwd IAT Std":
                0.0,

            # ------------------------------------------------
            # 29
            # ------------------------------------------------

            "Bwd IAT Max":
                0.0,

            # ------------------------------------------------
            # 30
            # ------------------------------------------------

            "Bwd IAT Min":
                0.0,

            # ------------------------------------------------
            # 31
            # ------------------------------------------------

            "Fwd PSH Flags":
                psh_flag_count,

            # ------------------------------------------------
            # 32
            # ------------------------------------------------

            "Fwd URG Flags":
                urg_flag_count,

            # ------------------------------------------------
            # 33
            # ------------------------------------------------

            "Fwd Header Length":
                fwd_header_length,

            # ------------------------------------------------
            # 34
            # ------------------------------------------------

            "Bwd Header Length":
                bwd_header_length,

            # ------------------------------------------------
            # 35
            # ------------------------------------------------

            "Fwd Packets/s":
                total_fwd_packets
                / duration_for_rate,

            # ------------------------------------------------
            # 36
            # ------------------------------------------------

            "Bwd Packets/s":
                total_bwd_packets
                / duration_for_rate,

            # ------------------------------------------------
            # 37
            # ------------------------------------------------

            "Min Packet Length":
                min_packet_length,

            # ------------------------------------------------
            # 38
            # ------------------------------------------------

            "Max Packet Length":
                max_packet_length,

            # ------------------------------------------------
            # 39
            # ------------------------------------------------

            "Packet Length Mean":
                total_packet_mean,

            # ------------------------------------------------
            # 40
            # ------------------------------------------------

            "Packet Length Std":
                0.0,

            # ------------------------------------------------
            # 41
            # ------------------------------------------------

            "Packet Length Variance":
                0.0,

            # ------------------------------------------------
            # 42
            # ------------------------------------------------

            "FIN Flag Count":
                fin_flag_count,

            # ------------------------------------------------
            # 43
            # ------------------------------------------------

            "SYN Flag Count":
                syn_flag_count,

            # ------------------------------------------------
            # 44
            # ------------------------------------------------

            "RST Flag Count":
                rst_flag_count,

            # ------------------------------------------------
            # 45
            # ------------------------------------------------

            "PSH Flag Count":
                psh_flag_count,

            # ------------------------------------------------
            # 46
            # ------------------------------------------------

            "ACK Flag Count":
                ack_flag_count,

            # ------------------------------------------------
            # 47
            # ------------------------------------------------

            "URG Flag Count":
                urg_flag_count,

            # ------------------------------------------------
            # 48
            # ------------------------------------------------

            "CWE Flag Count":
                0,

            # ------------------------------------------------
            # 49
            # ------------------------------------------------

            "ECE Flag Count":
                0,

            # ------------------------------------------------
            # 50
            # ------------------------------------------------

            "Down/Up Ratio":
                down_up_ratio,

            # ------------------------------------------------
            # 51
            # ------------------------------------------------

            "Average Packet Size":
                total_packet_mean,

            # ------------------------------------------------
            # 52
            # ------------------------------------------------

            "Avg Fwd Segment Size":
                fwd_packet_mean,

            # ------------------------------------------------
            # 53
            # ------------------------------------------------

            "Avg Bwd Segment Size":
                bwd_packet_mean,

            # ------------------------------------------------
            # 54
            # ------------------------------------------------

            "Fwd Header Length.1":
                fwd_header_length,

            # ------------------------------------------------
            # 55
            # ------------------------------------------------

            "Subflow Fwd Packets":
                subflow_fwd_packets,

            # ------------------------------------------------
            # 56
            # ------------------------------------------------

            "Subflow Fwd Bytes":
                subflow_fwd_bytes,

            # ------------------------------------------------
            # 57
            # ------------------------------------------------

            "Subflow Bwd Packets":
                subflow_bwd_packets,

            # ------------------------------------------------
            # 58
            # ------------------------------------------------

            "Subflow Bwd Bytes":
                subflow_bwd_bytes,

            # ------------------------------------------------
            # 59
            # ------------------------------------------------

            "Init_Win_bytes_forward":
                0,

            # ------------------------------------------------
            # 60
            # ------------------------------------------------

            "Init_Win_bytes_backward":
                0,

            # ------------------------------------------------
            # 61
            # ------------------------------------------------

            "act_data_pkt_fwd":
                0,

            # ------------------------------------------------
            # 62
            # ------------------------------------------------

            "min_seg_size_forward":
                0,

            # ------------------------------------------------
            # 63
            # ------------------------------------------------

            "Active Mean":
                0.0,

            # ------------------------------------------------
            # 64
            # ------------------------------------------------

            "Active Std":
                0.0,

            # ------------------------------------------------
            # 65
            # ------------------------------------------------

            "Active Max":
                0.0,

            # ------------------------------------------------
            # 66
            # ------------------------------------------------

            "Active Min":
                0.0,

            # ------------------------------------------------
            # 67
            # ------------------------------------------------

            "Idle Mean":
                0.0,

            # ------------------------------------------------
            # 68
            # ------------------------------------------------

            "Idle Std":
                0.0,

            # ------------------------------------------------
            # 69
            # ------------------------------------------------

            "Idle Max":
                0.0,

            # ------------------------------------------------
            # 70
            # ------------------------------------------------

            "Idle Min":
                0.0,
        }

        # ====================================================
        # FINAL SAFETY CHECK
        # ====================================================
        #
        # The ML model expects exactly 70 features.
        #
        # This assertion prevents accidental schema changes
        # from silently reaching the Random Forest.
        #
        # ====================================================

        if len(features) != 70:

            raise ValueError(
                "Zeek feature extraction produced "
                f"{len(features)} features. "
                "Expected exactly 70."
            )

        return features