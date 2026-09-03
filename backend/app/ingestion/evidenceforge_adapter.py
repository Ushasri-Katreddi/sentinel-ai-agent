"""
Sentinel AI - EvidenceForge Adapter

Purpose:
--------
Converts one EvidenceForge Zeek network log into
Sentinel's canonical SecurityEvent format.

This adapter is responsible ONLY for normalization.

It does NOT:
    - calculate threat scores
    - perform IOC lookup
    - run ML
    - determine severity
    - generate recommendations
    - call the LLM
"""

from datetime import datetime, timezone

from app.models.security_event import SecurityEvent
from app.ingestion.zeek_flow_features import ZeekFlowFeatureExtractor


class EvidenceForgeAdapter:
    """
    Converts EvidenceForge records into Sentinel SecurityEvents.
    """

    @staticmethod
    def normalize_conn_event(record: dict) -> SecurityEvent:
        """
        Convert one Zeek conn.json record into a SecurityEvent.

        The same Zeek record is also converted into the
        70 network-flow features expected by the Random
        Forest ML detector.
        """

        # ====================================================
        # SOURCE / DESTINATION
        # ====================================================

        source_ip = record.get(
            "id.orig_h",
            "unknown"
        )

        destination_ip = record.get(
            "id.resp_h",
            "unknown"
        )

        # ====================================================
        # PORTS
        # ====================================================

        source_port = record.get(
            "id.orig_p"
        )

        destination_port = record.get(
            "id.resp_p"
        )

        # ====================================================
        # PROTOCOL / SERVICE
        # ====================================================

        service = record.get(
            "service",
            record.get(
                "proto",
                "unknown"
            )
        )

        # ====================================================
        # EVENT TYPE
        # ====================================================

        event = "Network Connection"

        # ====================================================
        # HUMAN-READABLE MESSAGE
        # ====================================================

        message = (
            f"Zeek connection: "
            f"{source_ip}:{source_port} -> "
            f"{destination_ip}:{destination_port} "
            f"protocol={record.get('proto', 'unknown')} "
            f"service={service}"
        )

        # ====================================================
        # PRESERVE ORIGINAL EVIDENCE
        # ====================================================

        raw_log = record

        # ====================================================
        # CONVERT ZEek TIMESTAMP
        # ====================================================

        timestamp_value = record.get("ts")

        if timestamp_value is not None:

            timestamp = datetime.fromtimestamp(
                float(timestamp_value),
                tz=timezone.utc
            )

        else:

            timestamp = datetime.now(
                timezone.utc
            )

        # ====================================================
        # EXTRACT ML NETWORK-FLOW FEATURES
        # ====================================================
        #
        # This converts the Zeek conn.json record into the
        # exact 70 features expected by the trained model.
        #
        # We already verified:
        #
        #     Feature count = 70
        #     Same order as ML model = True
        #
        # ====================================================

        network_flow = ZeekFlowFeatureExtractor.extract(
            record
        )

        # ====================================================
        # CREATE SENTINEL SECURITY EVENT
        # ====================================================

        return SecurityEvent(

            # ------------------------------------------------
            # Event identity
            # ------------------------------------------------

            source_id="ZEEK-BO-CORE",

            source_type="zeek",

            application="EvidenceForge",

            environment="simulation",

            hostname="ZEEK-BO-CORE",

            # ------------------------------------------------
            # Network information
            # ------------------------------------------------

            source_ip=source_ip,

            destination_ip=destination_ip,

            # ------------------------------------------------
            # Security event
            # ------------------------------------------------

            event=event,

            username="unknown",

            failed_attempts=0,

            country="Unknown",

            device="network",

            # ------------------------------------------------
            # Metadata
            # ------------------------------------------------

            message=message,

            raw_log=raw_log,

            # ------------------------------------------------
            # ML network-flow features
            # ------------------------------------------------

            network_flow=network_flow,

            # ------------------------------------------------
            # Timestamp
            # ------------------------------------------------

            timestamp=timestamp,
        )