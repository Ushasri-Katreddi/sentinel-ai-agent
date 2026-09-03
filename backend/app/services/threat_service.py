"""
Sentinel AI - Threat Service

Purpose:
--------
Coordinates the Sentinel threat-analysis workflow.

Responsibilities:
    1. Receive a normalized ThreatLog.
    2. Pass the event and network-flow data into LangGraph.
    3. Execute the complete security-analysis workflow.
    4. Extract Rule, IOC, ML and Risk Fusion results.
    5. Persist the complete analysis into PostgreSQL.
    6. Return a validated ThreatResponse.

Architecture:

    ThreatLog
        |
        +--------------------+
        |                    |
        v                    v
       log             network_flow
        |                    |
        +---------+----------+
                  |
                  v
               LangGraph
                  |
        +---------+---------+
        |         |         |
      Threat     IOC       ML
        |         |         |
        +---------+---------+
                  |
                  v
              Risk Fusion
                  |
                  v
             Recommendation
                  |
                  v
             ThreatResponse
                  |
                  v
              PostgreSQL
"""

# ============================================================
# IMPORTS
# ============================================================

import logging
from datetime import datetime

from app.graph.workflow import graph
from app.schemas.threat import ThreatLog
from app.schemas.threat_response import ThreatResponse
from app.database.database import SessionLocal
from app.models.threat_analysis import ThreatAnalysis


# ============================================================
# LOGGER
# ============================================================

logger = logging.getLogger(__name__)


# ============================================================
# THREAT SERVICE
# ============================================================

class ThreatService:
    """
    Service layer responsible for running Sentinel's
    security-analysis workflow and storing the result.
    """

    # ========================================================
    # ANALYZE
    # ========================================================

    @staticmethod
    def analyze(
        log: ThreatLog
    ) -> ThreatResponse:

        logger.info(
            "THREAT SERVICE | Starting analysis | IP=%s",
            log.source_ip,
        )

        # ====================================================
        # 1. CAPTURE DETECTION TIME
        # ====================================================

        # This represents the time Sentinel starts processing
        # the incoming security event.
        detected_at = datetime.utcnow()

        logger.info(
            "THREAT SERVICE | Detection timestamp=%s | IP=%s",
            detected_at,
            log.source_ip,
        )

        # ====================================================
        # 2. RUN LANGGRAPH WORKFLOW
        # ====================================================

        result = graph.invoke(
            {
                "log": log,

                # ------------------------------------------------
                # Pass the network-flow data into GraphState.
                # ------------------------------------------------

                "network_flow": log.network_flow,
            }
        )

        logger.info(
            "THREAT SERVICE | Graph analysis completed | "
            "IP=%s | score=%s | severity=%s",
            log.source_ip,
            result["score"],
            result["severity"],
        )

        # ====================================================
        # 3. NORMALIZE IOC VALUES
        # ====================================================

        malicious_ip = result.get(
            "malicious_ip",
            False,
        )

        abuse_score = result.get(
            "abuse_score",
            0,
        )

        ioc_country = (
            result.get("country")
            or "Unknown"
        )

        isp = (
            result.get("isp")
            or "Unknown"
        )

        intelligence_source = (
            result.get("intelligence_source")
            or "UNKNOWN"
        )

        # ====================================================
        # 4. SCORE BREAKDOWN / RISK FUSION
        # ====================================================

        score_breakdown = result.get(
            "score_breakdown",
            {},
        )

        # ====================================================
        # 5. EXTRACT ML RESULTS
        # ====================================================

        ml_prediction = result.get(
            "ml_prediction"
        )

        ml_attack_probability = result.get(
            "ml_attack_probability",
            0.0,
        )

        ml_confidence = result.get(
            "ml_confidence",
            0.0,
        )

        ml_model_version = result.get(
            "ml_model_version"
        )

        ml_result_source = result.get(
            "ml_result_source",
            "UNAVAILABLE",
        )

        # ====================================================
        # 6. LOG ML RESULT
        # ====================================================

        logger.info(
            "THREAT SERVICE | ML prediction=%s | "
            "probability=%s | confidence=%s | "
            "model=%s | source=%s",
            ml_prediction,
            ml_attack_probability,
            ml_confidence,
            ml_model_version,
            ml_result_source,
        )

        # ====================================================
        # 7. SAVE COMPLETE ANALYSIS TO POSTGRESQL
        # ====================================================

        db = SessionLocal()

        try:

            analysis = ThreatAnalysis(

                # ------------------------------------------------
                # Original security event
                # ------------------------------------------------

                timestamp=log.timestamp,

                # Actual Sentinel detection time
                detected_at=detected_at,

                source_ip=log.source_ip,

                destination_ip=log.destination_ip,

                username=log.username,

                event=log.event,

                failed_attempts=log.failed_attempts,

                country=log.country,

                device=log.device,

                # ------------------------------------------------
                # Final threat analysis
                # ------------------------------------------------

                score=result["score"],

                severity=result["severity"],

                attack=result["attack"],

                confidence=result["confidence"],

                recommendation=result["recommendation"],

                # ------------------------------------------------
                # Risk / score explanation
                # ------------------------------------------------

                score_breakdown=score_breakdown,

                # ------------------------------------------------
                # IOC intelligence
                # ------------------------------------------------

                malicious_ip=malicious_ip,

                abuse_score=abuse_score,

                ioc_country=ioc_country,

                isp=isp,

                intelligence_source=intelligence_source,

                # ------------------------------------------------
                # ML analysis
                # ------------------------------------------------

                ml_prediction=ml_prediction,

                ml_attack_probability=ml_attack_probability,

                ml_confidence=ml_confidence,

                ml_model_version=ml_model_version,

                ml_result_source=ml_result_source,
            )

            # ------------------------------------------------
            # Add analysis to database session.
            # ------------------------------------------------

            db.add(
                analysis
            )

            # ------------------------------------------------
            # Commit transaction.
            # ------------------------------------------------

            db.commit()

            # ------------------------------------------------
            # Refresh object so generated database fields
            # such as ID are available.
            # ------------------------------------------------

            db.refresh(
                analysis
            )

            logger.info(
                "DATABASE | Threat analysis saved successfully | "
                "id=%s | IP=%s | detected_at=%s | source=%s",
                analysis.id,
                log.source_ip,
                analysis.detected_at,
                analysis.intelligence_source,
            )

        except Exception:

            # ------------------------------------------------
            # Roll back failed transaction.
            # ------------------------------------------------

            db.rollback()

            logger.exception(
                "DATABASE | Failed to save threat analysis | "
                "IP=%s",
                log.source_ip,
            )

            raise

        finally:

            # ------------------------------------------------
            # Always close database connection.
            # ------------------------------------------------

            db.close()

        # ====================================================
        # 8. RETURN COMPLETE API RESPONSE
        # ====================================================

        logger.info(
            "THREAT SERVICE | Returning response | IP=%s",
            log.source_ip,
        )

        return ThreatResponse(

            # ------------------------------------------------
            # Final threat analysis
            # ------------------------------------------------

            score=result["score"],

            severity=result["severity"],

            attack=result["attack"],

            confidence=result["confidence"],

            recommendation=result["recommendation"],

            # ------------------------------------------------
            # Risk / score explanation
            # ------------------------------------------------

            score_breakdown=score_breakdown,

            # ------------------------------------------------
            # IOC intelligence
            # ------------------------------------------------

            malicious_ip=malicious_ip,

            abuse_score=abuse_score,

            country=ioc_country,

            isp=isp,

            intelligence_source=intelligence_source,

            # ------------------------------------------------
            # ML analysis
            # ------------------------------------------------

            ml_prediction=ml_prediction,

            ml_attack_probability=ml_attack_probability,

            ml_confidence=ml_confidence,

            ml_model_version=ml_model_version,

            ml_result_source=ml_result_source,

            # Detection timestamp
            detected_at=detected_at,
        )