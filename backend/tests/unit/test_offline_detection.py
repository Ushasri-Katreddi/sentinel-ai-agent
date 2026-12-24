"""Snapshot legacy behavior. Review these expectations when replacing the policies."""

import unittest
from datetime import datetime, timezone
from unittest.mock import patch

from app.agents.risk_agent import RiskAgent
from app.agents.supervisor import SupervisorAgent
from app.cache.ml_cache import CACHE_TTL_SECONDS, MLCache
from app.engines.threat_engine import ThreatEngine
from app.ingestion.zeek_flow_features import ZeekFlowFeatureExtractor
from app.schemas.threat import ThreatLog


def login(attempts: int = 0) -> ThreatLog:
    return ThreatLog(
        timestamp=datetime(2026, 1, 1, tzinfo=timezone.utc),
        source_ip="192.0.2.10",
        destination_ip="198.51.100.20",
        username="demo",
        event="Authentication",
        failed_attempts=attempts,
        country="IN",
        device="workstation",
    )


class LegacyDetectionTests(unittest.TestCase):
    def test_failure_threshold(self) -> None:
        for attempts, expected in ((0, 0), (9, 0), (10, 40), (11, 40)):
            with self.subTest(attempts=attempts):
                self.assertEqual(ThreatEngine.calculate_score(login(attempts)), expected)

    def test_rule_breakdown_matches_base_score(self) -> None:
        event = login(10)
        event.username, event.country, event.device = "ADMIN", "Unknown", "Web Server"
        parts = ThreatEngine.calculate_score_breakdown(event)
        self.assertEqual(parts, {
            "failed_login_attempts": 40,
            "admin_account": 20,
            "unknown_country": 20,
            "server_device": 20,
        })
        self.assertEqual(ThreatEngine.calculate_score(event), sum(parts.values()))

    def test_supervisor_decision_precedes_score_threshold(self) -> None:
        self.assertEqual(SupervisorAgent.decide(login(4)), "THREAT_ONLY")
        self.assertEqual(SupervisorAgent.decide(login(5)), "FULL_ANALYSIS")
        self.assertEqual(ThreatEngine.detect_attack(login(5)), "Brute Force")
        self.assertEqual(ThreatEngine.calculate_score(login(5)), 0)

    def test_conflicting_legacy_severity_scales(self) -> None:
        # Known debt for PBI-027. These are observations, not target thresholds.
        self.assertEqual(ThreatEngine.classify_severity(100), "CRITICAL")
        self.assertEqual(RiskAgent.classify(100), "HIGH")

    def test_ml_thresholds(self) -> None:
        for probability, confidence, expected in (
            (0.59, 0.59, "MEDIUM"), (0.60, 0.60, "HIGH"),
            (0.80, 0.79, "HIGH"), (0.80, 0.80, "HIGH"),
        ):
            with self.subTest(probability=probability, confidence=confidence):
                self.assertEqual(RiskAgent.classify(
                    65, ml_prediction="ATTACK", ml_attack_probability=probability,
                    ml_confidence=confidence,
                ), expected)
        self.assertEqual(RiskAgent.classify(90, False, 0, "ATTACK", 0.8, 0.79), "HIGH")
        self.assertEqual(RiskAgent.classify(90, False, 0, "ATTACK", 0.8, 0.8), "CRITICAL")

    def test_empty_zeek_record_still_has_full_width(self) -> None:
        # PBI-055 must separately check feature eligibility.
        self.assertEqual(len(ZeekFlowFeatureExtractor.extract({})), 70)

    def test_zeek_rates(self) -> None:
        features = ZeekFlowFeatureExtractor.extract({
            "duration": 2, "orig_bytes": 100, "resp_bytes": 60,
            "orig_pkts": 3, "resp_pkts": 1, "id.resp_p": 443,
        })
        self.assertEqual(features["Destination Port"], 443)
        self.assertEqual(features["Flow Bytes/s"], 80)
        self.assertEqual(features["Flow Packets/s"], 2)


class LegacyCacheTests(unittest.TestCase):
    def test_order_independent_fingerprint(self) -> None:
        self.assertEqual(MLCache.create_fingerprint({"a": 1, "b": 2}),
                         MLCache.create_fingerprint({"b": 2, "a": 1}))

    def test_lazy_expiry(self) -> None:
        flow = {"duration": 1}
        result = {"prediction": "BENIGN"}
        with patch("app.cache.ml_cache._cache", {}), patch("app.cache.ml_cache.time") as clock:
            clock.time.return_value = 0
            MLCache.set(flow, result)
            clock.time.return_value = CACHE_TTL_SECONDS
            self.assertEqual(MLCache.get(flow), result)
            clock.time.return_value += 1
            self.assertIsNone(MLCache.get(flow))
            self.assertEqual(MLCache.size(), 0)
