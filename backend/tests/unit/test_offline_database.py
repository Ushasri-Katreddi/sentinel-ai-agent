"""The PBI-004 read and write contract, without loading provider clients."""
import unittest
from datetime import datetime

from sqlalchemy import JSON, create_engine, select
from sqlalchemy.orm import Session

from app.models.threat_analysis import ThreatAnalysis


class HistoryContract(unittest.TestCase):
    def test_legacy_import_is_the_same_mapping(self) -> None:
        from app.database.models import ThreatAnalysis as Legacy
        self.assertIs(Legacy, ThreatAnalysis)

    def test_analysis_round_trip(self) -> None:
        engine = create_engine("sqlite://")
        self.addCleanup(engine.dispose)
        ThreatAnalysis.__table__.create(engine)
        with Session(engine) as db:
            db.add(ThreatAnalysis(source_ip="192.0.2.10", score=40, severity="MEDIUM",
                                  attack="Synthetic", confidence=0.5, recommendation="Review",
                                  score_breakdown={"failed_login_attempts": 40}))
            db.commit()
            row = db.scalars(select(ThreatAnalysis)).one()
            self.assertIsInstance(row.detected_at, datetime)
            self.assertIsNone(row.destination_ip)
            self.assertFalse(row.malicious_ip)
            self.assertEqual(row.score_breakdown, {"failed_login_attempts": 40})
            self.assertIsInstance(ThreatAnalysis.__table__.c.score_breakdown.type, JSON)
