import unittest
from datetime import datetime, timezone

from sentinelx.detection import Detection
from sentinelx.events import NormalizedEvent, Severity
from sentinelx.storage import SentinelStore
from sentinelx.threat_intel import IPReputation


def test_only_event() -> NormalizedEvent:
    return NormalizedEvent(
        source_index="test-fixture-only",
        source_document_id="test-doc-1",
        occurred_at=datetime(2026, 12, 25, tzinfo=timezone.utc),
        host="fixture-host",
        source="test-fixture",
        event_id="4625",
        severity=Severity.MEDIUM,
        category="authentication",
        description="Test-only failed authentication record",
        source_ip="198.51.100.7",
        destination_ip=None,
        username="test-user",
        process_name=None,
        command_line=None,
        rule_id="test-rule",
        mitre_techniques=("T1110",),
        raw_event={"test_fixture": True},
    )


def test_only_detection() -> Detection:
    return Detection(
        fingerprint="a" * 64,
        detection_type="test_detection",
        title="Test-only incident",
        severity=Severity.HIGH,
        confidence=80,
        host="fixture-host",
        created_at=datetime(2026, 12, 25, tzinfo=timezone.utc),
        description="Test-only finding; not a real alert.",
        evidence_keys=("test-fixture-only:test-doc-1",),
        mitre_techniques=("T1110",),
        mitre_tactics=("Credential Access",),
    )


class SentinelStoreTest(unittest.TestCase):
    def setUp(self) -> None:
        self.store = SentinelStore("sqlite://")
        self.store.initialize()

    def tearDown(self) -> None:
        self.store.close()

    def test_event_deduplication_and_dashboard_counts(self) -> None:
        event = test_only_event()

        self.assertEqual(self.store.save_events([event, event]), 1)
        self.assertEqual(self.store.list_recent_events(datetime(2026, 12, 24, tzinfo=timezone.utc)), [event])
        self.assertEqual(len(self.store.get_events([event.deduplication_key])), 1)
        self.assertEqual(self.store.dashboard_metrics()["total_events"], 1)

    def test_event_search_filters(self) -> None:
        event = test_only_event()
        self.store.save_events([event])

        matches = self.store.search_events(
            search="fixture",
            severities=["medium"],
            hosts=["fixture-host"],
            event_ids=["4625"],
            source_ips=["198.51.100.7"],
            categories=["authentication"],
            since=datetime(2026, 12, 24, tzinfo=timezone.utc),
        )

        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0]["source_document_id"], "test-doc-1")

    def test_incident_status_and_analyst_notes_persist(self) -> None:
        detection = test_only_detection()

        self.assertEqual(self.store.save_incidents([detection]), 1)
        self.assertEqual(self.store.save_incidents([detection]), 0)
        self.store.update_incident(detection.fingerprint, "investigating", "Reviewed test fixture")
        incident = self.store.get_incident(detection.fingerprint)

        self.assertIsNotNone(incident)
        assert incident is not None
        self.assertEqual(incident["status"], "investigating")
        self.assertEqual(incident["analyst_notes"], "Reviewed test fixture")
        self.assertEqual(incident["evidence_keys"], ["test-fixture-only:test-doc-1"])

    def test_incident_assignment_and_enterprise_workflow_status(self) -> None:
        detection = test_only_detection()
        self.store.save_incidents([detection])
        self.store.assign_incident(detection.fingerprint, "soc-analyst")
        self.store.update_incident(detection.fingerprint, "contained", "Endpoint isolated manually")

        incident = self.store.get_incident(detection.fingerprint)
        self.assertIsNotNone(incident)
        assert incident is not None
        self.assertEqual(self.store.get_incident_assignment(detection.fingerprint), "soc-analyst")
        self.assertEqual(incident["status"], "contained")

    def test_analyst_can_create_manual_incident(self) -> None:
        incident = self.store.create_manual_incident(
            title="Analyst investigation",
            severity="high",
            host="endpoint-01",
            description="Manual review requested.",
            analyst_notes="Initial triage",
        )

        saved = self.store.get_incident(incident["fingerprint"])
        self.assertIsNotNone(saved)
        assert saved is not None
        self.assertEqual(saved["status"], "new")
        self.assertEqual(saved["detection_type"], "analyst_created")
        self.assertEqual(saved["evidence_keys"], [])

    def test_threat_intelligence_cache_round_trip(self) -> None:
        reputation = IPReputation(
            indicator="8.8.8.8",
            provider="AbuseIPDB",
            abuse_confidence_score=42,
            total_reports=7,
            country_code="US",
            last_reported_at=None,
            fetched_at=datetime.now(timezone.utc),
            raw_response={"data": {"test_fixture": True}},
        )

        self.store.save_threat_intel(reputation)
        cached = self.store.get_threat_intel("8.8.8.8")

        self.assertIsNotNone(cached)
        assert cached is not None
        self.assertEqual(cached["abuse_confidence_score"], 42)
        self.assertEqual(cached["raw_response"]["data"]["test_fixture"], True)

    def test_response_request_requires_approval_before_manual_completion(self) -> None:
        detection = test_only_detection()
        self.store.save_incidents([detection])
        request = self.store.create_response_request(
            detection.fingerprint,
            "preserve_source_logs",
            "Preserve relevant endpoint logs for analyst review.",
            "requesting-analyst",
        )

        with self.assertRaisesRegex(ValueError, "Cannot transition"):
            self.store.update_response_request(request["request_id"], "completed", "reviewing-analyst")
        self.store.update_response_request(
            request["request_id"],
            "approved",
            "reviewing-analyst",
            "Approved for manual handling.",
        )
        self.store.update_response_request(
            request["request_id"],
            "completed",
            "reviewing-analyst",
            "Analyst confirmed logs were preserved manually.",
        )

        saved = self.store.list_response_requests(detection.fingerprint)
        self.assertEqual(saved[0]["status"], "completed")
        self.assertEqual(saved[0]["reviewer"], "reviewing-analyst")
        self.assertEqual(saved[0]["action"], "preserve_source_logs")


if __name__ == "__main__":
    unittest.main()