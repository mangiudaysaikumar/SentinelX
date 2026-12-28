import unittest
from datetime import datetime, timedelta, timezone

from sentinelx.detection import DetectionEngine
from sentinelx.events import NormalizedEvent, Severity


def test_event(
    document_id: str,
    *,
    when: datetime,
    category: str = "authentication",
    description: str = "sshd: authentication failed",
    source_ip: str | None = "198.51.100.23",
    destination_ip: str | None = None,
    process_name: str | None = None,
    command_line: str | None = None,
    destination_port: int | None = None,
    severity: Severity = Severity.MEDIUM,
    raw_event: dict | None = None,
) -> NormalizedEvent:
    return NormalizedEvent(
        source_index="test-fixture-only",
        source_document_id=document_id,
        occurred_at=when,
        host="lab-host",
        source="test-fixture",
        event_id=None,
        severity=severity,
        category=category,
        description=description,
        source_ip=source_ip,
        destination_ip=destination_ip,
        username="test-user",
        process_name=process_name,
        command_line=command_line,
        rule_id=None,
        mitre_techniques=(),
        raw_event=raw_event or ({"destination": {"port": destination_port}} if destination_port else {}),
    )


class DetectionEngineTest(unittest.TestCase):
    def test_correlates_repeated_failed_logins(self) -> None:
        start = datetime(2026, 12, 25, tzinfo=timezone.utc)
        events = [
            test_event(str(index), when=start + timedelta(seconds=index * 10))
            for index in range(5)
        ]

        detections = DetectionEngine().analyze(events)
        brute_force = [item for item in detections if item.detection_type == "repeated_authentication_failures"]

        self.assertEqual(len(brute_force), 1)
        self.assertEqual(len(brute_force[0].evidence_keys), 5)
        self.assertIn("T1110", brute_force[0].mitre_techniques)
        self.assertIn("Credential Access", brute_force[0].mitre_tactics)

    def test_detects_suspicious_powershell_and_persistence(self) -> None:
        event = test_event(
            "ps-1",
            when=datetime(2026, 12, 25, tzinfo=timezone.utc),
            category="process",
            description="Sysmon process creation",
            source_ip=None,
            process_name="powershell.exe",
            command_line="powershell.exe -enc RwBlAHQALQBXAGUAYgA=",
        )
        persistence_event = test_event(
            "persist-1",
            when=datetime(2026, 12, 25, tzinfo=timezone.utc),
            category="file_integrity",
            description="File modified: /etc/cron.d/maintenance",
            source_ip=None,
        )

        detections = DetectionEngine().analyze([event, persistence_event])
        types = {item.detection_type for item in detections}

        self.assertIn("suspicious_powershell", types)
        self.assertIn("possible_persistence", types)

    def test_network_novelty_requires_baseline(self) -> None:
        start = datetime(2026, 12, 25, tzinfo=timezone.utc)
        baseline = [
            test_event(
                f"network-{index}",
                when=start + timedelta(seconds=index),
                category="network",
                description="Observed outbound connection",
                source_ip=None,
                destination_ip="203.0.113.10",
                destination_port=443,
            )
            for index in range(20)
        ]
        new_destination = test_event(
            "network-new",
            when=start + timedelta(seconds=21),
            category="network",
            description="Observed outbound connection",
            source_ip=None,
            destination_ip="203.0.113.20",
            destination_port=8443,
        )

        detections = DetectionEngine().analyze(baseline + [new_destination])
        self.assertEqual(
            [item.detection_type for item in detections],
            ["new_network_destination"],
        )
        below_threshold = DetectionEngine().analyze(baseline[:19] + [new_destination])
        self.assertNotIn("new_network_destination", [item.detection_type for item in below_threshold])


if __name__ == "__main__":
    unittest.main()