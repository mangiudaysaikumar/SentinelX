import unittest
from datetime import timezone

from sentinelx.events import Severity, normalize_wazuh_document


class WazuhNormalizationTest(unittest.TestCase):
    def test_normalizes_legacy_wazuh_alert(self) -> None:
        document = {
            "timestamp": "2026-12-25T10:00:00.000+0000",
            "agent": {"name": "kali-lab", "id": "001"},
            "rule": {
                "id": "5710",
                "level": 10,
                "description": "sshd: authentication failed",
                "groups": ["authentication_failed", "sshd"],
                "mitre": {"id": ["T1110"]},
            },
            "data": {"srcip": "198.51.100.20", "srcuser": "analyst"},
            "full_log": "Test-only Wazuh-shaped fixture; not endpoint telemetry.",
        }

        event = normalize_wazuh_document("wazuh-alerts-4.x-2026.12.25", "abc", document)

        self.assertEqual(event.host, "kali-lab")
        self.assertEqual(event.category, "authentication")
        self.assertEqual(event.severity, Severity.HIGH)
        self.assertEqual(event.source_ip, "198.51.100.20")
        self.assertEqual(event.mitre_techniques, ("T1110",))
        self.assertEqual(event.deduplication_key, "wazuh-alerts-4.x-2026.12.25:abc")
        self.assertEqual(event.occurred_at.tzinfo, timezone.utc)

    def test_normalizes_wcs_event_and_requires_timestamp(self) -> None:
        event = normalize_wazuh_document(
            "wazuh-events-v5-authentication",
            "event-1",
            {
                "@timestamp": "2026-12-25T10:00:00Z",
                "host": {"name": "windows-lab"},
                "event": {
                    "provider": "Microsoft-Windows-Sysmon",
                    "code": "1",
                    "category": ["process"],
                    "severity": "medium",
                },
                "process": {
                    "executable": "C:\\Windows\\System32\\powershell.exe",
                    "command_line": "powershell.exe -NoProfile",
                },
            },
        )

        self.assertEqual(event.host, "windows-lab")
        self.assertEqual(event.event_id, "1")
        self.assertEqual(event.process_name, "powershell.exe")
        self.assertEqual(event.severity, Severity.MEDIUM)

        with self.assertRaisesRegex(ValueError, "no supported event timestamp"):
            normalize_wazuh_document("index", "missing-time", {"host": {"name": "x"}})


if __name__ == "__main__":
    unittest.main()