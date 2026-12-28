import unittest
from datetime import datetime, timedelta, timezone

from sentinelx.config import Settings
from sentinelx.indexer import IndexedDocument
from sentinelx.ingestion import IngestionWorker
from sentinelx.storage import SentinelStore


class TestOnlyIndexer:
    def __init__(self, documents: list[IndexedDocument]) -> None:
        self.documents = documents
        self.queries: list[datetime] = []

    def fetch_since(self, since: datetime) -> list[IndexedDocument]:
        self.queries.append(since)
        return self.documents

    def close(self) -> None:
        pass


class IngestionWorkerTest(unittest.TestCase):
    def setUp(self) -> None:
        self.settings = Settings(
            database_url="sqlite://",
            wazuh_indexer_url="",
            wazuh_indexer_username="",
            wazuh_indexer_password="",
            wazuh_index_pattern="wazuh-alerts-4.x-*",
            wazuh_timestamp_field="timestamp",
            wazuh_tls_verify=True,
            wazuh_ca_bundle=None,
            poll_interval_seconds=5,
            lookback_minutes=10,
            late_arrival_seconds=120,
            brute_force_threshold=5,
            threat_intel_enabled=False,
            abuseipdb_api_key=None,
        )
        self.store = SentinelStore("sqlite://")
        self.store.initialize()
        now = datetime.now(timezone.utc)
        self.documents = [
            IndexedDocument(
                index="wazuh-alerts-4.x-test",
                document_id=f"fixture-{index}",
                source={
                    "timestamp": (now - timedelta(seconds=10 - index)).isoformat(),
                    "agent": {"name": "fixture-linux"},
                    "rule": {
                        "id": "5710",
                        "level": 5,
                        "description": "sshd: authentication failed",
                        "groups": ["authentication_failed", "sshd"],
                    },
                    "data": {"srcip": "198.51.100.42", "srcuser": "fixture-user"},
                },
            )
            for index in range(5)
        ]
        self.source = TestOnlyIndexer(self.documents)
        self.worker = IngestionWorker(self.settings, self.store)

    def tearDown(self) -> None:
        self.store.close()

    def test_replay_is_idempotent_and_generates_one_correlated_incident(self) -> None:
        first = self.worker.poll_once(self.source)
        second = self.worker.poll_once(self.source)

        self.assertEqual(first.inserted_events, 5)
        self.assertEqual(first.detections_created, 1)
        self.assertEqual(second.inserted_events, 0)
        self.assertEqual(second.detections_created, 0)
        self.assertEqual(self.store.dashboard_metrics()["total_events"], 5)
        incidents = self.store.list_incidents()
        self.assertEqual(len(incidents), 1)
        self.assertEqual(incidents[0]["mitre_techniques"], ["T1110"])
        self.assertIsNotNone(self.store.get_value("wazuh_last_success"))
        self.assertEqual(self.store.get_value("wazuh_last_error"), "")


if __name__ == "__main__":
    unittest.main()