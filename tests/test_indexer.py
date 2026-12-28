import json
import unittest
from datetime import datetime, timezone

import httpx

from sentinelx.config import Settings
from sentinelx.indexer import WazuhIndexerClient


def settings() -> Settings:
    return Settings(
        database_url="sqlite://",
        wazuh_indexer_url="https://wazuh-indexer.test:9200",
        wazuh_indexer_username="sentinelx-readonly",
        wazuh_indexer_password="test-only-secret",
        wazuh_index_pattern="wazuh-events-v5-*",
        wazuh_timestamp_field="@timestamp",
        wazuh_tls_verify=True,
        wazuh_ca_bundle=None,
        poll_interval_seconds=5,
        lookback_minutes=10,
        late_arrival_seconds=120,
        brute_force_threshold=5,
        threat_intel_enabled=False,
        abuseipdb_api_key=None,
    )


class WazuhIndexerClientTest(unittest.TestCase):
    def test_paginates_pit_search_and_closes_context(self) -> None:
        requests: list[httpx.Request] = []

        def handler(request: httpx.Request) -> httpx.Response:
            requests.append(request)
            if request.url.path.endswith("_search/point_in_time"):
                return httpx.Response(200, json={"pit_id": "pit-1"})
            if request.method == "DELETE":
                return httpx.Response(200, json={"succeeded": True})
            body = json.loads(request.content)
            if "search_after" not in body:
                hits = [
                    {"_index": "wazuh-events-v5-authentication", "_id": "1", "_source": {"@timestamp": "2026-12-25T00:00:00Z"}, "sort": [1, 1]},
                    {"_index": "wazuh-events-v5-authentication", "_id": "2", "_source": {"@timestamp": "2026-12-25T00:00:01Z"}, "sort": [2, 2]},
                ]
            else:
                hits = [
                    {"_index": "wazuh-events-v5-authentication", "_id": "3", "_source": {"@timestamp": "2026-12-25T00:00:02Z"}, "sort": [3, 3]},
                ]
            return httpx.Response(200, json={"pit_id": "pit-1", "hits": {"hits": hits}})

        client = WazuhIndexerClient(settings(), transport=httpx.MockTransport(handler), page_size=2, max_documents=10)
        try:
            documents = client.fetch_since(datetime(2026, 12, 25, tzinfo=timezone.utc))
        finally:
            client.close()

        self.assertEqual([document.document_id for document in documents], ["1", "2", "3"])
        search_requests = [request for request in requests if request.url.path == "/_search"]
        self.assertEqual(len(search_requests), 2)
        self.assertIn("search_after", json.loads(search_requests[1].content))
        self.assertTrue(any(request.method == "DELETE" for request in requests))


if __name__ == "__main__":
    unittest.main()