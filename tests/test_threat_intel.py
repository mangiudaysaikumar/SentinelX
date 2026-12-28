import unittest

import httpx

from sentinelx.config import Settings
from sentinelx.threat_intel import AbuseIPDBClient


def intel_settings(enabled: bool = True) -> Settings:
    return Settings(
        database_url="sqlite://",
        wazuh_indexer_url="",
        wazuh_indexer_username="",
        wazuh_indexer_password="",
        wazuh_index_pattern="wazuh-events-v5-*",
        wazuh_timestamp_field="@timestamp",
        wazuh_tls_verify=True,
        wazuh_ca_bundle=None,
        poll_interval_seconds=5,
        lookback_minutes=10,
        late_arrival_seconds=120,
        brute_force_threshold=5,
        threat_intel_enabled=enabled,
        abuseipdb_api_key="test-only-key",
    )


class AbuseIPDBClientTest(unittest.TestCase):
    def test_lookup_sends_only_explicit_public_ip(self) -> None:
        requests: list[httpx.Request] = []

        def handler(request: httpx.Request) -> httpx.Response:
            requests.append(request)
            return httpx.Response(
                200,
                json={"data": {"abuseConfidenceScore": 42, "totalReports": 7, "countryCode": "US"}},
            )

        with AbuseIPDBClient(intel_settings(), transport=httpx.MockTransport(handler)) as client:
            result = client.check_ip("8.8.8.8")
            with self.assertRaisesRegex(ValueError, "Only public global"):
                client.check_ip("192.168.1.1")

        self.assertEqual(result.abuse_confidence_score, 42)
        self.assertEqual(result.indicator, "8.8.8.8")
        self.assertEqual(len(requests), 1)
        self.assertEqual(requests[0].url.params["ipAddress"], "8.8.8.8")
        self.assertNotIn("test-only-key", str(requests[0].url))

    def test_disabled_external_lookup_is_rejected(self) -> None:
        with self.assertRaisesRegex(ValueError, "explicitly enabled"):
            AbuseIPDBClient(intel_settings(enabled=False))


if __name__ == "__main__":
    unittest.main()