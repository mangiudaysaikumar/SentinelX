import base64
import unittest

import httpx

from sentinelx.config import Settings
from sentinelx.manager import WazuhManagerClient


def manager_settings() -> Settings:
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
        threat_intel_enabled=False,
        abuseipdb_api_key=None,
        wazuh_api_url="https://manager.test:55000",
        wazuh_api_username="sentinelx-reader",
        wazuh_api_password="test-only-secret",
    )


class WazuhManagerClientTest(unittest.TestCase):
    def test_authenticates_and_paginates_agent_status(self) -> None:
        requests: list[httpx.Request] = []

        def handler(request: httpx.Request) -> httpx.Response:
            requests.append(request)
            if request.url.path == "/security/user/authenticate":
                return httpx.Response(200, json={"data": {"token": "test-jwt"}, "error": 0})
            offset = int(request.url.params.get("offset", "0"))
            items = [
                {"id": "001", "name": "windows-lab", "status": "active", "ip": "192.0.2.10", "lastKeepAlive": "2026-12-25T10:00:00Z", "os": {"name": "Windows", "version": "11"}},
                {"id": "002", "name": "kali-lab", "status": "disconnected", "ip": "192.0.2.11", "os": {"name": "Kali", "version": "rolling"}},
            ][offset : offset + 1]
            return httpx.Response(200, json={"data": {"affected_items": items, "total_affected_items": 2}, "error": 0})

        client = WazuhManagerClient(manager_settings(), transport=httpx.MockTransport(handler), page_size=1, max_agents=2)
        try:
            agents = client.get_agents()
        finally:
            client.close()

        self.assertEqual([agent.status for agent in agents], ["active", "disconnected"])
        self.assertEqual(agents[0].os_name, "Windows")
        agent_requests = [request for request in requests if request.url.path == "/agents"]
        self.assertEqual(len(agent_requests), 2)
        self.assertEqual(agent_requests[0].headers["Authorization"], "Bearer test-jwt")
        expected_basic = "Basic " + base64.b64encode(b"sentinelx-reader:test-only-secret").decode()
        self.assertEqual(requests[0].headers["Authorization"], expected_basic)


if __name__ == "__main__":
    unittest.main()