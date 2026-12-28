from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

import httpx

from sentinelx.config import Settings

logger = logging.getLogger(__name__)


class WazuhManagerError(RuntimeError):
    pass


@dataclass(frozen=True, slots=True)
class AgentStatus:
    agent_id: str
    name: str
    status: str
    ip: str | None
    last_keep_alive: str | None
    os_name: str | None
    os_version: str | None


class WazuhManagerClient:
    """Read-only access to Wazuh Manager API agent status."""

    def __init__(
        self,
        settings: Settings,
        *,
        transport: httpx.BaseTransport | None = None,
        page_size: int = 500,
        max_agents: int = 5000,
    ) -> None:
        if not settings.wazuh_api_configured:
            raise ValueError("Wazuh Manager API URL and credentials are required")
        parsed_url = urlsplit(settings.wazuh_api_url)
        if parsed_url.scheme not in {"http", "https"} or not parsed_url.netloc:
            raise ValueError("WAZUH_API_URL must be an http(s) URL")
        if parsed_url.username or parsed_url.password or parsed_url.query or parsed_url.fragment:
            raise ValueError("Put Manager API credentials in environment variables, not the URL")
        if page_size < 1 or max_agents < page_size:
            raise ValueError("max_agents must be at least page_size, and page_size must be positive")
        verify: bool | str = settings.wazuh_ca_bundle or settings.wazuh_tls_verify
        self._client = httpx.Client(
            base_url=settings.wazuh_api_url,
            verify=verify,
            timeout=httpx.Timeout(15.0, connect=5.0),
            transport=transport,
        )
        self._username = settings.wazuh_api_username
        self._password = settings.wazuh_api_password
        self._page_size = page_size
        self._max_agents = max_agents

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> WazuhManagerClient:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def get_agents(self) -> list[AgentStatus]:
        token = self._authenticate()
        agents: list[AgentStatus] = []
        offset = 0
        while True:
            response = self._request(
                "GET",
                "/agents",
                headers={"Authorization": f"Bearer {token}"},
                params={"limit": self._page_size, "offset": offset},
            )
            payload = self._json_object(response)
            data = payload.get("data", {})
            items = data.get("affected_items", []) if isinstance(data, dict) else []
            if not isinstance(items, list):
                raise WazuhManagerError("Wazuh Manager API returned an invalid agent list")
            for item in items:
                if not isinstance(item, dict):
                    continue
                os_data = item.get("os") if isinstance(item.get("os"), dict) else {}
                agents.append(
                    AgentStatus(
                        agent_id=str(item.get("id", "")),
                        name=str(item.get("name", "unknown")),
                        status=str(item.get("status", "unknown")),
                        ip=_optional_text(item.get("ip")),
                        last_keep_alive=_optional_text(item.get("lastKeepAlive")),
                        os_name=_optional_text(os_data.get("name")),
                        os_version=_optional_text(os_data.get("version")),
                    )
                )
            offset += len(items)
            if len(items) < self._page_size or offset >= self._max_agents:
                break
        return agents

    def _authenticate(self) -> str:
        response = self._request(
            "POST",
            "/security/user/authenticate",
            auth=(self._username, self._password),
        )
        payload = self._json_object(response)
        data = payload.get("data", {})
        token = data.get("token") if isinstance(data, dict) else None
        if not isinstance(token, str) or not token:
            raise WazuhManagerError("Wazuh Manager API authentication returned no token")
        return token

    def _request(self, method: str, path: str, **kwargs: Any) -> httpx.Response:
        try:
            response = self._client.request(method, path, **kwargs)
            response.raise_for_status()
            return response
        except httpx.HTTPError as error:
            raise WazuhManagerError(f"Wazuh Manager API request failed: {error}") from error

    @staticmethod
    def _json_object(response: httpx.Response) -> dict[str, Any]:
        try:
            payload = response.json()
        except ValueError as error:
            raise WazuhManagerError("Wazuh Manager API returned invalid JSON") from error
        if not isinstance(payload, dict):
            raise WazuhManagerError("Wazuh Manager API returned an unexpected JSON document")
        return payload


def _optional_text(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    return text or None