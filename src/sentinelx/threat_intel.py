from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

import httpx

from sentinelx.config import Settings


class ThreatIntelError(RuntimeError):
    pass


@dataclass(frozen=True, slots=True)
class IPReputation:
    indicator: str
    provider: str
    abuse_confidence_score: int
    total_reports: int
    country_code: str | None
    last_reported_at: str | None
    fetched_at: datetime
    raw_response: dict[str, Any]


class AbuseIPDBClient:
    """Opt-in public-IP reputation lookup; no event or host data is submitted."""

    _endpoint = "https://api.abuseipdb.com/api/v2/check"

    def __init__(self, settings: Settings, *, transport: httpx.BaseTransport | None = None) -> None:
        if not settings.threat_intel_enabled or not settings.abuseipdb_api_key:
            raise ValueError("Threat intelligence must be explicitly enabled and configured")
        self._client = httpx.Client(
            timeout=httpx.Timeout(10.0, connect=5.0),
            verify=True,
            transport=transport,
            headers={
                "Key": settings.abuseipdb_api_key,
                "Accept": "application/json",
            },
        )

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> AbuseIPDBClient:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def check_ip(self, address: str) -> IPReputation:
        try:
            parsed = ipaddress.ip_address(address)
        except ValueError as error:
            raise ValueError("Indicator must be a valid IP address") from error
        if not parsed.is_global:
            raise ValueError("Only public global IP addresses can be submitted for enrichment")
        try:
            response = self._client.get(
                self._endpoint,
                params={"ipAddress": str(parsed), "maxAgeInDays": 90},
            )
            response.raise_for_status()
            payload = response.json()
        except httpx.HTTPError as error:
            raise ThreatIntelError(f"AbuseIPDB request failed: {error}") from error
        except ValueError as error:
            raise ThreatIntelError("AbuseIPDB returned invalid JSON") from error
        if not isinstance(payload, dict) or not isinstance(payload.get("data"), dict):
            raise ThreatIntelError("AbuseIPDB returned an unexpected response")
        data = payload["data"]
        return IPReputation(
            indicator=str(parsed),
            provider="AbuseIPDB",
            abuse_confidence_score=_integer(data.get("abuseConfidenceScore")),
            total_reports=_integer(data.get("totalReports")),
            country_code=_optional_text(data.get("countryCode")),
            last_reported_at=_optional_text(data.get("lastReportedAt")),
            fetched_at=datetime.now(timezone.utc),
            raw_response=payload,
        )


def _integer(value: Any) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


def _optional_text(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    return text or None