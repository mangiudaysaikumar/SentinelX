from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from dotenv import load_dotenv


def _bool_setting(name: str, default: bool) -> bool:
    value = os.getenv(name)
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True, slots=True)
class Settings:
    database_url: str
    wazuh_indexer_url: str
    wazuh_indexer_username: str
    wazuh_indexer_password: str
    wazuh_index_pattern: str
    wazuh_timestamp_field: str
    wazuh_tls_verify: bool
    wazuh_ca_bundle: str | None
    poll_interval_seconds: int
    lookback_minutes: int
    late_arrival_seconds: int
    brute_force_threshold: int
    threat_intel_enabled: bool
    abuseipdb_api_key: str | None
    wazuh_api_url: str = ""
    wazuh_api_username: str = ""
    wazuh_api_password: str = ""
    max_events_per_poll: int = 5000

    @classmethod
    def from_environment(cls, env_file: Path | None = None) -> Settings:
        load_dotenv(dotenv_path=env_file, override=True)
        return cls(
            database_url=os.getenv("DATABASE_URL", "sqlite:///./sentinelx.db"),
            wazuh_indexer_url=os.getenv("WAZUH_INDEXER_URL", "").rstrip("/"),
            wazuh_indexer_username=os.getenv("WAZUH_INDEXER_USERNAME", ""),
            wazuh_indexer_password=os.getenv("WAZUH_INDEXER_PASSWORD", ""),
            wazuh_index_pattern=os.getenv("WAZUH_INDEX_PATTERN", "wazuh-events-v5-*"),
            wazuh_timestamp_field=os.getenv("WAZUH_TIMESTAMP_FIELD", "@timestamp"),
            wazuh_tls_verify=_bool_setting("WAZUH_TLS_VERIFY", True),
            wazuh_ca_bundle=os.getenv("WAZUH_CA_BUNDLE") or None,
            poll_interval_seconds=max(1, int(os.getenv("POLL_INTERVAL_SECONDS", "5"))),
            lookback_minutes=max(1, int(os.getenv("LOOKBACK_MINUTES", "10"))),
            late_arrival_seconds=max(0, int(os.getenv("LATE_ARRIVAL_SECONDS", "120"))),
            brute_force_threshold=max(2, int(os.getenv("BRUTE_FORCE_THRESHOLD", "5"))),
            threat_intel_enabled=_bool_setting("THREAT_INTEL_ENABLED", False),
            abuseipdb_api_key=os.getenv("ABUSEIPDB_API_KEY") or None,
            wazuh_api_url=os.getenv("WAZUH_API_URL", "").rstrip("/"),
            wazuh_api_username=os.getenv("WAZUH_API_USERNAME", ""),
            wazuh_api_password=os.getenv("WAZUH_API_PASSWORD", ""),
            max_events_per_poll=max(500, int(os.getenv("MAX_EVENTS_PER_POLL", "5000"))),
        )

    @property
    def wazuh_configured(self) -> bool:
        return all(
            (
                self.wazuh_indexer_url,
                self.wazuh_indexer_username,
                self.wazuh_indexer_password,
                self.wazuh_index_pattern,
            )
        )

    @property
    def wazuh_api_configured(self) -> bool:
        return all((self.wazuh_api_url, self.wazuh_api_username, self.wazuh_api_password))