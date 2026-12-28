from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlsplit

import httpx

from sentinelx.config import Settings

logger = logging.getLogger(__name__)
_INDEX_PATTERN = re.compile(r"^[A-Za-z0-9_.*,-]+$")
_FIELD_NAME = re.compile(r"^@?[A-Za-z0-9_.]+$")


class WazuhIndexerError(RuntimeError):
    pass


@dataclass(frozen=True, slots=True)
class IndexedDocument:
    index: str
    document_id: str
    source: dict[str, Any]


class WazuhIndexerClient:
    """Read-only client for Wazuh Indexer/OpenSearch event data streams."""

    def __init__(
        self,
        settings: Settings,
        *,
        transport: httpx.BaseTransport | None = None,
        page_size: int = 500,
        max_documents: int = 5000,
    ) -> None:
        if not settings.wazuh_configured:
            raise ValueError("Wazuh Indexer URL, username, password, and index pattern are required")
        parsed_url = urlsplit(settings.wazuh_indexer_url)
        if parsed_url.scheme not in {"http", "https"} or not parsed_url.netloc:
            raise ValueError("WAZUH_INDEXER_URL must be an http(s) URL")
        if parsed_url.username or parsed_url.password or parsed_url.query or parsed_url.fragment:
            raise ValueError("Put credentials in WAZUH_INDEXER_USERNAME/PASSWORD, not the URL")
        if not _INDEX_PATTERN.fullmatch(settings.wazuh_index_pattern):
            raise ValueError("WAZUH_INDEX_PATTERN contains unsupported characters")
        if not _FIELD_NAME.fullmatch(settings.wazuh_timestamp_field):
            raise ValueError("WAZUH_TIMESTAMP_FIELD contains unsupported characters")
        if page_size < 1 or max_documents < page_size:
            raise ValueError("max_documents must be at least page_size, and page_size must be positive")

        tls_verify: bool | str = settings.wazuh_ca_bundle or settings.wazuh_tls_verify
        self._client = httpx.Client(
            base_url=settings.wazuh_indexer_url,
            auth=(settings.wazuh_indexer_username, settings.wazuh_indexer_password),
            verify=tls_verify,
            timeout=httpx.Timeout(15.0, connect=5.0),
            transport=transport,
        )
        self._timestamp_field = settings.wazuh_timestamp_field
        self._index_pattern = settings.wazuh_index_pattern
        self._page_size = page_size
        self._max_documents = max_documents

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> WazuhIndexerClient:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def check_connection(self) -> dict[str, Any]:
        response = self._request("GET", "/")
        payload = self._json_object(response)
        return payload

    def fetch_since(self, since: datetime) -> list[IndexedDocument]:
        if since.tzinfo is None:
            raise ValueError("since must be timezone-aware")
        timestamp = since.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
        pit_id = self._create_point_in_time()
        documents: list[IndexedDocument] = []
        search_after: list[Any] | None = None
        try:
            while True:
                body: dict[str, Any] = {
                    "size": self._page_size,
                    "track_total_hits": False,
                    "pit": {"id": pit_id, "keep_alive": "1m"},
                    "query": {
                        "range": {self._timestamp_field: {"gte": timestamp}},
                    },
                    "sort": [
                        {self._timestamp_field: {"order": "asc"}},
                        {"_shard_doc": "asc"},
                    ],
                }
                if search_after is not None:
                    body["search_after"] = search_after
                payload = self._json_object(self._request("POST", "/_search", json=body))
                pit_id = str(payload.get("pit_id", pit_id))
                hits_root = payload.get("hits", {})
                hits = hits_root.get("hits", []) if isinstance(hits_root, dict) else []
                if not isinstance(hits, list):
                    raise WazuhIndexerError("Indexer search returned an invalid hits list")
                if not hits:
                    break

                for hit in hits:
                    if not isinstance(hit, dict):
                        continue
                    source = hit.get("_source")
                    index = hit.get("_index")
                    document_id = hit.get("_id")
                    if not isinstance(source, dict) or not index or not document_id:
                        logger.warning("Skipping malformed Wazuh Indexer search hit")
                        continue
                    documents.append(IndexedDocument(str(index), str(document_id), source))
                    if len(documents) >= self._max_documents and len(hits) == self._page_size:
                        raise WazuhIndexerError(
                            "Indexer batch limit reached; reduce LOOKBACK_MINUTES or raise the configured batch limit"
                        )

                last_hit = hits[-1]
                sort_values = last_hit.get("sort") if isinstance(last_hit, dict) else None
                if len(hits) == self._page_size and not isinstance(sort_values, list):
                    raise WazuhIndexerError("Indexer search hit omitted sort values required for pagination")
                if len(hits) < self._page_size:
                    break
                search_after = sort_values
        finally:
            self._close_point_in_time(pit_id)
        return documents

    def _create_point_in_time(self) -> str:
        path = f"/{self._index_pattern}/_search/point_in_time"
        payload = self._json_object(
            self._request("POST", path, params={"keep_alive": "1m"})
        )
        pit_id = payload.get("pit_id")
        if not isinstance(pit_id, str) or not pit_id:
            raise WazuhIndexerError("Indexer did not return a Point-in-Time ID")
        return pit_id

    def _close_point_in_time(self, pit_id: str) -> None:
        try:
            self._request("DELETE", "/_search/point_in_time", json={"pit_id": pit_id})
        except WazuhIndexerError:
            logger.warning("Could not close Wazuh Indexer Point-in-Time context", exc_info=True)

    def _request(self, method: str, path: str, **kwargs: Any) -> httpx.Response:
        try:
            response = self._client.request(method, path, **kwargs)
            response.raise_for_status()
            return response
        except httpx.HTTPError as error:
            raise WazuhIndexerError(f"Wazuh Indexer request failed: {error}") from error

    @staticmethod
    def _json_object(response: httpx.Response) -> dict[str, Any]:
        try:
            payload = response.json()
        except ValueError as error:
            raise WazuhIndexerError("Wazuh Indexer returned invalid JSON") from error
        if not isinstance(payload, dict):
            raise WazuhIndexerError("Wazuh Indexer returned an unexpected JSON document")
        return payload