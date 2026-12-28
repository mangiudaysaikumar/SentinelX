from __future__ import annotations

import logging
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Protocol

from sentinelx.config import Settings
from sentinelx.detection import DetectionEngine
from sentinelx.events import NormalizedEvent
from sentinelx.indexer import IndexedDocument, WazuhIndexerClient
from sentinelx.storage import SentinelStore

logger = logging.getLogger(__name__)


class EventSource(Protocol):
    def fetch_since(self, since: datetime) -> list[IndexedDocument]: ...

    def close(self) -> None: ...


@dataclass(frozen=True, slots=True)
class PollResult:
    fetched_documents: int
    normalized_events: int
    inserted_events: int
    detections_created: int


class IngestionWorker:
    def __init__(
        self,
        settings: Settings,
        store: SentinelStore,
        *,
        detection_engine: DetectionEngine | None = None,
    ) -> None:
        self.settings = settings
        self.store = store
        self.detection_engine = detection_engine or DetectionEngine(
            brute_force_threshold=settings.brute_force_threshold
        )

    def poll_once(self, client: EventSource | None = None) -> PollResult:
        self.store.initialize()
        owns_client = client is None
        active_client = client or WazuhIndexerClient(
            self.settings,
            max_documents=self.settings.max_events_per_poll,
        )
        now = datetime.now(timezone.utc)
        cursor_value = self.store.get_value("wazuh_cursor")
        if cursor_value:
            cursor = datetime.fromisoformat(cursor_value)
            if cursor.tzinfo is None:
                cursor = cursor.replace(tzinfo=timezone.utc)
            query_since = cursor - timedelta(seconds=self.settings.late_arrival_seconds)
        else:
            query_since = now - timedelta(minutes=self.settings.lookback_minutes)

        try:
            indexed_documents = active_client.fetch_since(query_since)
            normalized_events: list[NormalizedEvent] = []
            for document in indexed_documents:
                try:
                    from sentinelx.events import normalize_wazuh_document

                    normalized_events.append(
                        normalize_wazuh_document(document.index, document.document_id, document.source)
                    )
                except (TypeError, ValueError):
                    logger.exception(
                        "Skipping invalid Wazuh document index=%s document_id=%s",
                        document.index,
                        document.document_id,
                    )

            inserted_events = self.store.save_events(normalized_events)
            context_since = now - timedelta(minutes=self.settings.lookback_minutes)
            context_events = self.store.list_recent_events(context_since)
            detections = self.detection_engine.analyze(context_events)
            created_incidents = self.store.save_incidents(detections)

            safe_cursor = now - timedelta(seconds=self.settings.late_arrival_seconds)
            self.store.set_value("wazuh_cursor", safe_cursor.isoformat())
            self.store.set_ingestion_status(success_at=now)
            logger.info(
                "Wazuh poll complete: fetched=%d normalized=%d inserted=%d detections=%d",
                len(indexed_documents),
                len(normalized_events),
                inserted_events,
                created_incidents,
            )
            return PollResult(
                fetched_documents=len(indexed_documents),
                normalized_events=len(normalized_events),
                inserted_events=inserted_events,
                detections_created=created_incidents,
            )
        except Exception as error:
            self.store.set_ingestion_status(error=str(error)[:1000])
            raise
        finally:
            if owns_client:
                active_client.close()

    def run_forever(self) -> None:
        self.store.initialize()
        with WazuhIndexerClient(
            self.settings,
            max_documents=self.settings.max_events_per_poll,
        ) as client:
            while True:
                try:
                    self.poll_once(client)
                except Exception:
                    logger.exception("SentinelX ingestion cycle failed")
                time.sleep(self.settings.poll_interval_seconds)