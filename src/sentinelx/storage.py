from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from sqlalchemy import DateTime, ForeignKey, Index, Integer, JSON, String, Text, UniqueConstraint, create_engine, event, func, or_, select, tuple_
from sqlalchemy.dialects.postgresql import JSONB, insert as postgresql_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker
from uuid import uuid4

from sentinelx.detection import Detection
from sentinelx.events import NormalizedEvent, Severity
from sentinelx.threat_intel import IPReputation

_JSON_TYPE = JSON().with_variant(JSONB(), "postgresql")
SAFE_RESPONSE_ACTIONS = {
    "escalate_to_soc_lead",
    "preserve_source_logs",
    "request_manual_endpoint_review",
}


class Base(DeclarativeBase):
    pass


class EventRow(Base):
    __tablename__ = "events"
    __table_args__ = (
        UniqueConstraint("source_index", "source_document_id", name="uq_event_upstream_document"),
        Index("ix_events_occurred_at", "occurred_at"),
        Index("ix_events_host_occurred", "host", "occurred_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    source_index: Mapped[str] = mapped_column(String(255), nullable=False)
    source_document_id: Mapped[str] = mapped_column(String(255), nullable=False)
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    host: Mapped[str] = mapped_column(String(255), nullable=False)
    source: Mapped[str] = mapped_column(String(255), nullable=False)
    event_id: Mapped[str | None] = mapped_column(String(255))
    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    category: Mapped[str] = mapped_column(String(128), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    source_ip: Mapped[str | None] = mapped_column(String(64), index=True)
    destination_ip: Mapped[str | None] = mapped_column(String(64))
    username: Mapped[str | None] = mapped_column(String(255), index=True)
    process_name: Mapped[str | None] = mapped_column(String(255))
    command_line: Mapped[str | None] = mapped_column(Text)
    rule_id: Mapped[str | None] = mapped_column(String(64))
    mitre_techniques: Mapped[list[str]] = mapped_column(_JSON_TYPE, nullable=False, default=list)
    raw_event: Mapped[dict[str, Any]] = mapped_column(_JSON_TYPE, nullable=False)

    @classmethod
    def from_event(cls, event_data: NormalizedEvent) -> EventRow:
        return cls(
            source_index=event_data.source_index,
            source_document_id=event_data.source_document_id,
            occurred_at=event_data.occurred_at,
            host=event_data.host,
            source=event_data.source,
            event_id=event_data.event_id,
            severity=event_data.severity.value,
            category=event_data.category,
            description=event_data.description,
            source_ip=event_data.source_ip,
            destination_ip=event_data.destination_ip,
            username=event_data.username,
            process_name=event_data.process_name,
            command_line=event_data.command_line,
            rule_id=event_data.rule_id,
            mitre_techniques=list(event_data.mitre_techniques),
            raw_event=event_data.raw_event,
        )

    def to_event(self) -> NormalizedEvent:
        occurred_at = self.occurred_at
        if occurred_at.tzinfo is None:
            occurred_at = occurred_at.replace(tzinfo=timezone.utc)
        return NormalizedEvent(
            source_index=self.source_index,
            source_document_id=self.source_document_id,
            occurred_at=occurred_at.astimezone(timezone.utc),
            host=self.host,
            source=self.source,
            event_id=self.event_id,
            severity=Severity(self.severity),
            category=self.category,
            description=self.description,
            source_ip=self.source_ip,
            destination_ip=self.destination_ip,
            username=self.username,
            process_name=self.process_name,
            command_line=self.command_line,
            rule_id=self.rule_id,
            mitre_techniques=tuple(self.mitre_techniques or []),
            raw_event=self.raw_event,
        )


class IncidentRow(Base):
    __tablename__ = "incidents"
    __table_args__ = (
        Index("ix_incidents_status_updated", "status", "updated_at"),
        Index("ix_incidents_severity_created", "severity", "created_at"),
    )

    fingerprint: Mapped[str] = mapped_column(String(64), primary_key=True)
    detection_type: Mapped[str] = mapped_column(String(128), nullable=False)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    confidence: Mapped[int] = mapped_column(Integer, nullable=False)
    host: Mapped[str] = mapped_column(String(255), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    evidence_keys: Mapped[list[str]] = mapped_column(_JSON_TYPE, nullable=False)
    mitre_techniques: Mapped[list[str]] = mapped_column(_JSON_TYPE, nullable=False)
    mitre_tactics: Mapped[list[str]] = mapped_column(_JSON_TYPE, nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="open")
    analyst_notes: Mapped[str] = mapped_column(Text, nullable=False, default="")
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    @classmethod
    def from_detection(cls, detection: Detection, now: datetime) -> IncidentRow:
        created_at = detection.created_at
        if not isinstance(created_at, datetime):
            raise TypeError("Detection created_at must be a datetime")
        return cls(
            fingerprint=detection.fingerprint,
            detection_type=detection.detection_type,
            title=detection.title,
            severity=detection.severity.value,
            confidence=detection.confidence,
            host=detection.host,
            created_at=created_at,
            updated_at=now,
            description=detection.description,
            evidence_keys=list(detection.evidence_keys),
            mitre_techniques=list(detection.mitre_techniques),
            mitre_tactics=list(detection.mitre_tactics),
            status="open",
            analyst_notes="",
        )

    def as_dict(self) -> dict[str, Any]:
        return {
            "fingerprint": self.fingerprint,
            "detection_type": self.detection_type,
            "title": self.title,
            "severity": self.severity,
            "confidence": self.confidence,
            "host": self.host,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "description": self.description,
            "evidence_keys": list(self.evidence_keys),
            "mitre_techniques": list(self.mitre_techniques),
            "mitre_tactics": list(self.mitre_tactics),
            "status": self.status,
            "analyst_notes": self.analyst_notes,
            "resolved_at": self.resolved_at,
        }


class ServiceState(Base):
    __tablename__ = "service_state"

    key: Mapped[str] = mapped_column(String(128), primary_key=True)
    value: Mapped[str] = mapped_column(Text, nullable=False)


class ThreatIntelRow(Base):
    __tablename__ = "threat_intel_cache"

    indicator: Mapped[str] = mapped_column(String(64), primary_key=True)
    provider: Mapped[str] = mapped_column(String(64), nullable=False)
    abuse_confidence_score: Mapped[int] = mapped_column(Integer, nullable=False)
    total_reports: Mapped[int] = mapped_column(Integer, nullable=False)
    country_code: Mapped[str | None] = mapped_column(String(8))
    last_reported_at: Mapped[str | None] = mapped_column(String(64))
    fetched_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    raw_response: Mapped[dict[str, Any]] = mapped_column(_JSON_TYPE, nullable=False)


class ResponseRequestRow(Base):
    __tablename__ = "response_requests"
    __table_args__ = (Index("ix_response_requests_incident_status", "incident_fingerprint", "status"),)

    request_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    incident_fingerprint: Mapped[str] = mapped_column(
        ForeignKey("incidents.fingerprint", ondelete="CASCADE"), nullable=False
    )
    action: Mapped[str] = mapped_column(String(64), nullable=False)
    rationale: Mapped[str] = mapped_column(Text, nullable=False)
    requested_by: Mapped[str] = mapped_column(String(128), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    reviewer: Mapped[str | None] = mapped_column(String(128))
    decision_notes: Mapped[str] = mapped_column(Text, nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class SentinelStore:
    def __init__(self, database_url: str) -> None:
        connect_args = {"check_same_thread": False} if database_url.startswith("sqlite") else {}
        self.engine = create_engine(database_url, pool_pre_ping=True, connect_args=connect_args)
        if self.engine.dialect.name == "sqlite":
            event.listen(self.engine, "connect", self._configure_sqlite)
        self._sessions = sessionmaker(self.engine, expire_on_commit=False)

    @staticmethod
    def _configure_sqlite(connection: Any, _: Any) -> None:
        cursor = connection.cursor()
        cursor.execute("PRAGMA journal_mode=WAL")
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

    def initialize(self) -> None:
        Base.metadata.create_all(self.engine)

    def close(self) -> None:
        self.engine.dispose()

    def save_events(self, events: list[NormalizedEvent]) -> int:
        if not events:
            return 0
        values = [
            {
                column.name: getattr(EventRow.from_event(item), column.name)
                for column in EventRow.__table__.columns
                if column.name != "id"
            }
            for item in events
        ]
        dialect = self.engine.dialect.name
        if dialect == "sqlite":
            statement = sqlite_insert(EventRow).values(values).on_conflict_do_nothing(
                index_elements=["source_index", "source_document_id"]
            )
        elif dialect == "postgresql":
            statement = postgresql_insert(EventRow).values(values).on_conflict_do_nothing(
                index_elements=["source_index", "source_document_id"]
            )
        else:
            raise RuntimeError(f"Unsupported database dialect: {dialect}")
        with self._sessions.begin() as session:
            result = session.execute(statement)
        return int(result.rowcount or 0)

    def save_incidents(self, detections: list[Detection]) -> int:
        if not detections:
            return 0
        now = datetime.now(timezone.utc)
        values = [
            {
                column.name: getattr(IncidentRow.from_detection(detection, now), column.name)
                for column in IncidentRow.__table__.columns
            }
            for detection in detections
        ]
        dialect = self.engine.dialect.name
        if dialect == "sqlite":
            statement = sqlite_insert(IncidentRow).values(values).on_conflict_do_nothing(
                index_elements=["fingerprint"]
            )
        elif dialect == "postgresql":
            statement = postgresql_insert(IncidentRow).values(values).on_conflict_do_nothing(
                index_elements=["fingerprint"]
            )
        else:
            raise RuntimeError(f"Unsupported database dialect: {dialect}")
        with self._sessions.begin() as session:
            result = session.execute(statement)
        return int(result.rowcount or 0)

    def list_recent_events(self, since: datetime, limit: int = 10000) -> list[NormalizedEvent]:
        statement = (
            select(EventRow)
            .where(EventRow.occurred_at >= since)
            .order_by(EventRow.occurred_at.asc())
            .limit(limit)
        )
        with self._sessions() as session:
            return [row.to_event() for row in session.scalars(statement)]

    def list_events(self, limit: int = 250) -> list[dict[str, Any]]:
        statement = select(EventRow).order_by(EventRow.occurred_at.desc()).limit(limit)
        with self._sessions() as session:
            return [self._event_dict(row) for row in session.scalars(statement)]

    def search_events(
        self,
        *,
        search: str = "",
        severities: list[str] | None = None,
        hosts: list[str] | None = None,
        event_ids: list[str] | None = None,
        source_ips: list[str] | None = None,
        usernames: list[str] | None = None,
        processes: list[str] | None = None,
        categories: list[str] | None = None,
        since: datetime | None = None,
        limit: int = 1000,
    ) -> list[dict[str, Any]]:
        statement = select(EventRow)
        if since is not None:
            statement = statement.where(EventRow.occurred_at >= since)
        if severities:
            statement = statement.where(EventRow.severity.in_([item.lower() for item in severities]))
        if hosts:
            statement = statement.where(EventRow.host.in_(hosts))
        if event_ids:
            statement = statement.where(EventRow.event_id.in_(event_ids))
        if source_ips:
            statement = statement.where(EventRow.source_ip.in_(source_ips))
        if usernames:
            statement = statement.where(EventRow.username.in_(usernames))
        if processes:
            statement = statement.where(EventRow.process_name.in_(processes))
        if categories:
            statement = statement.where(EventRow.category.in_(categories))
        if search.strip():
            pattern = f"%{search.strip()}%"
            statement = statement.where(
                or_(
                    EventRow.host.ilike(pattern),
                    EventRow.description.ilike(pattern),
                    EventRow.username.ilike(pattern),
                    EventRow.process_name.ilike(pattern),
                    EventRow.command_line.ilike(pattern),
                    EventRow.source_ip.ilike(pattern),
                    EventRow.destination_ip.ilike(pattern),
                    EventRow.event_id.ilike(pattern),
                )
            )
        statement = statement.order_by(EventRow.occurred_at.desc()).limit(max(1, limit))
        with self._sessions() as session:
            return [self._event_dict(row) for row in session.scalars(statement)]

    def get_events(self, keys: list[str]) -> list[dict[str, Any]]:
        parsed_keys = [key.split(":", 1) for key in keys if ":" in key]
        if not parsed_keys:
            return []
        with self._sessions() as session:
            rows = session.scalars(
                select(EventRow).where(
                    tuple_(EventRow.source_index, EventRow.source_document_id).in_(parsed_keys)
                )
            )
            return [self._event_dict(row) for row in rows]

    @staticmethod
    def _event_dict(row: EventRow) -> dict[str, Any]:
        return {
            "source_index": row.source_index,
            "source_document_id": row.source_document_id,
            "occurred_at": row.occurred_at,
            "host": row.host,
            "source": row.source,
            "event_id": row.event_id,
            "severity": row.severity,
            "category": row.category,
            "description": row.description,
            "source_ip": row.source_ip,
            "destination_ip": row.destination_ip,
            "username": row.username,
            "process_name": row.process_name,
            "command_line": row.command_line,
            "rule_id": row.rule_id,
            "mitre_techniques": row.mitre_techniques,
            "raw_event": row.raw_event,
        }

    def list_incidents(self, status: str | None = None, limit: int = 500) -> list[dict[str, Any]]:
        statement = select(IncidentRow).order_by(IncidentRow.created_at.desc()).limit(limit)
        if status:
            statement = statement.where(IncidentRow.status == status)
        with self._sessions() as session:
            return [row.as_dict() for row in session.scalars(statement)]

    def get_incident(self, fingerprint: str) -> dict[str, Any] | None:
        with self._sessions() as session:
            row = session.get(IncidentRow, fingerprint)
            return row.as_dict() if row else None

    def assign_incident(self, fingerprint: str, analyst: str) -> None:
        if not analyst.strip():
            raise ValueError("Analyst identity is required")
        if self.get_incident(fingerprint) is None:
            raise KeyError(f"Incident not found: {fingerprint}")
        self.set_value(f"incident_assignment:{fingerprint}", analyst.strip())

    def get_incident_assignment(self, fingerprint: str) -> str:
        return self.get_value(f"incident_assignment:{fingerprint}") or "Unassigned"

    def create_manual_incident(
        self,
        *,
        title: str,
        severity: str,
        host: str,
        description: str,
        analyst_notes: str = "",
        evidence_keys: list[str] | None = None,
    ) -> dict[str, Any]:
        if severity not in {"low", "medium", "high", "critical"}:
            raise ValueError("Unsupported incident severity")
        if not title.strip() or not host.strip() or not description.strip():
            raise ValueError("Title, host, and description are required")
        now = datetime.now(timezone.utc)
        row = IncidentRow(
            fingerprint=uuid4().hex,
            detection_type="analyst_created",
            title=title.strip(),
            severity=severity,
            confidence=100,
            host=host.strip(),
            created_at=now,
            updated_at=now,
            description=description.strip(),
            evidence_keys=list(evidence_keys or []),
            mitre_techniques=[],
            mitre_tactics=[],
            status="new",
            analyst_notes=analyst_notes.strip(),
            resolved_at=None,
        )
        with self._sessions.begin() as session:
            session.add(row)
        return row.as_dict()

    def update_incident(self, fingerprint: str, status: str, analyst_notes: str) -> None:
        if status not in {"new", "open", "investigating", "contained", "resolved", "closed"}:
            raise ValueError("unsupported incident status")
        with self._sessions.begin() as session:
            row = session.get(IncidentRow, fingerprint)
            if row is None:
                raise KeyError(f"Incident not found: {fingerprint}")
            now = datetime.now(timezone.utc)
            row.status = status
            row.analyst_notes = analyst_notes.strip()
            row.updated_at = now
            row.resolved_at = now if status in {"resolved", "closed"} else None

    def get_value(self, key: str) -> str | None:
        with self._sessions() as session:
            row = session.get(ServiceState, key)
            return row.value if row else None

    def set_value(self, key: str, value: str) -> None:
        with self._sessions.begin() as session:
            row = session.get(ServiceState, key)
            if row is None:
                session.add(ServiceState(key=key, value=value))
            else:
                row.value = value

    def save_threat_intel(self, result: IPReputation) -> None:
        values = {
            "indicator": result.indicator,
            "provider": result.provider,
            "abuse_confidence_score": result.abuse_confidence_score,
            "total_reports": result.total_reports,
            "country_code": result.country_code,
            "last_reported_at": result.last_reported_at,
            "fetched_at": result.fetched_at,
            "raw_response": result.raw_response,
        }
        update_values = {key: value for key, value in values.items() if key != "indicator"}
        if self.engine.dialect.name == "sqlite":
            statement = sqlite_insert(ThreatIntelRow).values(**values).on_conflict_do_update(
                index_elements=["indicator"], set_=update_values
            )
        elif self.engine.dialect.name == "postgresql":
            statement = postgresql_insert(ThreatIntelRow).values(**values).on_conflict_do_update(
                index_elements=["indicator"], set_=update_values
            )
        else:
            raise RuntimeError(f"Unsupported database dialect: {self.engine.dialect.name}")
        with self._sessions.begin() as session:
            session.execute(statement)

    def get_threat_intel(self, indicator: str) -> dict[str, Any] | None:
        with self._sessions() as session:
            row = session.get(ThreatIntelRow, indicator)
            if row is None:
                return None
            fetched_at = row.fetched_at
            if fetched_at.tzinfo is None:
                fetched_at = fetched_at.replace(tzinfo=timezone.utc)
            return {
                "indicator": row.indicator,
                "provider": row.provider,
                "abuse_confidence_score": row.abuse_confidence_score,
                "total_reports": row.total_reports,
                "country_code": row.country_code,
                "last_reported_at": row.last_reported_at,
                "fetched_at": fetched_at.astimezone(timezone.utc),
                "raw_response": row.raw_response,
            }

    def create_response_request(
        self,
        incident_fingerprint: str,
        action: str,
        rationale: str,
        requested_by: str,
    ) -> dict[str, Any]:
        if action not in SAFE_RESPONSE_ACTIONS:
            raise ValueError("Unsupported safe response request")
        if not rationale.strip() or not requested_by.strip():
            raise ValueError("A rationale and requester identity are required")
        now = datetime.now(timezone.utc)
        row = ResponseRequestRow(
            request_id=uuid4().hex,
            incident_fingerprint=incident_fingerprint,
            action=action,
            rationale=rationale.strip(),
            requested_by=requested_by.strip(),
            status="pending",
            reviewer=None,
            decision_notes="",
            created_at=now,
            updated_at=now,
        )
        with self._sessions.begin() as session:
            if session.get(IncidentRow, incident_fingerprint) is None:
                raise KeyError(f"Incident not found: {incident_fingerprint}")
            session.add(row)
        return self._response_request_dict(row)

    def list_response_requests(self, incident_fingerprint: str) -> list[dict[str, Any]]:
        statement = (
            select(ResponseRequestRow)
            .where(ResponseRequestRow.incident_fingerprint == incident_fingerprint)
            .order_by(ResponseRequestRow.created_at.desc())
        )
        with self._sessions() as session:
            return [self._response_request_dict(row) for row in session.scalars(statement)]

    def update_response_request(
        self,
        request_id: str,
        status: str,
        reviewer: str,
        decision_notes: str = "",
    ) -> None:
        if status not in {"approved", "rejected", "completed"}:
            raise ValueError("status must be approved, rejected, or completed")
        if not reviewer.strip():
            raise ValueError("Reviewer identity is required")
        with self._sessions.begin() as session:
            row = session.get(ResponseRequestRow, request_id)
            if row is None:
                raise KeyError(f"Response request not found: {request_id}")
            allowed = {"pending": {"approved", "rejected"}, "approved": {"completed"}}
            if status not in allowed.get(row.status, set()):
                raise ValueError(f"Cannot transition response request from {row.status} to {status}")
            row.status = status
            row.reviewer = reviewer.strip()
            row.decision_notes = decision_notes.strip()
            row.updated_at = datetime.now(timezone.utc)

    @staticmethod
    def _response_request_dict(row: ResponseRequestRow) -> dict[str, Any]:
        return {
            "request_id": row.request_id,
            "incident_fingerprint": row.incident_fingerprint,
            "action": row.action,
            "rationale": row.rationale,
            "requested_by": row.requested_by,
            "status": row.status,
            "reviewer": row.reviewer,
            "decision_notes": row.decision_notes,
            "created_at": row.created_at,
            "updated_at": row.updated_at,
        }

    def set_ingestion_status(self, *, success_at: datetime | None = None, error: str | None = None) -> None:
        if success_at is not None:
            self.set_value("wazuh_last_success", success_at.astimezone(timezone.utc).isoformat())
        self.set_value("wazuh_last_error", error or "")

    def dashboard_metrics(self) -> dict[str, Any]:
        with self._sessions() as session:
            event_count = session.scalar(select(func.count(EventRow.id)))
            total_events = int(event_count or 0)
        severity_counts = {severity.value: 0 for severity in Severity}
        with self._sessions() as session:
            for severity, count in session.execute(
                select(IncidentRow.severity, func.count(IncidentRow.fingerprint))
                .where(IncidentRow.status != "resolved")
                .group_by(IncidentRow.severity)
            ):
                severity_counts[severity] = int(count)
            sources = dict(
                session.execute(
                    select(EventRow.source, func.count(EventRow.id)).group_by(EventRow.source)
                ).all()
            )
            top_ips = session.execute(
                select(EventRow.source_ip, func.count(EventRow.id))
                .where(EventRow.source_ip.is_not(None))
                .group_by(EventRow.source_ip)
                .order_by(func.count(EventRow.id).desc())
                .limit(10)
            ).all()
            endpoints = dict(
                session.execute(
                    select(EventRow.host, func.max(EventRow.occurred_at)).group_by(EventRow.host)
                ).all()
            )
        return {
            "total_events": total_events,
            "active_alerts": severity_counts,
            "source_counts": {source: int(count) for source, count in sources.items()},
            "top_source_ips": [(address, int(count)) for address, count in top_ips],
            "endpoints": endpoints,
        }