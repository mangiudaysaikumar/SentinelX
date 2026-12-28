from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from enum import StrEnum
from pathlib import PurePosixPath, PureWindowsPath
from typing import Any


class Severity(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass(frozen=True, slots=True)
class NormalizedEvent:
    source_index: str
    source_document_id: str
    occurred_at: datetime
    host: str
    source: str
    event_id: str | None
    severity: Severity
    category: str
    description: str
    source_ip: str | None
    destination_ip: str | None
    username: str | None
    process_name: str | None
    command_line: str | None
    rule_id: str | None
    mitre_techniques: tuple[str, ...]
    raw_event: dict[str, Any]

    @property
    def deduplication_key(self) -> str:
        return f"{self.source_index}:{self.source_document_id}"


def _get(data: dict[str, Any], *path: str) -> Any:
    value: Any = data
    for key in path:
        if not isinstance(value, dict):
            return None
        value = value.get(key)
    return value


def _first(data: dict[str, Any], *paths: tuple[str, ...]) -> Any:
    for path in paths:
        value = _get(data, *path)
        if value is not None and value != "":
            return value
    return None


def _text(value: Any) -> str | None:
    if isinstance(value, (str, int, float)) and not isinstance(value, bool):
        result = str(value).strip()
        return result or None
    return None


def _timestamp(value: Any) -> datetime:
    text = _text(value)
    if text is None:
        raise ValueError("Wazuh document has no supported event timestamp")
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError as error:
        raise ValueError(f"Invalid Wazuh event timestamp: {text!r}") from error
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _severity(document: dict[str, Any]) -> Severity:
    label = _first(document, ("event", "severity"), ("severity",))
    if isinstance(label, str):
        normalized = label.lower()
        if normalized in Severity._value2member_map_:
            return Severity(normalized)

    level = _first(document, ("rule", "level"), ("event", "severity"))
    try:
        numeric_level = int(level)
    except (TypeError, ValueError):
        return Severity.LOW

    if "rule" in document and numeric_level <= 15:
        if numeric_level >= 12:
            return Severity.CRITICAL
        if numeric_level >= 8:
            return Severity.HIGH
        if numeric_level >= 5:
            return Severity.MEDIUM
        return Severity.LOW

    if numeric_level >= 80:
        return Severity.CRITICAL
    if numeric_level >= 60:
        return Severity.HIGH
    if numeric_level >= 30:
        return Severity.MEDIUM
    return Severity.LOW


def _category(document: dict[str, Any]) -> str:
    category = _first(
        document,
        ("event", "category"),
        ("category",),
        ("rule", "groups"),
    )
    if isinstance(category, list):
        values = [str(value).lower() for value in category]
        joined = " ".join(values)
        if any(term in joined for term in ("auth", "login", "ssh")):
            return "authentication"
        if any(term in joined for term in ("network", "firewall", "connection")):
            return "network"
        if any(term in joined for term in ("syscheck", "file_integrity")):
            return "file_integrity"
        if any(term in joined for term in ("process", "sysmon")):
            return "process"
        return values[0] if values else "unknown"
    if isinstance(category, str):
        if category:
            return category.lower()
    return "unknown"


def _mitre_ids(document: dict[str, Any]) -> tuple[str, ...]:
    value = _first(
        document,
        ("mitre", "technique", "id"),
        ("mitre", "techniques", "id"),
        ("mitre", "id"),
        ("rule", "mitre", "id"),
    )
    if isinstance(value, str):
        return (value,)
    if isinstance(value, list):
        ids: list[str] = []
        for item in value:
            if isinstance(item, dict):
                technique_id = _text(item.get("id"))
                if technique_id:
                    ids.append(technique_id)
            else:
                technique_id = _text(item)
                if technique_id:
                    ids.append(technique_id)
        return tuple(dict.fromkeys(ids))
    return ()


def _process_name(document: dict[str, Any]) -> str | None:
    name = _first(
        document,
        ("process", "name"),
        ("win", "eventdata", "image"),
        ("data", "win", "eventdata", "image"),
    )
    executable = _text(name) or _text(
        _first(document, ("process", "executable"), ("process", "path"))
    )
    if executable is None:
        return None
    return PureWindowsPath(executable).name or PurePosixPath(executable).name


def normalize_wazuh_document(
    index: str, document_id: str, document: dict[str, Any]
) -> NormalizedEvent:
    """Normalize one Wazuh Common Schema event or legacy alert document."""
    occurred_at = _timestamp(
        _first(document, ("@timestamp",), ("timestamp",), ("event", "created"))
    )
    host = _text(
        _first(document, ("host", "name"), ("agent", "name"), ("hostname",))
    ) or "unknown"
    event_source = _text(
        _first(
            document,
            ("event", "provider"),
            ("event", "dataset"),
            ("integration", "name"),
            ("decoder", "name"),
        )
    ) or "wazuh"
    event_id = _text(
        _first(
            document,
            ("event", "code"),
            ("win", "system", "eventID"),
            ("data", "win", "system", "eventID"),
        )
    )
    description = _text(
        _first(document, ("message",), ("rule", "description"), ("full_log",))
    ) or "Wazuh event"
    source_ip = _text(
        _first(document, ("source", "ip"), ("data", "srcip"), ("srcip",))
    )
    destination_ip = _text(
        _first(
            document,
            ("destination", "ip"),
            ("data", "dstip"),
            ("dstip",),
        )
    )
    username = _text(
        _first(
            document,
            ("user", "name"),
            ("data", "srcuser"),
            ("data", "dstuser"),
            ("win", "eventdata", "targetUserName"),
            ("data", "win", "eventdata", "targetUserName"),
        )
    )
    command_line = _text(
        _first(
            document,
            ("process", "command_line"),
            ("win", "eventdata", "commandLine"),
            ("data", "win", "eventdata", "commandLine"),
            ("data", "command"),
        )
    )
    rule_id = _text(_first(document, ("rule", "id"), ("rule_id",)))

    return NormalizedEvent(
        source_index=index,
        source_document_id=document_id,
        occurred_at=occurred_at,
        host=host,
        source=event_source,
        event_id=event_id,
        severity=_severity(document),
        category=_category(document),
        description=description,
        source_ip=source_ip,
        destination_ip=destination_ip,
        username=username,
        process_name=_process_name(document),
        command_line=command_line,
        rule_id=rule_id,
        mitre_techniques=_mitre_ids(document),
        raw_event=document,
    )