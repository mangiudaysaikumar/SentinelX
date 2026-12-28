from __future__ import annotations

import hashlib
import json
import re
from collections import defaultdict
from dataclasses import dataclass
from datetime import timedelta
from typing import Iterable

from sentinelx.attack import map_techniques
from sentinelx.events import NormalizedEvent, Severity


@dataclass(frozen=True, slots=True)
class Detection:
    fingerprint: str
    detection_type: str
    title: str
    severity: Severity
    confidence: int
    host: str
    created_at: object
    description: str
    evidence_keys: tuple[str, ...]
    mitre_techniques: tuple[str, ...]
    mitre_tactics: tuple[str, ...]


_POWERSHELL_INDICATORS = re.compile(
    r"(?:\s-(?:enc|encodedcommand)\b|frombase64string|downloadstring|"
    r"invoke-expression|\biex\b|new-object\s+net\.webclient|"
    r"start-bitstransfer|hidden\s+-windowstyle)",
    re.IGNORECASE,
)
_SUSPICIOUS_EXECUTABLES = {
    "mimikatz.exe": "T1003.001",
    "mshta.exe": "T1218.005",
    "regsvr32.exe": "T1218.010",
    "rundll32.exe": "T1218.011",
}
_PERSISTENCE_MARKERS: tuple[tuple[str, str], ...] = (
    (r"\\currentversion\\run", "T1547.001"),
    (r"\\startup\\", "T1547.001"),
    (r"/etc/cron", "T1053.003"),
    (r"/var/spool/cron", "T1053.003"),
    (r"/etc/systemd/system/", "T1053.005"),
    (r"\\system32\\tasks\\", "T1053.005"),
    (r"\.ssh/authorized_keys", "T1098.004"),
)
_PRIVILEGE_GROUPS = {"privilege_escalation", "privilege_escalation_attempt", "privilege_escalation_success"}
_AUTH_FAILURE_MARKERS = (
    "authentication failed",
    "login failed",
    "failed password",
    "invalid password",
    "failed logon",
    "authentication failure",
)


def _destination_port(raw_event: dict[str, object]) -> int | None:
    for path in (("destination", "port"), ("data", "dstport"), ("dstport",)):
        value: object = raw_event
        for key in path:
            if not isinstance(value, dict):
                value = None
                break
            value = value.get(key)
        try:
            port = int(value)
        except (TypeError, ValueError):
            continue
        if 0 < port <= 65535:
            return port
    return None


class DetectionEngine:
    def __init__(self, brute_force_threshold: int = 5, correlation_window: timedelta = timedelta(minutes=5)) -> None:
        if brute_force_threshold < 2:
            raise ValueError("brute_force_threshold must be at least 2")
        if correlation_window <= timedelta(0):
            raise ValueError("correlation_window must be positive")
        self.brute_force_threshold = brute_force_threshold
        self.correlation_window = correlation_window

    def analyze(self, events: Iterable[NormalizedEvent]) -> list[Detection]:
        ordered_events = sorted(events, key=lambda event: event.occurred_at)
        detections: list[Detection] = []
        failures: dict[tuple[str, str], list[NormalizedEvent]] = defaultdict(list)

        for event in ordered_events:
            detections.extend(self._event_detections(event))
            if self._is_authentication_failure(event):
                principal = event.source_ip or event.username or "unknown-source"
                failures[(event.host, principal)].append(event)

        detections.extend(self._new_network_destinations(ordered_events))

        for (host, principal), failed_events in failures.items():
            for end_index, latest in enumerate(failed_events):
                window_start = latest.occurred_at - self.correlation_window
                correlated = [
                    event
                    for event in failed_events[: end_index + 1]
                    if event.occurred_at >= window_start
                ]
                if len(correlated) >= self.brute_force_threshold:
                    techniques = {"T1110"}
                    detections.append(
                        self._build(
                            detection_type="repeated_authentication_failures",
                            title="Repeated failed logins",
                            severity=Severity.HIGH if len(correlated) < 10 else Severity.CRITICAL,
                            confidence=min(98, 65 + len(correlated) * 5),
                            host=host,
                            created_at=latest.occurred_at,
                            description=(
                                f"{len(correlated)} failed authentication events from {principal} "
                                f"were observed within {int(self.correlation_window.total_seconds())} seconds."
                            ),
                            evidence=correlated,
                            techniques=techniques,
                        )
                    )
                    break

        unique: dict[str, Detection] = {}
        for detection in detections:
            unique[detection.fingerprint] = detection
        return sorted(unique.values(), key=lambda item: (item.created_at, item.title))

    @staticmethod
    def _new_network_destinations(events: list[NormalizedEvent]) -> list[Detection]:
        observed_counts: dict[str, int] = defaultdict(int)
        observed_destinations: dict[str, set[tuple[str, int]]] = defaultdict(set)
        detections: list[Detection] = []
        for event in events:
            if event.category != "network" or not event.destination_ip:
                continue
            port = _destination_port(event.raw_event)
            if port is None:
                continue
            destination = (event.destination_ip, port)
            if observed_counts[event.host] >= 20 and destination not in observed_destinations[event.host]:
                detections.append(
                    DetectionEngine._build(
                        detection_type="new_network_destination",
                        title="New network destination after baseline",
                        severity=Severity.MEDIUM,
                        confidence=55,
                        host=event.host,
                        created_at=event.occurred_at,
                        description=(
                            f"{event.host} contacted a destination IP/port not seen in the "
                            f"available recent baseline: {event.destination_ip}:{port}. "
                            "Review whether the connection is expected."
                        ),
                        evidence=[event],
                        techniques=set(),
                    )
                )
            observed_counts[event.host] += 1
            observed_destinations[event.host].add(destination)
        return detections

    def _event_detections(self, event: NormalizedEvent) -> list[Detection]:
        detections: list[Detection] = []
        command = (event.command_line or "").strip()
        process_name = (event.process_name or "").lower()

        if process_name in {"powershell.exe", "pwsh.exe", "powershell", "pwsh"} and _POWERSHELL_INDICATORS.search(command):
            detections.append(
                self._build(
                    detection_type="suspicious_powershell",
                    title="Suspicious PowerShell command",
                    severity=Severity.HIGH,
                    confidence=85,
                    host=event.host,
                    created_at=event.occurred_at,
                    description="PowerShell command line contains an obfuscation or download/execution indicator.",
                    evidence=[event],
                    techniques={"T1059.001"},
                )
            )

        if process_name in _SUSPICIOUS_EXECUTABLES:
            technique_id = _SUSPICIOUS_EXECUTABLES[process_name]
            detections.append(
                self._build(
                    detection_type="suspicious_process_execution",
                    title=f"Sensitive utility executed: {process_name}",
                    severity=Severity.HIGH,
                    confidence=70,
                    host=event.host,
                    created_at=event.occurred_at,
                    description="A dual-use or credential-access utility was observed; review its command line and parent process.",
                    evidence=[event],
                    techniques={technique_id},
                )
            )

        raw_groups = event.raw_event.get("rule", {}).get("groups", [])
        if isinstance(raw_groups, str):
            raw_groups = [raw_groups]
        groups = {str(group).lower() for group in raw_groups} if isinstance(raw_groups, list) else set()
        if event.category == "privilege_escalation" or groups & _PRIVILEGE_GROUPS:
            known = set(event.mitre_techniques)
            detections.append(
                self._build(
                    detection_type="privilege_escalation_signal",
                    title="Privilege-escalation signal",
                    severity=max((event.severity, Severity.MEDIUM), key=lambda level: list(Severity).index(level)),
                    confidence=75,
                    host=event.host,
                    created_at=event.occurred_at,
                    description="Wazuh classified this event as a privilege-escalation signal; verify authorization and surrounding activity.",
                    evidence=[event],
                    techniques=known,
                )
            )

        searchable = " ".join((event.description, command, str(event.raw_event.get("file", {}).get("path", "")))).lower()
        for marker, technique_id in _PERSISTENCE_MARKERS:
            if re.search(marker, searchable, re.IGNORECASE):
                detections.append(
                    self._build(
                        detection_type="possible_persistence",
                        title="Possible persistence location modified",
                        severity=Severity.HIGH,
                        confidence=75,
                        host=event.host,
                        created_at=event.occurred_at,
                        description=f"Event references a persistence-sensitive location: {marker}.",
                        evidence=[event],
                        techniques={technique_id},
                    )
                )
                break

        if event.category == "network" and event.severity in {Severity.HIGH, Severity.CRITICAL}:
            detections.append(
                self._build(
                    detection_type="high_severity_network_event",
                    title="High-severity network event",
                    severity=event.severity,
                    confidence=70,
                    host=event.host,
                    created_at=event.occurred_at,
                    description="Wazuh reported high-severity network activity; inspect the original event and destination context.",
                    evidence=[event],
                    techniques=set(event.mitre_techniques),
                )
            )

        return detections

    @staticmethod
    def _is_authentication_failure(event: NormalizedEvent) -> bool:
        if event.category != "authentication":
            return False
        outcome = event.raw_event.get("event", {}).get("outcome")
        if isinstance(outcome, str) and outcome.lower() in {"failure", "failed"}:
            return True
        if event.event_id == "4625":
            return True
        text = " ".join((event.description, str(event.raw_event.get("rule", {}).get("groups", "")))).lower()
        return any(marker in text for marker in _AUTH_FAILURE_MARKERS) or "authentication_failed" in text

    @staticmethod
    def _build(
        *,
        detection_type: str,
        title: str,
        severity: Severity,
        confidence: int,
        host: str,
        created_at: object,
        description: str,
        evidence: list[NormalizedEvent],
        techniques: set[str],
    ) -> Detection:
        evidence_keys = tuple(sorted({event.deduplication_key for event in evidence}))
        payload = json.dumps([detection_type, host, evidence_keys], separators=(",", ":"))
        mapped = map_techniques(techniques)
        all_techniques = tuple(sorted(techniques))
        tactics = tuple(sorted({tactic for technique in mapped for tactic in technique.tactics}))
        return Detection(
            fingerprint=hashlib.sha256(payload.encode("utf-8")).hexdigest(),
            detection_type=detection_type,
            title=title,
            severity=severity,
            confidence=confidence,
            host=host,
            created_at=created_at,
            description=description,
            evidence_keys=evidence_keys,
            mitre_techniques=all_techniques,
            mitre_tactics=tactics,
        )