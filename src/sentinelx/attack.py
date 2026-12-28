from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable


@dataclass(frozen=True, slots=True)
class Technique:
    technique_id: str
    name: str
    tactics: tuple[str, ...]


TECHNIQUES: dict[str, Technique] = {
    "T1003.001": Technique("T1003.001", "LSASS Memory", ("Credential Access",)),
    "T1053.003": Technique("T1053.003", "Cron", ("Execution", "Persistence", "Privilege Escalation")),
    "T1053.005": Technique("T1053.005", "Scheduled Task", ("Execution", "Persistence", "Privilege Escalation")),
    "T1059.001": Technique("T1059.001", "PowerShell", ("Execution",)),
    "T1098.004": Technique("T1098.004", "SSH Authorized Keys", ("Persistence", "Privilege Escalation")),
    "T1110": Technique("T1110", "Brute Force", ("Credential Access",)),
    "T1140": Technique("T1140", "Deobfuscate/Decode Files or Information", ("Defense Evasion",)),
    "T1218.005": Technique("T1218.005", "Mshta", ("Defense Evasion",)),
    "T1218.010": Technique("T1218.010", "Regsvr32", ("Defense Evasion",)),
    "T1218.011": Technique("T1218.011", "Rundll32", ("Defense Evasion",)),
    "T1547.001": Technique("T1547.001", "Registry Run Keys / Startup Folder", ("Persistence", "Privilege Escalation")),
}


def map_techniques(technique_ids: Iterable[str]) -> tuple[Technique, ...]:
    return tuple(
        TECHNIQUES[technique_id]
        for technique_id in dict.fromkeys(technique_ids)
        if technique_id in TECHNIQUES
    )