"""
Data models for persistence entries, risk levels, and categories.
"""

from enum import Enum
from dataclasses import dataclass, field
from typing import List, Optional

class RiskLevel(Enum):
    HIGH = "HIGH"
    SUSPICIOUS = "SUSPICIOUS"
    CLEAN = "CLEAN"
    DEAD = "DEAD"

    @property
    def color(self) -> str:
        return {
            RiskLevel.HIGH: "#EF4444",
            RiskLevel.SUSPICIOUS: "#F59E0B",
            RiskLevel.CLEAN: "#10B981",
            RiskLevel.DEAD: "#9CA3AF"
        }[self]

    @property
    def label(self) -> str:
        return {
            RiskLevel.HIGH: "HIGH RISK",
            RiskLevel.SUSPICIOUS: "SUSPICIOUS",
            RiskLevel.CLEAN: "CLEAN / NORMAL",
            RiskLevel.DEAD: "DEAD ENTRY"
        }[self]

class Category(Enum):
    REGISTRY_RUN = "Registry (Run/RunOnce)"
    WINLOGON = "Winlogon / Shell"
    STARTUP = "Startup Folder"
    SCHEDULED_TASK = "Scheduled Task"
    SERVICE = "Windows Service"

@dataclass
class PersistenceEntry:
    id: str
    name: str
    category: Category
    source_location: str
    raw_command: str
    resolved_path: Optional[str]
    file_exists: bool
    risk_level: RiskLevel
    risk_reasons: List[str] = field(default_factory=list)
    mitre_id: str = "T1547.001"
    
    def to_dict(self):
        return {
            "id": self.id,
            "name": self.name,
            "category": self.category.value,
            "source_location": self.source_location,
            "raw_command": self.raw_command,
            "resolved_path": self.resolved_path,
            "file_exists": self.file_exists,
            "risk_level": self.risk_level.value,
            "risk_reasons": self.risk_reasons,
            "mitre_id": self.mitre_id
        }
