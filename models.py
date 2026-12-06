from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Literal


class ActionDecision(str, Enum):
    ALLOW = "ALLOW"
    ALLOW_WITH_MONITORING = "ALLOW_WITH_MONITORING"
    REQUIRE_APPROVAL = "REQUIRE_APPROVAL"
    BLOCK = "BLOCK"


UserRole = Literal["standard", "privileged", "executive", "contractor"]
SensitivityLevel = Literal["public", "internal", "confidential", "restricted"]


@dataclass(frozen=True)
class DeviceContext:
    vendor_id: str
    product_id: str
    serial_number: str
    device_class: str
    is_trusted: bool = False
    trusted_days: int = 0
    class_anomaly: bool = False

    @property
    def fingerprint(self) -> str:
        return f"{self.vendor_id.upper()}:{self.product_id.upper()}:{self.serial_number.upper()}"


@dataclass(frozen=True)
class UserContext:
    user_id: str
    role: UserRole = "standard"
    file_sensitivity: SensitivityLevel = "internal"
    event_hour: int = 10  # 0..23


@dataclass(frozen=True)
class HostContext:
    host_id: str
    on_managed_network: bool = True
    recent_security_events: int = 0
    antivirus_active: bool = True


@dataclass(frozen=True)
class TransferContext:
    file_types: tuple[str, ...] = ()
    file_count: int = 0
    total_size_mb: float = 0.0
    copy_rate_mb_per_min: float = 0.0


@dataclass(frozen=True)
class BaselineSnapshot:
    user_id: str
    version: int = 1
    sample_count: int = 0
    avg_file_count: float = 5.0
    avg_transfer_mb: float = 10.0
    avg_copy_rate_mb_per_min: float = 5.0
    normal_hours_start: int = 8
    normal_hours_end: int = 19


@dataclass(frozen=True)
class FileInspectionFinding:
    filename: str
    passed: bool
    reason: str
    detected_mime_or_type: str
    sha256: str
    flags: tuple[str, ...] = ()


@dataclass(frozen=True)
class InspectionSummary:
    passed: bool
    findings: tuple[FileInspectionFinding, ...] = ()

    @property
    def failure_reasons(self) -> list[str]:
        return [f"{f.filename}: {f.reason}" for f in self.findings if not f.passed]


@dataclass(frozen=True)
class SignalContribution:
    signal: str
    category: Literal["device", "user", "host", "transfer", "baseline", "inspection"]
    contribution: int
    detail: str


@dataclass(frozen=True)
class RiskDecision:
    decision: ActionDecision
    raw_score: int
    final_score: int
    thresholds_in_force: dict[str, int]
    contributions: tuple[SignalContribution, ...]
    hard_override_reason: str | None
    approved_override_applied: bool
    timestamp_utc: str
    input_summary: dict[str, object] = field(default_factory=dict)

    def to_audit_dict(self) -> dict[str, object]:
        return {
            "timestamp_utc": self.timestamp_utc,
            "decision": self.decision.value,
            "raw_score": self.raw_score,
            "final_score": self.final_score,
            "thresholds_in_force": dict(self.thresholds_in_force),
            "hard_override_reason": self.hard_override_reason,
            "approved_override_applied": self.approved_override_applied,
            "contributions": [
                {
                    "signal": c.signal,
                    "category": c.category,
                    "contribution": c.contribution,
                    "detail": c.detail,
                }
                for c in self.contributions
            ],
            "inputs": self.input_summary,
        }
