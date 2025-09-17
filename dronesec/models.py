"""Data models for drone security assessment."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Dict, Iterable, List, Optional


@dataclass
class FirmwareFinding:
    """Represents a single firmware security observation."""

    issue: str
    severity: str
    details: str


@dataclass
class FirmwareReport:
    """Outcome of the firmware analysis pipeline."""

    image_path: str
    sha256: str
    size_bytes: int
    baseline_digest: Optional[str] = None
    signature_valid: Optional[bool] = None
    findings: List[FirmwareFinding] = field(default_factory=list)

    def summary(self) -> Dict[str, int]:
        counts: Dict[str, int] = {}
        for finding in self.findings:
            counts[finding.severity] = counts.get(finding.severity, 0) + 1
        return counts


@dataclass
class PenTestScenario:
    """Describes a single flight control penetration test scenario."""

    name: str
    description: str
    requires_authentication: bool
    expected_response_time_ms: int
    allowed_commands: Iterable[str]


@dataclass
class PenTestFinding:
    """Represents an observation from a penetration test run."""

    scenario: str
    issue: str
    severity: str
    details: str


@dataclass
class PenTestReport:
    """Aggregated findings from multiple penetration scenarios."""

    executed_scenarios: List[str]
    findings: List[PenTestFinding] = field(default_factory=list)

    def failed_scenarios(self) -> List[str]:
        return sorted({finding.scenario for finding in self.findings})


@dataclass
class LinkFinding:
    """Single communication link observation."""

    issue: str
    severity: str
    details: str


@dataclass
class LinkReport:
    """Aggregated report for a communication link capture."""

    link_name: str
    protocol: str
    handshake_completed: bool
    observed_cipher: Optional[str]
    key_length: Optional[int]
    entropy_bits: Optional[float]
    findings: List[LinkFinding] = field(default_factory=list)


@dataclass
class EncryptionEvaluation:
    """Scoring output for encryption strength."""

    algorithm: Optional[str]
    key_length: Optional[int]
    meets_policy: bool
    score: float
    issues: List[str] = field(default_factory=list)


@dataclass
class SecurityAssessment:
    """Top level aggregated security assessment."""

    generated_at: datetime
    firmware: FirmwareReport
    pen_test: PenTestReport
    link: LinkReport
    encryption: EncryptionEvaluation

    def as_dict(self) -> Dict[str, object]:
        return {
            "generated_at": self.generated_at.isoformat(),
            "firmware": {
                "image_path": self.firmware.image_path,
                "sha256": self.firmware.sha256,
                "size_bytes": self.firmware.size_bytes,
                "baseline_digest": self.firmware.baseline_digest,
                "signature_valid": self.firmware.signature_valid,
                "findings": [finding.__dict__ for finding in self.firmware.findings],
            },
            "pen_test": {
                "executed_scenarios": self.pen_test.executed_scenarios,
                "findings": [finding.__dict__ for finding in self.pen_test.findings],
            },
            "communication": {
                "link_name": self.link.link_name,
                "protocol": self.link.protocol,
                "handshake_completed": self.link.handshake_completed,
                "observed_cipher": self.link.observed_cipher,
                "key_length": self.link.key_length,
                "entropy_bits": self.link.entropy_bits,
                "findings": [finding.__dict__ for finding in self.link.findings],
            },
            "encryption": {
                "algorithm": self.encryption.algorithm,
                "key_length": self.encryption.key_length,
                "meets_policy": self.encryption.meets_policy,
                "score": self.encryption.score,
                "issues": self.encryption.issues,
            },
        }
