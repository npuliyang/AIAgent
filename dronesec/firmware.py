"""Firmware collection and analysis utilities."""
from __future__ import annotations

import hashlib
import json
import os
import re
from dataclasses import dataclass
from typing import Iterable, List, Optional

from .models import FirmwareFinding, FirmwareReport

# Common suspicious string signatures to look for in firmware blobs.
SUSPICIOUS_STRINGS: Iterable[bytes] = (
    b"telnetd",
    b"dropbear",
    b"debug",
    b"backdoor",
    b"password",
    b"/bin/sh",
    b"chmod 777",
)


@dataclass
class FirmwareCollector:
    """Collects firmware images and extracts metadata."""

    image_path: str

    def collect(self) -> FirmwareReport:
        if not os.path.exists(self.image_path):
            raise FileNotFoundError(f"Firmware image '{self.image_path}' not found")
        size = os.path.getsize(self.image_path)
        sha256 = hashlib.sha256()
        with open(self.image_path, "rb") as firmware:
            for chunk in iter(lambda: firmware.read(4096), b""):
                sha256.update(chunk)
        return FirmwareReport(
            image_path=self.image_path,
            sha256=sha256.hexdigest(),
            size_bytes=size,
        )


class FirmwareAnalyzer:
    """Executes a set of static checks against a firmware image."""

    def __init__(
        self,
        baseline_signature_file: Optional[str] = None,
        approved_digests: Optional[List[str]] = None,
    ) -> None:
        self.baseline_signature_file = baseline_signature_file
        self.approved_digests = approved_digests or []

    def _load_baseline_signature(self) -> Optional[str]:
        if not self.baseline_signature_file:
            return None
        if not os.path.exists(self.baseline_signature_file):
            raise FileNotFoundError(
                f"Baseline signature file '{self.baseline_signature_file}' not found"
            )
        with open(self.baseline_signature_file, "r", encoding="utf-8") as baseline:
            try:
                data = json.load(baseline)
            except json.JSONDecodeError as exc:
                raise ValueError(
                    f"Baseline signature file '{self.baseline_signature_file}' is not valid JSON"
                ) from exc
        digest = data.get("sha256")
        if not digest:
            raise ValueError("Baseline signature file must contain a 'sha256' field")
        return digest

    def _scan_for_suspicious_strings(self, image_path: str) -> List[FirmwareFinding]:
        findings: List[FirmwareFinding] = []
        with open(image_path, "rb") as firmware:
            content = firmware.read()
        for signature in SUSPICIOUS_STRINGS:
            occurrences = [m.start() for m in re.finditer(re.escape(signature), content)]
            if occurrences:
                findings.append(
                    FirmwareFinding(
                        issue=f"Suspicious string '{signature.decode(errors='ignore')}' detected",
                        severity="high" if signature in {b"backdoor", b"/bin/sh"} else "medium",
                        details=(
                            "Found at offsets: "
                            + ", ".join(f"0x{offset:x}" for offset in occurrences[:10])
                            + ("..." if len(occurrences) > 10 else "")
                        ),
                    )
                )
        return findings

    def _check_hardcoded_credentials(self, image_path: str) -> List[FirmwareFinding]:
        pattern = re.compile(rb"user(name)?\s*=\s*(\w+).*pass(word)?\s*=\s*(\w+)", re.IGNORECASE)
        findings: List[FirmwareFinding] = []
        with open(image_path, "rb") as firmware:
            content = firmware.read()
        for match in pattern.finditer(content):
            username = match.group(2).decode(errors="ignore")
            password = match.group(4).decode(errors="ignore")
            findings.append(
                FirmwareFinding(
                    issue="Hard-coded credential pair detected",
                    severity="critical",
                    details=f"username='{username}', password='{password}'",
                )
            )
        return findings

    def analyze(self, report: FirmwareReport) -> FirmwareReport:
        findings: List[FirmwareFinding] = []
        baseline_digest = self._load_baseline_signature()
        if baseline_digest:
            report.baseline_digest = baseline_digest
            if baseline_digest != report.sha256:
                findings.append(
                    FirmwareFinding(
                        issue="Firmware hash mismatch",
                        severity="critical",
                        details=(
                            "Calculated SHA-256 does not match baseline signature. "
                            f"expected={baseline_digest} actual={report.sha256}"
                        ),
                    )
                )
        if self.approved_digests:
            report.signature_valid = report.sha256 in self.approved_digests
            if not report.signature_valid:
                findings.append(
                    FirmwareFinding(
                        issue="Firmware digest not in approved list",
                        severity="high",
                        details="Firmware image fails the trusted whitelist check",
                    )
                )
        findings.extend(self._scan_for_suspicious_strings(report.image_path))
        findings.extend(self._check_hardcoded_credentials(report.image_path))
        report.findings = findings
        return report
