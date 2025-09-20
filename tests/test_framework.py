"""Unit tests for the drone security framework."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
from random import Random

from dronesec.communication import CommunicationLinkInspector, LinkFrame
from dronesec.encryption import EncryptionStrengthEvaluator
from dronesec.firmware import FirmwareAnalyzer, FirmwareCollector
from dronesec.flight_control import FlightControlPenTester, SimulatedFlightController
from dronesec.models import PenTestScenario
from dronesec.orchestrator import DroneSecurityFramework
from dronesec import run_interactive_assessment


def create_random_payloads(count: int, size: int, seed: int = 42) -> list[bytes]:
    rng = Random(seed)
    payloads = []
    for _ in range(count):
        payloads.append(bytes(rng.getrandbits(8) for _ in range(size)))
    return payloads


def test_full_assessment_pipeline(tmp_path: Path) -> None:
    firmware_bytes = (
        b"\x7fELF" + b"\x00" * 32 + b"backdoor" + b"username=admin password=123456" + b"\x00" * 10
    )
    firmware_path = tmp_path / "firmware.bin"
    firmware_path.write_bytes(firmware_bytes)

    digest = hashlib.sha256(firmware_bytes).hexdigest()
    baseline_file = tmp_path / "baseline.json"
    baseline_file.write_text(json.dumps({"sha256": digest}))

    collector = FirmwareCollector(str(firmware_path))
    analyzer = FirmwareAnalyzer(
        baseline_signature_file=str(baseline_file),
        approved_digests=[digest],
    )

    controller = SimulatedFlightController(
        secure_commands={"ARM": True, "OVERRIDE": True, "STATUS": False},
        response_profile={"ARM": 80, "OVERRIDE": 150, "STATUS": 40},
    )
    pen_tester = FlightControlPenTester(controller)

    link_inspector = CommunicationLinkInspector(required_algorithms=["aes-256-gcm"], minimum_key_bits=128)
    encryption_evaluator = EncryptionStrengthEvaluator(allowed_algorithms=["aes-256-gcm"])

    framework = DroneSecurityFramework(
        firmware_collector=collector,
        firmware_analyzer=analyzer,
        pen_tester=pen_tester,
        link_inspector=link_inspector,
        encryption_evaluator=encryption_evaluator,
    )

    scenarios = [
        PenTestScenario(
            name="Auth bypass",
            description="Attempt to arm without authentication",
            requires_authentication=True,
            expected_response_time_ms=120,
            allowed_commands=["ARM"],
        )
    ]

    payloads = create_random_payloads(5, 64)
    frames = [LinkFrame(timestamp=index * 0.1, payload=payload) for index, payload in enumerate(payloads)]

    assessment = framework.assess(
        pen_test_scenarios=scenarios,
        link_name="uplink",
        protocol="MAVLink",
        handshake_completed=True,
        observed_cipher="AES-256-GCM",
        key_length=256,
        frames=frames,
    )

    firmware_issues = {finding.issue for finding in assessment.firmware.findings}
    assert any("backdoor" in issue for issue in firmware_issues)
    assert any("Hard-coded credential" in finding.issue for finding in assessment.firmware.findings)

    pen_findings = [finding for finding in assessment.pen_test.findings if finding.scenario == "Auth bypass"]
    assert pen_findings, "Penetration test should record findings for authentication bypass"

    assert not assessment.link.findings, "Encrypted link should not produce findings"
    assert assessment.encryption.meets_policy is True


def test_dashboard_sample_assessment_contains_expected_findings() -> None:
    result = run_interactive_assessment({})
    assert result["metadata"]["source"] == "sample"
    assert result["firmware"]["findings"], "Sample firmware should produce findings"
    assert result["pen_test"]["findings"], "Sample pen test should surface issues"
    assert result["communication"]["handshake_completed"] is True


def test_dashboard_custom_payload_surfaces_handshake_failure() -> None:
    result = run_interactive_assessment(
        {"handshake_completed": False, "observed_cipher": None, "key_length": 64}
    )
    issues = {finding["issue"] for finding in result["communication"]["findings"]}
    assert any("握手" in issue or "Handshake" in issue for issue in issues)
    assert result["encryption"]["meets_policy"] is False
