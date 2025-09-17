"""High level orchestration of the drone security framework."""
from __future__ import annotations

from datetime import datetime
from typing import Iterable, Optional

from .communication import CommunicationLinkInspector, LinkFrame
from .encryption import EncryptionStrengthEvaluator
from .firmware import FirmwareAnalyzer, FirmwareCollector
from .flight_control import FlightControlPenTester, SimulatedFlightController
from .models import PenTestScenario, SecurityAssessment


class DroneSecurityFramework:
    """Coordinates firmware, flight control and communication assessments."""

    def __init__(
        self,
        firmware_collector: FirmwareCollector,
        firmware_analyzer: FirmwareAnalyzer,
        pen_tester: FlightControlPenTester,
        link_inspector: CommunicationLinkInspector,
        encryption_evaluator: EncryptionStrengthEvaluator,
    ) -> None:
        self.firmware_collector = firmware_collector
        self.firmware_analyzer = firmware_analyzer
        self.pen_tester = pen_tester
        self.link_inspector = link_inspector
        self.encryption_evaluator = encryption_evaluator

    @classmethod
    def default(
        cls,
        firmware_path: str,
        baseline_signature: Optional[str] = None,
        approved_digests: Optional[Iterable[str]] = None,
    ) -> "DroneSecurityFramework":
        collector = FirmwareCollector(firmware_path)
        analyzer = FirmwareAnalyzer(baseline_signature_file=baseline_signature, approved_digests=list(approved_digests or []))
        controller = SimulatedFlightController(
            secure_commands={"ARM": True, "OVERRIDE": True, "STATUS": False},
            response_profile={"ARM": 80, "OVERRIDE": 150, "STATUS": 40},
        )
        pen_tester = FlightControlPenTester(controller)
        link_inspector = CommunicationLinkInspector(required_algorithms=["aes-256-gcm", "sm4-gcm"], minimum_key_bits=128)
        encryption_evaluator = EncryptionStrengthEvaluator()
        return cls(collector, analyzer, pen_tester, link_inspector, encryption_evaluator)

    def assess(
        self,
        pen_test_scenarios: Iterable[PenTestScenario],
        link_name: str,
        protocol: str,
        handshake_completed: bool,
        observed_cipher: Optional[str],
        key_length: Optional[int],
        frames: Iterable[LinkFrame],
    ) -> SecurityAssessment:
        firmware_report = self.firmware_analyzer.analyze(self.firmware_collector.collect())
        pen_test_report = self.pen_tester.run(pen_test_scenarios)
        link_report = self.link_inspector.inspect(
            link_name=link_name,
            protocol=protocol,
            handshake_completed=handshake_completed,
            observed_cipher=observed_cipher,
            key_length=key_length,
            frames=frames,
        )
        encryption_report = self.encryption_evaluator.evaluate(observed_cipher, key_length)
        return SecurityAssessment(
            generated_at=datetime.utcnow(),
            firmware=firmware_report,
            pen_test=pen_test_report,
            link=link_report,
            encryption=encryption_report,
        )
