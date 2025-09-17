"""Command line entry point for the drone security framework."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import List

from dronesec import (
    CommunicationLinkInspector,
    DroneSecurityFramework,
    EncryptionStrengthEvaluator,
    FirmwareAnalyzer,
    FirmwareCollector,
    FlightControlPenTester,
)
from dronesec.communication import LinkFrame
from dronesec.flight_control import SimulatedFlightController
from dronesec.models import PenTestScenario


def load_scenarios(path: Path) -> List[PenTestScenario]:
    with path.open("r", encoding="utf-8") as handle:
        raw = json.load(handle)
    scenarios = []
    for entry in raw:
        scenarios.append(
            PenTestScenario(
                name=entry["name"],
                description=entry.get("description", ""),
                requires_authentication=entry.get("requires_authentication", True),
                expected_response_time_ms=entry.get("expected_response_time_ms", 100),
                allowed_commands=entry.get("allowed_commands", []),
            )
        )
    return scenarios


def load_frames(path: Path) -> List[LinkFrame]:
    with path.open("r", encoding="utf-8") as handle:
        raw = json.load(handle)
    frames = []
    for item in raw:
        frames.append(
            LinkFrame(
                timestamp=item["timestamp"],
                payload=bytes.fromhex(item["payload"]),
                metadata=item.get("metadata"),
            )
        )
    return frames


def main() -> None:
    parser = argparse.ArgumentParser(description="Run drone security detection framework")
    parser.add_argument("firmware", type=Path, help="Path to firmware image to analyze")
    parser.add_argument("scenarios", type=Path, help="JSON file describing penetration test scenarios")
    parser.add_argument("frames", type=Path, help="JSON capture of link frames (hex payloads)")
    parser.add_argument("--baseline", type=Path, help="Baseline firmware signature JSON file")
    parser.add_argument("--approved", type=Path, help="File containing newline separated approved SHA-256 digests")
    parser.add_argument("--cipher", type=str, help="Observed cipher suite")
    parser.add_argument("--key", type=int, help="Observed key length in bits")
    args = parser.parse_args()

    approved_list: List[str] = []
    if args.approved:
        with args.approved.open("r", encoding="utf-8") as handle:
            approved_list = [line.strip() for line in handle if line.strip()]

    collector = FirmwareCollector(str(args.firmware))
    analyzer = FirmwareAnalyzer(
        baseline_signature_file=str(args.baseline) if args.baseline else None,
        approved_digests=approved_list,
    )
    controller = SimulatedFlightController(
        secure_commands={"ARM": True, "OVERRIDE": True, "STATUS": False},
        response_profile={"ARM": 80, "OVERRIDE": 150, "STATUS": 40},
    )
    pen_tester = FlightControlPenTester(controller)
    link_inspector = CommunicationLinkInspector(required_algorithms=["aes-256-gcm", "sm4-gcm"], minimum_key_bits=128)
    encryption_evaluator = EncryptionStrengthEvaluator()
    framework = DroneSecurityFramework(
        firmware_collector=collector,
        firmware_analyzer=analyzer,
        pen_tester=pen_tester,
        link_inspector=link_inspector,
        encryption_evaluator=encryption_evaluator,
    )

    scenarios = load_scenarios(args.scenarios)
    frames = load_frames(args.frames)

    assessment = framework.assess(
        pen_test_scenarios=scenarios,
        link_name="uplink",
        protocol="MAVLink",
        handshake_completed=bool(args.cipher),
        observed_cipher=args.cipher,
        key_length=args.key,
        frames=frames,
    )
    print(json.dumps(assessment.as_dict(), indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
