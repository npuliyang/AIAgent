"""Command line entry point for the drone security framework."""
from __future__ import annotations

import argparse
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
from dronesec.flight_control import SimulatedFlightController
from dronesec.io import load_frames, load_scenarios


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
