"""Flight control penetration testing helpers."""
from __future__ import annotations

import random
import statistics
import time
from dataclasses import dataclass
from typing import Dict, Iterable, List

from .models import PenTestFinding, PenTestReport, PenTestScenario


@dataclass
class SimulatedResponse:
    latency_ms: int
    requires_authentication: bool
    command: str
    authenticated: bool


class SimulatedFlightController:
    """Simple simulator to emulate flight controller responses."""

    def __init__(self, secure_commands: Dict[str, bool], response_profile: Dict[str, int]):
        self.secure_commands = secure_commands
        self.response_profile = response_profile

    def execute(self, command: str, authenticated: bool) -> SimulatedResponse:
        base_latency = self.response_profile.get(command, 120)
        jitter = random.randint(-5, 20)
        latency = max(10, base_latency + jitter)
        requires_auth = self.secure_commands.get(command, False)
        time.sleep(0.001)  # simulate processing delay without slowing tests
        return SimulatedResponse(
            latency_ms=latency,
            requires_authentication=requires_auth,
            command=command,
            authenticated=authenticated,
        )


class FlightControlPenTester:
    """Runs lightweight penetration test scenarios against a flight controller."""

    def __init__(self, controller: SimulatedFlightController):
        self.controller = controller

    def run(self, scenarios: Iterable[PenTestScenario]) -> PenTestReport:
        executed: List[str] = []
        findings: List[PenTestFinding] = []
        for scenario in scenarios:
            executed.append(scenario.name)
            latencies: List[int] = []
            for command in scenario.allowed_commands:
                response = self.controller.execute(
                    command=command,
                    authenticated=not scenario.requires_authentication,
                )
                latencies.append(response.latency_ms)
                if response.requires_authentication and not response.authenticated:
                    findings.append(
                        PenTestFinding(
                            scenario=scenario.name,
                            issue="Bypass of authentication requirement",
                            severity="critical",
                            details=(
                                "Controller accepted unauthenticated command "
                                f"'{command}' despite requiring authentication"
                            ),
                        )
                    )
                if response.latency_ms > scenario.expected_response_time_ms * 1.5:
                    findings.append(
                        PenTestFinding(
                            scenario=scenario.name,
                            issue="Excessive response time",
                            severity="medium",
                            details=(
                                f"Command '{command}' latency {response.latency_ms}ms exceeded "
                                f"threshold {scenario.expected_response_time_ms}ms"
                            ),
                        )
                    )
            if latencies:
                deviation = statistics.pstdev(latencies)
                if deviation > scenario.expected_response_time_ms * 0.5:
                    findings.append(
                        PenTestFinding(
                            scenario=scenario.name,
                            issue="Timing side-channel risk",
                            severity="medium",
                            details=(
                                f"Observed latency deviation {deviation:.2f}ms suggests potential side-channel"
                            ),
                        )
                    )
        return PenTestReport(executed_scenarios=executed, findings=findings)
