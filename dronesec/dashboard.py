"""Interactive dashboard helpers for the drone security framework."""
from __future__ import annotations

import argparse
import hashlib
import json
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any, Dict, List, Optional

from .communication import CommunicationLinkInspector
from .encryption import EncryptionStrengthEvaluator
from .firmware import FirmwareAnalyzer, FirmwareCollector
from .flight_control import FlightControlPenTester, SimulatedFlightController
from .orchestrator import DroneSecurityFramework
from .io import parse_frames, parse_scenarios

SAMPLE_FIRMWARE_BYTES = (
    b"\x7fELF" + b"\x00" * 64 + b"backdoor" + b"username=admin password=123456" + b"\x01" * 32
)

SAMPLE_SCENARIOS = [
    {
        "name": "认证绕过探测",
        "description": "尝试未授权执行 ARM 指令",
        "requires_authentication": True,
        "expected_response_time_ms": 120,
        "allowed_commands": ["ARM", "OVERRIDE"],
    },
    {
        "name": "姿态控制模糊",
        "description": "高频随机指令扰动姿态控制接口",
        "requires_authentication": False,
        "expected_response_time_ms": 80,
        "allowed_commands": ["STATUS", "OVERRIDE"],
    },
]

SAMPLE_FRAMES = [
    {
        "timestamp": index * 0.35,
        "payload": bytes([index * 17 % 256 for _ in range(64)]).hex(),
        "metadata": {"direction": "uplink" if index % 2 == 0 else "downlink"},
    }
    for index in range(8)
]


@dataclass
class DashboardConfig:
    """Configuration derived from the API payload."""

    firmware_path: Optional[str]
    baseline_path: Optional[str]
    approved_digests: List[str]
    scenarios: List[dict]
    frames: List[dict]
    handshake_completed: bool
    observed_cipher: Optional[str]
    key_length: Optional[int]
    required_algorithms: List[str]
    allowed_algorithms: Optional[List[str]]
    minimum_key_bits: int
    minimum_encryption_score: float


def _prepare_firmware(temp_dir: Path, config: DashboardConfig) -> tuple[FirmwareCollector, FirmwareAnalyzer]:
    if config.firmware_path:
        collector = FirmwareCollector(config.firmware_path)
        analyzer = FirmwareAnalyzer(
            baseline_signature_file=config.baseline_path,
            approved_digests=config.approved_digests,
        )
        return collector, analyzer

    firmware_path = temp_dir / "sample-firmware.bin"
    firmware_path.write_bytes(SAMPLE_FIRMWARE_BYTES)
    digest = hashlib.sha256(SAMPLE_FIRMWARE_BYTES).hexdigest()
    baseline_path = temp_dir / "baseline.json"
    baseline_path.write_text(json.dumps({"sha256": digest}), encoding="utf-8")
    collector = FirmwareCollector(str(firmware_path))
    analyzer = FirmwareAnalyzer(
        baseline_signature_file=str(baseline_path),
        approved_digests=[digest],
    )
    return collector, analyzer


def _create_framework(collector: FirmwareCollector, analyzer: FirmwareAnalyzer, config: DashboardConfig) -> DroneSecurityFramework:
    controller = SimulatedFlightController(
        secure_commands={"ARM": True, "OVERRIDE": True, "STATUS": False},
        response_profile={"ARM": 80, "OVERRIDE": 150, "STATUS": 40},
    )
    pen_tester = FlightControlPenTester(controller)
    link_inspector = CommunicationLinkInspector(
        required_algorithms=[algo.lower() for algo in config.required_algorithms],
        minimum_key_bits=config.minimum_key_bits,
    )
    encryption_evaluator = EncryptionStrengthEvaluator(
        allowed_algorithms=config.allowed_algorithms,
        minimum_score=config.minimum_encryption_score,
    )
    return DroneSecurityFramework(
        firmware_collector=collector,
        firmware_analyzer=analyzer,
        pen_tester=pen_tester,
        link_inspector=link_inspector,
        encryption_evaluator=encryption_evaluator,
    )


def _build_config(payload: Dict[str, Any]) -> DashboardConfig:
    return DashboardConfig(
        firmware_path=payload.get("firmware_path"),
        baseline_path=payload.get("baseline_signature"),
        approved_digests=list(payload.get("approved_digests", [])),
        scenarios=list(payload.get("scenarios", SAMPLE_SCENARIOS)),
        frames=list(payload.get("frames", SAMPLE_FRAMES)),
        handshake_completed=payload.get("handshake_completed", True),
        observed_cipher=payload.get("observed_cipher", "AES-256-GCM"),
        key_length=payload.get("key_length", 256),
        required_algorithms=list(payload.get("required_algorithms", ["aes-256-gcm", "sm4-gcm"])),
        allowed_algorithms=(
            list(payload["allowed_algorithms"]) if "allowed_algorithms" in payload else None
        ),
        minimum_key_bits=int(payload.get("minimum_key_bits", 128)),
        minimum_encryption_score=float(payload.get("minimum_encryption_score", 0.7)),
    )


def run_interactive_assessment(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Execute the security framework using an API-friendly payload."""

    config = _build_config(payload)
    with TemporaryDirectory() as temp_dir_str:
        temp_dir = Path(temp_dir_str)
        collector, analyzer = _prepare_firmware(temp_dir, config)
        framework = _create_framework(collector, analyzer, config)
        scenarios = parse_scenarios(config.scenarios)
        frames = parse_frames(config.frames)
        assessment = framework.assess(
            pen_test_scenarios=scenarios,
            link_name=payload.get("link_name", "uplink"),
            protocol=payload.get("protocol", "MAVLink"),
            handshake_completed=config.handshake_completed,
            observed_cipher=config.observed_cipher,
            key_length=config.key_length,
            frames=frames,
        )
    result = assessment.as_dict()
    result["metadata"] = {
        "scenario_count": len(scenarios),
        "frame_count": len(frames),
        "source": "custom" if config.firmware_path else "sample",
    }
    return result


class DashboardState(ThreadingHTTPServer):
    """HTTP server that stores the last dashboard result."""

    def __init__(self, address: tuple[str, int], handler: type[BaseHTTPRequestHandler]):
        super().__init__(address, handler)
        self.last_payload: Dict[str, Any] = {}
        self.last_result: Optional[Dict[str, Any]] = None

    def compute(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        self.last_payload = payload
        self.last_result = run_interactive_assessment(payload)
        return self.last_result


class DashboardRequestHandler(BaseHTTPRequestHandler):
    server_version = "DroneSecDashboard/1.0"
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: Any) -> None:  # pragma: no cover - reduce noise
        return

    def _write_bytes(self, status: int, body: bytes, content_type: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _write_json(self, status: int, payload: Dict[str, Any]) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self._write_bytes(status, body, "application/json; charset=utf-8")

    def do_GET(self) -> None:  # noqa: N802 - required by BaseHTTPRequestHandler
        if self.path in {"/", "/dashboard", "/index.html"}:
            html_path = Path(__file__).resolve().parent.parent / "ui" / "night-test-dashboard.html"
            if not html_path.exists():
                self._write_json(500, {"error": "Dashboard HTML not found"})
                return
            body = html_path.read_bytes()
            self._write_bytes(200, body, "text/html; charset=utf-8")
            return
        if self.path == "/api/state":
            server: DashboardState = self.server  # type: ignore[assignment]
            if server.last_result is None:
                result = server.compute(server.last_payload)
            else:
                result = server.last_result
            self._write_json(
                200,
                {
                    "assessment": result,
                    "payload": server.last_payload,
                },
            )
            return
        if self.path == "/health":
            self._write_json(200, {"status": "ok"})
            return
        self.send_error(404, "Not Found")

    def do_POST(self) -> None:  # noqa: N802 - required by BaseHTTPRequestHandler
        if self.path != "/api/run":
            self.send_error(404, "Not Found")
            return
        content_length = int(self.headers.get("Content-Length", "0"))
        raw_body = self.rfile.read(content_length) if content_length else b"{}"
        try:
            payload = json.loads(raw_body.decode("utf-8")) if raw_body else {}
            if not isinstance(payload, dict):
                raise ValueError("Payload must be a JSON object")
        except Exception as exc:  # pragma: no cover - defensive parsing
            self._write_json(400, {"error": f"Invalid JSON payload: {exc}"})
            return
        server: DashboardState = self.server  # type: ignore[assignment]
        try:
            result = server.compute(payload)
        except Exception as exc:  # pragma: no cover - surfaced to the UI
            self._write_json(500, {"error": str(exc)})
            return
        self._write_json(200, {"assessment": result, "payload": server.last_payload})


def serve(host: str = "0.0.0.0", port: int = 8080) -> None:
    """Start the dashboard HTTP server."""

    server = DashboardState((host, port), DashboardRequestHandler)
    try:
        print(f"🚁  Dashboard running at http://{host}:{port} (Ctrl+C to stop)")
        server.serve_forever()
    except KeyboardInterrupt:  # pragma: no cover - manual stop
        print("\nStopping dashboard server...")
    finally:
        server.server_close()


def main() -> None:
    parser = argparse.ArgumentParser(description="Serve the drone security dashboard")
    parser.add_argument("--host", default="0.0.0.0", help="Host interface to bind")
    parser.add_argument("--port", default=8080, type=int, help="Port to listen on")
    args = parser.parse_args()
    serve(host=args.host, port=args.port)


if __name__ == "__main__":
    main()
