"""I/O helpers for the drone security framework."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Iterable, List, Sequence

from .communication import LinkFrame
from .models import PenTestScenario


def parse_scenarios(entries: Iterable[dict]) -> List[PenTestScenario]:
    """Create :class:`PenTestScenario` objects from JSON-like entries."""
    scenarios: List[PenTestScenario] = []
    for entry in entries:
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


def parse_frames(entries: Iterable[dict]) -> List[LinkFrame]:
    """Create :class:`LinkFrame` objects from JSON-like entries."""
    frames: List[LinkFrame] = []
    for item in entries:
        payload = item.get("payload")
        if isinstance(payload, str):
            payload_bytes = bytes.fromhex(payload)
        elif isinstance(payload, Sequence):
            payload_bytes = bytes(payload)  # type: ignore[arg-type]
        else:
            raise ValueError("Frame payload must be a hex string or sequence of integers")
        frames.append(
            LinkFrame(
                timestamp=float(item["timestamp"]),
                payload=payload_bytes,
                metadata=item.get("metadata"),
            )
        )
    return frames


def load_json(path: Path) -> Iterable[dict]:
    with path.open("r", encoding="utf-8") as handle:
        data = json.load(handle)
    if not isinstance(data, list):
        raise ValueError(f"Expected list in {path}, received {type(data)!r}")
    return data


def load_scenarios(path: Path) -> List[PenTestScenario]:
    return parse_scenarios(load_json(path))


def load_frames(path: Path) -> List[LinkFrame]:
    return parse_frames(load_json(path))
