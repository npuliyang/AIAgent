"""Communication link inspection routines."""
from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Iterable, List, Optional

from .models import LinkFinding, LinkReport


@dataclass
class LinkFrame:
    """A decoded frame extracted from the communication capture."""

    timestamp: float
    payload: bytes
    metadata: Optional[dict] = None


class CommunicationLinkInspector:
    """Evaluates encryption and authentication strength of a link capture."""

    def __init__(
        self,
        required_algorithms: Optional[Iterable[str]] = None,
        minimum_key_bits: int = 128,
        entropy_threshold: float = 4.5,
    ) -> None:
        self.required_algorithms = {algo.lower() for algo in (required_algorithms or [])}
        self.minimum_key_bits = minimum_key_bits
        self.entropy_threshold = entropy_threshold

    def _estimate_entropy(self, payloads: List[bytes]) -> Optional[float]:
        data = b"".join(payloads)
        if not data:
            return None
        histogram = {byte: 0 for byte in range(256)}
        for value in data:
            histogram[value] += 1
        probabilities = [count / len(data) for count in histogram.values() if count]
        entropy = -sum(p * math.log2(p) for p in probabilities)
        return entropy * 8  # convert per-symbol entropy to bits per byte

    def inspect(
        self,
        link_name: str,
        protocol: str,
        handshake_completed: bool,
        observed_cipher: Optional[str],
        key_length: Optional[int],
        frames: Iterable[LinkFrame],
    ) -> LinkReport:
        findings: List[LinkFinding] = []
        cipher_normalized = observed_cipher.lower() if observed_cipher else None
        if not handshake_completed:
            findings.append(
                LinkFinding(
                    issue="Handshake failed",
                    severity="critical",
                    details="Link negotiation did not complete; encryption not established",
                )
            )
        if cipher_normalized:
            if self.required_algorithms and cipher_normalized not in self.required_algorithms:
                findings.append(
                    LinkFinding(
                        issue="Unexpected cipher suite",
                        severity="high",
                        details=f"Observed cipher '{observed_cipher}' not in approved list",
                    )
                )
        else:
            findings.append(
                LinkFinding(
                    issue="Unencrypted channel",
                    severity="critical",
                    details="No cipher suite observed for the capture",
                )
            )
        if key_length is not None and key_length < self.minimum_key_bits:
            findings.append(
                LinkFinding(
                    issue="Weak key length",
                    severity="high",
                    details=f"Observed key length {key_length} bits below policy minimum {self.minimum_key_bits}",
                )
            )
        payloads = [frame.payload for frame in frames]
        entropy_bits = self._estimate_entropy(payloads)
        if entropy_bits is not None and entropy_bits < self.entropy_threshold * 8:
            findings.append(
                LinkFinding(
                    issue="Low entropy payload",
                    severity="medium",
                    details=f"Estimated payload entropy {entropy_bits:.2f} bits per byte indicates weak randomness",
                )
            )
        return LinkReport(
            link_name=link_name,
            protocol=protocol,
            handshake_completed=handshake_completed,
            observed_cipher=observed_cipher,
            key_length=key_length,
            entropy_bits=entropy_bits,
            findings=findings,
        )
