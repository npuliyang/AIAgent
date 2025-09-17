"""Encryption policy evaluation utilities."""
from __future__ import annotations

from typing import Iterable, Optional

from .models import EncryptionEvaluation


DEFAULT_ALLOWED_ALGORITHMS = {
    "aes-256-gcm": 256,
    "chacha20-poly1305": 256,
    "sm4-gcm": 128,
    "aes-128-gcm": 128,
}


class EncryptionStrengthEvaluator:
    """Evaluates link encryption parameters against a policy."""

    def __init__(
        self,
        allowed_algorithms: Optional[Iterable[str]] = None,
        minimum_score: float = 0.7,
    ) -> None:
        self.allowed_algorithms = {
            algo.lower(): DEFAULT_ALLOWED_ALGORITHMS.get(algo.lower(), 128)
            for algo in (allowed_algorithms or DEFAULT_ALLOWED_ALGORITHMS.keys())
        }
        self.minimum_score = minimum_score

    def evaluate(self, algorithm: Optional[str], key_length: Optional[int]) -> EncryptionEvaluation:
        normalized_algo = algorithm.lower() if algorithm else None
        score = 0.0
        issues = []
        meets_policy = True

        if not normalized_algo:
            issues.append("No encryption algorithm negotiated")
            meets_policy = False
            return EncryptionEvaluation(algorithm=None, key_length=key_length, meets_policy=False, score=0.0, issues=issues)

        if normalized_algo not in self.allowed_algorithms:
            issues.append(f"Algorithm '{algorithm}' not in approved list")
            meets_policy = False
        else:
            score += 0.5
        expected_key_length = self.allowed_algorithms.get(normalized_algo, 0)
        if key_length is None:
            issues.append("Key length unknown")
            meets_policy = False
        elif key_length < expected_key_length:
            issues.append(
                f"Key length {key_length} bits shorter than required {expected_key_length} bits"
            )
            meets_policy = False
        else:
            score += 0.5 * min(1.0, key_length / (expected_key_length or key_length))

        meets_policy = meets_policy and score >= self.minimum_score
        return EncryptionEvaluation(
            algorithm=algorithm,
            key_length=key_length,
            meets_policy=meets_policy,
            score=round(score, 2),
            issues=issues,
        )
