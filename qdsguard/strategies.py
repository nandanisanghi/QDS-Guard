"""Forger strategies shared by the attack simulator and the security analysis.

The coalition strategy is defined once here, so the analytic/Monte-Carlo
estimate used to set thresholds is exactly the attack that is simulated.
"""
from __future__ import annotations

from functools import lru_cache

import numpy as np


def coalition_claim(votes: np.ndarray, rng: np.random.Generator):
    """votes[pos, basis, bit] = number of pooled copies measured in `basis`
    that gave `bit`. Returns the claimed (bases, bits)."""
    n = votes.shape[0]
    contradicted = (votes[:, :, 0] > 0) & (votes[:, :, 1] > 0)
    support = votes.sum(2) - 1000 * contradicted + rng.random((n, 3)) * 0.5
    cb = support.argmax(1)
    idx = np.arange(n)
    ones, zeros = votes[idx, cb, 1], votes[idx, cb, 0]
    cv = (ones > zeros).astype(np.int8)
    ties = ones == zeros
    cv[ties] = rng.integers(0, 2, int(ties.sum()))
    return cb, cv


def coalition_bases(n: int, k: int, rng: np.random.Generator) -> np.ndarray:
    """Basis used by member j on each position: cycles X,Y,Z from a random offset."""
    offset = rng.integers(0, 3, n)
    return (offset[None, :] + np.arange(k)[:, None]) % 3      # (k, n)


@lru_cache(maxsize=64)
def coalition_error_rate(k: int, n: int = 120_000, seed: int = 12345) -> float:
    """Noise-free mismatch probability of the k-copy coalition forger.
    Exact quantum statistics for Pauli eigenstates: measuring in the true
    basis returns the true bit, any other basis returns a uniform bit."""
    if k <= 0:
        return 0.5
    rng = np.random.default_rng(seed)
    tb, tv = rng.integers(0, 3, n), rng.integers(0, 2, n)
    B = coalition_bases(n, k, rng)
    votes = np.zeros((n, 3, 2), int)
    for j in range(k):
        out = np.where(B[j] == tb, tv, rng.integers(0, 2, n))
        np.add.at(votes, (np.arange(n), B[j], out), 1)
    cb, cv = coalition_claim(votes, rng)
    # verifier measures its own (true) copy in the claimed basis
    ver = np.where(cb == tb, tv, rng.integers(0, 2, n))
    return float((ver != cv).mean())
