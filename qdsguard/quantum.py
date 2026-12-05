"""Quantum simulation core: Pauli operators, eigenstates, Bell states,
batched quantum teleportation and projective measurement.

Everything is simulated with density matrices so that realistic noise
(Werner-state entanglement) and channel attacks can be modelled exactly.
All routines are vectorised over a batch dimension N so that thousands of
qubits can be teleported per call.
"""
from __future__ import annotations

import numpy as np

# ---------------------------------------------------------------- Paulis ---
I2 = np.eye(2, dtype=complex)
X = np.array([[0, 1], [1, 0]], dtype=complex)
Y = np.array([[0, -1j], [1j, 0]], dtype=complex)
Z = np.array([[1, 0], [0, -1]], dtype=complex)

BASES = ("X", "Y", "Z")          # index 0,1,2
PAULI = {"X": X, "Y": Y, "Z": Z}

_s = 1 / np.sqrt(2)
# EIGVECS[basis_idx, bit] -> eigenvector; bit 0 = +1 eigenvalue, bit 1 = -1
EIGVECS = np.array([
    [[_s, _s], [_s, -_s]],                 # X: |+>, |->
    [[_s, 1j * _s], [_s, -1j * _s]],       # Y: |+i>, |-i>
    [[1, 0], [0, 1]],                      # Z: |0>, |1>
], dtype=complex)
# PROJ[basis_idx, bit] -> 2x2 projector
PROJ = np.einsum("bki,bkj->bkij", EIGVECS, EIGVECS.conj())


def eigenstates(bases: np.ndarray, bits: np.ndarray) -> np.ndarray:
    """Density matrices (N,2,2) of Pauli eigenstates."""
    return PROJ[bases, bits]


# ------------------------------------------------------------ Bell states ---
_BELL_VECS = {
    "phi+": np.array([1, 0, 0, 1]) * _s,
    "psi+": np.array([0, 1, 1, 0]) * _s,
    "phi-": np.array([1, 0, 0, -1]) * _s,
    "psi-": np.array([0, 1, -1, 0]) * _s,
}
# Outcome index k = 2*m1 + m2  (m1 -> Z correction, m2 -> X correction)
BELL_ORDER = ("phi+", "psi+", "phi-", "psi-")
BELL_PROJ_01 = np.array([
    np.kron(np.outer(_BELL_VECS[n], _BELL_VECS[n].conj()), I2) for n in BELL_ORDER
], dtype=complex)                                   # (4,8,8) acting on q0,q1
CORRECTIONS = np.array([I2, X, Z, Z @ X], dtype=complex)  # Z^m1 X^m2


def werner_pair(fidelity: float) -> np.ndarray:
    """Noisy |Phi+> Bell pair: F|Phi+><Phi+| + (1-F)/3 (other Bell states)."""
    phi = np.outer(_BELL_VECS["phi+"], _BELL_VECS["phi+"].conj())
    return (fidelity * phi + (1 - fidelity) / 3 * (np.eye(4) - phi)).astype(complex)


def _ptrace_keep_last(rho8: np.ndarray) -> np.ndarray:
    """(N,8,8) three-qubit -> (N,2,2) reduced state of qubit 2."""
    r = rho8.reshape(-1, 4, 2, 4, 2)
    return np.einsum("naiaj->nij", r)


def intercept_resend(rho_pair: np.ndarray, rng: np.random.Generator,
                     which: int = 1) -> np.ndarray:
    """Eve measures one half of each Bell pair in a random Pauli basis and
    resends the collapsed qubit (measure-and-prepare channel)."""
    n = rho_pair.shape[0]
    b = rng.integers(0, 3, n)
    out = np.zeros_like(rho_pair)
    for bit in (0, 1):
        p = PROJ[b, bit]
        P = np.einsum("ij,nkl->nikjl", I2, p).reshape(n, 4, 4) if which == 1 \
            else np.einsum("nij,kl->nikjl", p, I2).reshape(n, 4, 4)
        out += P @ rho_pair @ P
    return out


def teleport(states: np.ndarray, rng: np.random.Generator, fidelity: float = 1.0,
             eve_intercept: bool = False, classical_flip_prob: float = 0.0):
    """Batched teleportation of single-qubit states (N,2,2).

    Returns (received_states (N,2,2), bell_outcomes (N,)).
    """
    n = states.shape[0]
    pair = np.broadcast_to(werner_pair(fidelity), (n, 4, 4)).copy()
    if eve_intercept:
        pair = intercept_resend(pair, rng, which=1)
    rho = np.einsum("nij,nkl->nikjl", states, pair).reshape(n, 8, 8)
    # Bell-basis measurement on qubits 0,1
    probs = np.real(np.einsum("kij,nji->nk", BELL_PROJ_01, rho))
    probs = np.clip(probs, 0, None)
    probs /= probs.sum(1, keepdims=True)
    k = (rng.random((n, 1)) > np.cumsum(probs, 1)).sum(1)
    k = np.minimum(k, 3)
    P = BELL_PROJ_01[k]
    post = P @ rho @ P
    out = _ptrace_keep_last(post)
    out /= np.real(np.trace(out, axis1=1, axis2=2))[:, None, None]
    # classical channel (2 bits) - possibly tampered
    k_rx = k.copy()
    if classical_flip_prob > 0:
        flips = (rng.random((n, 2)) < classical_flip_prob).astype(int)
        k_rx = k_rx ^ (2 * flips[:, 0] + flips[:, 1])
    U = CORRECTIONS[k_rx]
    out = U @ out @ np.conj(np.transpose(U, (0, 2, 1)))
    return out, k


def measure(states: np.ndarray, bases: np.ndarray, rng: np.random.Generator) -> np.ndarray:
    """Projective measurement of (N,2,2) states in per-qubit Pauli bases.
    Returns bits (0 = +1 eigenvalue, 1 = -1 eigenvalue)."""
    p0 = np.real(np.einsum("nij,nji->n", PROJ[bases, 0], states))
    return (rng.random(len(p0)) >= p0).astype(np.int8)


def fidelity_with(states: np.ndarray, bases: np.ndarray, bits: np.ndarray) -> np.ndarray:
    """<psi|rho|psi> for target eigenstates."""
    return np.real(np.einsum("nij,nji->n", PROJ[bases, bits], states))
