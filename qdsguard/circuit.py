"""Gate-level teleportation circuit backend.

The density-matrix engine in `quantum.py` is fast and vectorised. This module
expresses the *same* protocol step as an explicit quantum circuit:

    q0: |psi> (Pauli eigenstate prep) ──●──H──M(m1)
    q1: |0> ──H──●─────────────────────X─────M(m2)
    q2: |0> ─────X──────────────────── X^m2 ─ Z^m1 ─ basis rotation ─ M(out)

It provides
  * a self-contained statevector simulator (no dependencies),
  * OpenQASM 2.0 export (runs on any QASM-compatible stack or hardware),
  * optional execution on Qiskit (Aer or BasicSimulator) when installed.
"""
from __future__ import annotations

from dataclasses import dataclass, field

import numpy as np

from .quantum import BASES

_H = np.array([[1, 1], [1, -1]], complex) / np.sqrt(2)
_GATES = {
    "x": np.array([[0, 1], [1, 0]], complex),
    "z": np.diag([1, -1]).astype(complex),
    "h": _H,
    "s": np.diag([1, 1j]),
    "sdg": np.diag([1, -1j]),
}
# state preparation from |0> for (basis, bit), applied left to right
PREP = {("Z", 0): [], ("Z", 1): ["x"], ("X", 0): ["h"], ("X", 1): ["x", "h"],
        ("Y", 0): ["h", "s"], ("Y", 1): ["x", "h", "s"]}
# rotation mapping the basis eigenbasis onto the computational basis
MEAS = {"Z": [], "X": ["h"], "Y": ["sdg", "h"]}


@dataclass
class Circuit:
    ops: list = field(default_factory=list)   # (name, qubits, condition)
    n_qubits: int = 3

    def add(self, name, *qubits, cond=None):
        self.ops.append((name, qubits, cond))
        return self

    # ---------------------------------------------------------- simulate --
    def simulate(self, rng: np.random.Generator) -> dict:
        psi = np.zeros(2 ** self.n_qubits, complex)
        psi[0] = 1
        creg: dict[str, int] = {}
        for name, q, cond in self.ops:
            if cond is not None and creg.get(cond, 0) != 1:
                continue
            if name in _GATES:
                psi = _apply1(psi, _GATES[name], q[0], self.n_qubits)
            elif name == "cx":
                psi = _apply_cx(psi, q[0], q[1], self.n_qubits)
            elif name == "measure":
                bit, psi = _measure(psi, q[0], self.n_qubits, rng)
                creg[q[1]] = bit
        return creg

    # -------------------------------------------------------------- qasm --
    def to_qasm(self) -> str:
        lines = ["OPENQASM 2.0;", 'include "qelib1.inc";', f"qreg q[{self.n_qubits}];",
                 "creg m1[1];", "creg m2[1];", "creg out[1];"]
        for name, q, cond in self.ops:
            pre = f"if({cond}==1) " if cond else ""
            if name == "measure":
                lines.append(f"measure q[{q[0]}] -> {q[1]}[0];")
            elif name == "cx":
                lines.append(f"{pre}cx q[{q[0]}],q[{q[1]}];")
            else:
                lines.append(f"{pre}{name} q[{q[0]}];")
        return "\n".join(lines) + "\n"

    def to_qiskit(self):
        from qiskit import QuantumCircuit       # optional dependency
        return QuantumCircuit.from_qasm_str(self.to_qasm())


def teleportation_circuit(basis: str, bit: int) -> Circuit:
    """Teleport the Pauli eigenstate (basis, bit) and measure it in `basis`.
    An ideal run must always return out == bit."""
    c = Circuit()
    for g in PREP[(basis, bit)]:
        c.add(g, 0)
    c.add("h", 1).add("cx", 1, 2)                 # Bell pair |Phi+> on q1,q2
    c.add("cx", 0, 1).add("h", 0)                 # Bell-basis measurement
    c.add("measure", 0, "m1").add("measure", 1, "m2")
    c.add("x", 2, cond="m2").add("z", 2, cond="m1")   # Pauli correction Z^m1 X^m2
    for g in MEAS[basis]:
        c.add(g, 2)
    c.add("measure", 2, "out")
    return c


def verify_teleportation(shots: int = 200, seed: int = 0) -> dict:
    """Run every one of the 6 Pauli eigenstates through the gate-level
    circuit with the built-in simulator. Returns success rate per state and
    the distribution of Bell outcomes (all 4 must appear)."""
    rng = np.random.default_rng(seed)
    out, bell = {}, {(a, b): 0 for a in (0, 1) for b in (0, 1)}
    for basis in BASES:
        for bit in (0, 1):
            c = teleportation_circuit(basis, bit)
            ok = 0
            for _ in range(shots):
                r = c.simulate(rng)
                ok += r["out"] == bit
                bell[(r["m1"], r["m2"])] += 1
            out[f"{basis}{'+-'[bit]}"] = ok / shots
    return {"success": out, "bell_outcomes": {f"{k[0]}{k[1]}": v for k, v in bell.items()}}


def qiskit_available() -> bool:
    try:
        import qiskit  # noqa: F401
        return True
    except ImportError:
        return False


def run_on_qiskit(shots: int = 1024) -> dict:
    """Execute all six teleportation circuits on Qiskit (Aer if present,
    otherwise the reference BasicSimulator). Returns success per state."""
    try:
        from qiskit_aer import AerSimulator
        backend = AerSimulator()
    except ImportError:
        from qiskit.providers.basic_provider import BasicSimulator
        backend = BasicSimulator()
    from qiskit import transpile
    res = {}
    for basis in BASES:
        for bit in (0, 1):
            qc = teleportation_circuit(basis, bit).to_qiskit()
            counts = backend.run(transpile(qc, backend), shots=shots).result().get_counts()
            # count keys: "out m2 m1" (last register first)
            good = sum(v for k, v in counts.items() if int(k.split()[0]) == bit)
            res[f"{basis}{'+-'[bit]}"] = good / shots
    return {"backend": type(backend).__name__, "success": res}


# ------------------------------------------------------- tiny simulator ---
def _apply1(psi, U, q, n):
    psi = psi.reshape([2] * n)
    ax = n - 1 - q                        # little-endian (qiskit convention)
    psi = np.moveaxis(np.tensordot(U, psi, axes=([1], [ax])), 0, ax)
    return psi.reshape(-1)


def _apply_cx(psi, c, t, n):
    psi = psi.reshape([2] * n).copy()
    ac, at = n - 1 - c, n - 1 - t
    idx = [slice(None)] * n
    idx[ac] = 1
    sub = psi[tuple(idx)]
    t_ax = at if at < ac else at - 1
    psi[tuple(idx)] = np.flip(sub, axis=t_ax)
    return psi.reshape(-1)


def _measure(psi, q, n, rng):
    p = psi.reshape([2] * n)
    ax = n - 1 - q
    p1 = float(np.sum(np.abs(np.take(p, 1, axis=ax)) ** 2))
    bit = int(rng.random() < p1)
    mask = np.zeros(2, bool)
    mask[bit] = True
    shape = [1] * n
    shape[ax] = 2
    p = p * mask.reshape(shape)
    p = p / np.linalg.norm(p)
    return bit, p.reshape(-1)
