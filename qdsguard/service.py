"""Stateful application service used by the REST API, the dashboard and the
CLI. Wraps a QDSNetwork with a simple command surface and JSON-ready output."""
from __future__ import annotations

import itertools
import math
from functools import lru_cache
import threading
import time
import uuid

import numpy as np

from . import attacks
from .circuit import qiskit_available, teleportation_circuit, verify_teleportation
from .detector import (DetectorConfig, Verdict, derive_thresholds, forger_error,
                       max_safe_coalition, min_length)
from .protocol import ChannelConfig, QDSNetwork

NAMES = ["Bob", "Charlie", "Dave", "Erin", "Frank", "Grace", "Heidi", "Ivan",
         "Judy", "Ken", "Liam", "Mia", "Nina", "Oscar"]
SIGNER = "Alice"
OUTSIDER = "Mallory"

DEFAULTS = {"L": 512, "n_slots": 96, "recipients": 4, "fidelity": 0.98,
            "coalition_size": 1, "symmetrize": True, "seed": None}


def jsonable(x):
    if isinstance(x, dict):
        return {str(k): jsonable(v) for k, v in x.items()}
    if isinstance(x, (list, tuple)):
        return [jsonable(v) for v in x]
    if isinstance(x, np.generic):
        return x.item()
    if isinstance(x, float) and not math.isfinite(x):
        return None
    if hasattr(x, "value") and hasattr(x, "name"):      # Enum
        return x.value
    return x


def text_to_bits(msg: str) -> tuple:
    """'0101' is taken as raw bits; anything else is UTF-8 encoded."""
    if msg and set(msg) <= {"0", "1"}:
        return tuple(int(c) for c in msg)
    return tuple(int(b) for byte in msg.encode() for b in f"{byte:08b}")


def bits_to_text(bits) -> str:
    if len(bits) % 8:
        return "".join(map(str, bits))
    data = bytes(int("".join(map(str, bits[i:i + 8])), 2) for i in range(0, len(bits), 8))
    try:
        return data.decode()
    except UnicodeDecodeError:
        return "".join(map(str, bits))


class QDSService:
    def __init__(self, **cfg):
        self.lock = threading.RLock()
        self.reset(**cfg)

    # ----------------------------------------------------------- setup ----
    def reset(self, **cfg):
        with self.lock:
            c = {**DEFAULTS, **{k: v for k, v in cfg.items() if v is not None and k in DEFAULTS}}
            c["L"] = int(c["L"]); c["n_slots"] = int(c["n_slots"])
            c["recipients"] = max(2, min(int(c["recipients"]), len(NAMES)))
            c["coalition_size"] = max(1, int(c["coalition_size"]))
            c["fidelity"] = float(c["fidelity"]); c["symmetrize"] = bool(c["symmetrize"])
            self.cfg = c
            self.net = QDSNetwork(L=c["L"], n_slots=c["n_slots"], seed=c["seed"],
                                  symmetrize=c["symmetrize"],
                                  detector_cfg=DetectorConfig(L=c["L"],
                                                              coalition_size=c["coalition_size"]))
            self.net.add_signer(SIGNER)
            self.names = NAMES[:c["recipients"]]
            for n in self.names:
                self.net.add_recipient(n)
            self.net.add_recipient(OUTSIDER, authorized=False)
            self.signatures: dict = {}
            self.events: list = []
            self.distribution = None
            self._ids = itertools.count(1)
            return self.status()

    def distribute(self, attack: str | None = None, target: str | None = None,
                   strength: float | None = None):
        """attack: None | 'intercept' | 'classical' | 'dishonest'."""
        with self.lock:
            if self.distribution is not None:
                raise ValueError("keys already distributed - reset to start a new session")
            target = target or self.names[0]
            ch = {n: ChannelConfig(self.cfg["fidelity"]) for n in self.names}
            corruption = None
            if attack == "intercept":
                ch[target] = ChannelConfig(self.cfg["fidelity"], eve_intercept=True)
            elif attack == "classical":
                ch[target] = ChannelConfig(self.cfg["fidelity"],
                                           classical_flip_prob=strength or 0.5)
            elif attack == "dishonest":
                corruption = attacks.dishonest_signer(target, strength or 0.05)
            t0 = time.perf_counter()
            res = self.net.distribute(SIGNER, ch, corruption)
            dt = time.perf_counter() - t0
            self.distribution = {
                "attack": attack, "target": target if attack else None,
                "time_ms": dt * 1e3,
                "teleported_qubits": int(len(self.names) * self.net.n_slots * 2 * self.net.L0),
                "links": {n: res[n].as_dict() for n in self.names},
                "session": res["__session__"].as_dict(),
                "thresholds": self.net.thresholds(SIGNER, self.names[0]).as_dict(),
            }
            label = {"intercept": "Intercept-resend on entanglement",
                     "classical": "Classical-bit tampering",
                     "dishonest": "Dishonest signer (repudiation)"}.get(attack, "Key distribution")
            self._event("distribution", label, res["__session__"], target=target if attack else None,
                        extra={"links": {n: {"qber": res[n].rate, "threat": res[n].threat.value}
                                         for n in self.names}}, time_ms=dt * 1e3)
            return jsonable(self.distribution)

    # --------------------------------------------------------- signing ----
    def _need_dist(self):
        if self.distribution is None:
            raise ValueError("distribute keys first")

    def slots_left(self) -> int:
        s = self.net.signers[SIGNER]
        return self.net.n_slots - s.next_slot

    def sign(self, message: str):
        with self.lock:
            self._need_dist()
            bits = text_to_bits(message)
            if not bits:
                raise ValueError("empty message")
            if len(bits) > self.slots_left():
                raise ValueError(f"message needs {len(bits)} one-time key slots, "
                                 f"{self.slots_left()} left")
            sig = self.net.signers[SIGNER].sign(bits, uuid.uuid4().hex)
            sid = f"sig-{next(self._ids)}"
            self.signatures[sid] = {"sig": sig, "origin": "Alice (genuine)"}
            return self._sig_info(sid)

    def _sig_info(self, sid):
        e = self.signatures[sid]
        s = e["sig"]
        return {"id": sid, "origin": e["origin"], "message": bits_to_text(s.message),
                "bits": "".join(map(str, s.message)), "slots": [s.slot_ids[0], s.slot_ids[-1]],
                "nonce": s.nonce[:12], "digest": s.digest()[:16],
                "qubits": int(sum(len(b) for b, _ in s.claims))}

    def verify(self, sig_id: str, verifier: str, forwarded: bool = False):
        with self.lock:
            self._need_dist()
            e = self.signatures[sig_id]
            label = f"Verify {sig_id} at {verifier}" + (" (forwarded)" if forwarded else "")
            return self._run(label, e["sig"], verifier, forwarded, kind="verify")

    # --------------------------------------------------------- attacks ----
    ATTACKS = ("forgery", "coalition", "impersonation", "tamper", "replay",
               "replay_nonce", "unauthorized")

    def attack(self, kind: str, target: str | None = None, size: int | None = None,
               message: str = "1011"):
        with self.lock:
            self._need_dist()
            target = target or self.names[-1]
            others = [n for n in self.names if n != target]
            bits = text_to_bits(message)
            if kind in ("forgery", "coalition", "impersonation") and len(bits) > self.slots_left():
                bits = bits[:max(self.slots_left(), 0)]
                if not bits:
                    raise ValueError("no key slots left - reset the session")
            if kind == "forgery":
                sig = attacks.forgery(self.net, others[0], SIGNER, bits)
                return self._run(f"Forgery by insider {others[0]}", sig, target)
            if kind == "coalition":
                k = max(2, min(size or 3, len(others)))
                sig = attacks.coalition_forgery(self.net, others[:k], SIGNER, bits)
                return self._run(f"Coalition forgery ({k} colluders)", sig, target)
            if kind == "impersonation":
                sig = attacks.impersonation(self.net, SIGNER, bits)
                return self._run(f"Impersonation by outsider {OUTSIDER}", sig, target)
            # attacks that need a genuine signature first
            base = self._latest_genuine()
            if kind == "tamper":
                s = base["sig"]
                flipped = tuple(1 - b if i % 3 == 0 else b for i, b in enumerate(s.message))
                return self._run("Message tampering (MITM)", attacks.tamper(s, flipped), target)
            if kind == "replay":
                return self._replay(base, attacks.replay_exact, "Replay (identical)")
            if kind == "replay_nonce":
                return self._replay(base, attacks.replay_new_nonce, "Replay (fresh nonce)")
            if kind == "unauthorized":
                return self._run(f"Verification attempt by {OUTSIDER}", base["sig"], OUTSIDER)
            raise ValueError(f"unknown attack {kind}")

    def _latest_genuine(self):
        for sid in reversed(list(self.signatures)):
            if self.signatures[sid]["origin"].startswith("Alice"):
                return self.signatures[sid] | {"id": sid}
        sid = self.sign("HELLO")["id"]
        return self.signatures[sid] | {"id": sid}

    def _replay(self, base, fn, label):
        s = base["sig"]
        v = self.names[0]
        if not any((v, SIGNER, k) in self.net.ledger.consumed_slots for k in s.slot_ids):
            self._run(f"Verify {base['id']} at {v}", s, v, kind="verify")
        return self._run(label, fn(s), v)

    # ---------------------------------------------------------- core -----
    def _run(self, label, sig, verifier, forwarded=False, kind="attack"):
        t0 = time.perf_counter()
        v = self.net.verify(sig, verifier, forwarded)
        dt = time.perf_counter() - t0
        return self._event(kind, label, v, target=verifier, time_ms=dt * 1e3,
                           extra={"message": bits_to_text(sig.message),
                                  "forwarded": forwarded})

    def _event(self, kind, label, verdict: Verdict, target=None, extra=None, time_ms=0.0):
        ev = {"id": len(self.events) + 1, "time": time.time(), "kind": kind, "label": label,
              "target": target, "time_ms": time_ms, "verdict": verdict.as_dict(), **(extra or {})}
        ev = jsonable(ev)
        self.events.append(ev)
        return ev

    # --------------------------------------------------------- queries ---
    def thresholds(self):
        if self.distribution is None:
            return None
        return jsonable(self.net.thresholds(SIGNER, self.names[0]).as_dict())

    def status(self):
        with self.lock:
            counts: dict = {}
            for e in self.events:
                if e["kind"] == "distribution":
                    continue
                t = e["verdict"]["threat"]
                counts[t] = counts.get(t, 0) + 1
            ok, bad = self.net.ledger.verify_chain()
            return jsonable({
                "config": self.cfg, "signer": SIGNER, "recipients": self.names,
                "outsider": OUTSIDER, "distributed": self.distribution is not None,
                "distribution": self.distribution, "thresholds": self.thresholds(),
                "slots_total": self.net.n_slots, "slots_left": self.slots_left(),
                "signatures": [self._sig_info(s) for s in self.signatures],
                "events": self.events[-200:], "threat_counts": counts,
                "ledger": {"blocks": len(self.net.ledger.chain), "valid": ok, "first_bad": bad},
                "qiskit": qiskit_available(),
            })

    def ledger(self, limit: int = 300):
        with self.lock:
            ok, bad = self.net.ledger.verify_chain()
            blocks = [{"index": b.index, "timestamp": b.timestamp, "event": b.event,
                       "prev_hash": b.prev_hash, "hash": b.hash,
                       "valid": b.hash == b.compute_hash()} for b in self.net.ledger.chain]
            return jsonable({"valid": ok, "first_bad": bad, "blocks": blocks[-limit:]})

    def tamper_ledger(self, index: int):
        with self.lock:
            ch = self.net.ledger.chain
            if not 0 < index < len(ch):
                raise ValueError("no such block")
            ch[index].event = {**ch[index].event, "TAMPERED": True}
            return self.ledger()


@lru_cache(maxsize=128)
def analysis(e: float = 0.02, coalition_size: int = 1, L: int = 512) -> dict:
    """Closed-form security analysis (exact binomial tails, Hoeffding bounds)."""
    grid = [32, 64, 96, 128, 192, 256, 384, 512, 768, 1024, 1536, 2048, 3072, 4096]
    curve = []
    for n in grid:
        th = derive_thresholds(n, e, coalition_size)
        curve.append({"L": n, "forgery_exact": th.forgery_exact,
                      "forgery_hoeffding": th.forgery_bound,
                      "honest_fail_exact": th.honest_fail_exact})
    th = derive_thresholds(L, e, coalition_size)
    coal = [{"k": k, "p_forge": forger_error(k), "min_L": min_length(e, k)} for k in range(1, 13)]
    return jsonable({"e": e, "coalition_size": coalition_size, "L": L,
                     "thresholds": th.as_dict(), "curve": curve, "coalition": coal,
                     "min_L": min_length(e, coalition_size),
                     "max_safe_coalition": max_safe_coalition(L, e)})


def circuit_info(basis: str = "X", bit: int = 0, shots: int = 100) -> dict:
    c = teleportation_circuit(basis, bit)
    return {"basis": basis, "bit": bit, "qasm": c.to_qasm(),
            "verification": verify_teleportation(shots), "qiskit": qiskit_available()}

