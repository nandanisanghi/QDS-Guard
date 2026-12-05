"""Teleportation-based Quantum Digital Signature (QDS) protocol with an
integrated threat-detection layer.

Roles
-----
Signer (Alice): for every one-time key slot and every possible bit value
    v in {0,1}, draws a private key  k_v = [(basis_i, bit_i)]_{i=1..L0},
    basis in {X,Y,Z}, bit in {0,1}. The public key is the sequence of
    Pauli eigenstates |basis_i, bit_i>.
Distribution: each public-key qubit is *teleported* to every registered
    recipient over a (possibly noisy / attacked) Bell pair. The receiver
    applies the Pauli correction Z^m1 X^m2 and stores the qubit.
Channel test: a public random subset of positions is revealed and measured;
    the QBER is checked against a Hoeffding upper bound -> detects channel
    manipulation (intercept-resend on Bell pairs, classical-bit tampering).
Signing: to sign bit v of a message Alice reveals k_v on the retained
    positions, together with signer id, slot ids and a fresh nonce.
Verification: the verifier measures each stored qubit in the *claimed*
    basis and counts mismatches with the claimed bit, then hands the counts
    to the ThreatDetector (threshold + likelihood test) and the Ledger
    (replay / authorisation rules).
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field

import numpy as np

from .detector import (DetectorConfig, Thresholds, Threat, ThreatDetector, Verdict,
                       derive_thresholds, hoeffding_upper)
from .ledger import Ledger, sha256
from .quantum import measure, eigenstates, teleport


@dataclass
class ChannelConfig:
    fidelity: float = 1.0           # Werner fidelity of shared Bell pairs
    eve_intercept: bool = False     # intercept-resend on Bell-pair halves
    classical_flip_prob: float = 0.0  # tampering with the 2 classical bits


@dataclass
class Signature:
    signer: str
    message: tuple
    slot_ids: tuple
    nonce: str
    claims: list            # per message bit: (bases ndarray, bits ndarray)
    timestamp: float = field(default_factory=time.time)

    def digest(self) -> str:
        parts = [self.signer, str(self.message), str(self.slot_ids), self.nonce]
        for b, v in self.claims:
            parts.append(np.asarray(b, np.int8).tobytes().hex())
            parts.append(np.asarray(v, np.int8).tobytes().hex())
        return sha256("|".join(parts))


class Signer:
    def __init__(self, name: str, n_slots: int, L0: int, rng: np.random.Generator):
        self.name, self.L0, self.rng = name, L0, rng
        # private keys: [slot, value, position]
        self.bases = rng.integers(0, 3, (n_slots, 2, L0))
        self.bits = rng.integers(0, 2, (n_slots, 2, L0))
        self.next_slot = 0
        self.retained = None                # boolean mask per slot after test

    def public_states(self, slot: int, value: int) -> np.ndarray:
        return eigenstates(self.bases[slot, value], self.bits[slot, value])

    def sign(self, message: tuple, nonce: str) -> Signature:
        slots = tuple(range(self.next_slot, self.next_slot + len(message)))
        if slots[-1] >= self.bases.shape[0]:
            raise RuntimeError("out of one-time key slots")
        self.next_slot += len(message)
        claims = []
        for s, v in zip(slots, message):
            m = self.retained[s]
            claims.append((self.bases[s, v][m].copy(), self.bits[s, v][m].copy()))
        return Signature(self.name, tuple(message), slots, nonce, claims)


class Recipient:
    def __init__(self, name: str, rng: np.random.Generator):
        self.name, self.rng = name, rng
        self.store: dict = {}      # signer -> array [slot, value, pos, 2, 2]
        self.thresholds: dict = {}  # signer -> Thresholds

    def receive(self, signer: Signer, ch: ChannelConfig, corruption: float = 0.0):
        """`corruption` models a dishonest signer: that fraction of this
        recipient's public-key qubits are replaced by random Pauli eigenstates
        (a repudiation attempt: make recipients disagree later)."""
        n_slots, _, L0 = signer.bases.shape
        b, v = signer.bases.ravel().copy(), signer.bits.ravel().copy()
        if corruption > 0:
            m = signer.rng.random(b.size) < corruption
            b[m] = signer.rng.integers(0, 3, int(m.sum()))
            v[m] = signer.rng.integers(0, 2, int(m.sum()))
        states = eigenstates(b, v)
        chunk = 16384                      # bounded memory for large keys
        rx = np.concatenate([
            teleport(states[i:i + chunk], self.rng, ch.fidelity, ch.eve_intercept,
                     ch.classical_flip_prob)[0]
            for i in range(0, len(states), chunk)])
        self.store[signer.name] = rx.reshape(n_slots, 2, L0, 2, 2)

    def measure_positions(self, signer: str, slot: int, value: int, positions,
                          bases) -> np.ndarray:
        st = self.store[signer][slot, value][positions]
        return measure(st, np.asarray(bases), self.rng)


class QDSNetwork:
    """Orchestrates parties, the quantum layer, the detector and the ledger."""

    def __init__(self, L: int = 512, test_fraction: float = 0.2, n_slots: int = 16,
                 seed: int | None = None, detector_cfg: DetectorConfig | None = None,
                 symmetrize: bool = True):
        self.symmetrize = symmetrize
        self.rng = np.random.default_rng(seed)
        self.L, self.test_fraction, self.n_slots = L, test_fraction, n_slots
        self.L0 = int(np.ceil(L / (1 - test_fraction)))
        self.detector = ThreatDetector(detector_cfg or DetectorConfig(L=L))
        self.ledger = Ledger()
        self.signers: dict[str, Signer] = {}
        self.recipients: dict[str, Recipient] = {}
        self.authorized: set[str] = set()
        self.aborted: dict = {}

    # ---------------------------------------------------------- setup ---
    def add_signer(self, name: str) -> Signer:
        s = Signer(name, self.n_slots, self.L0, self.rng)
        self.signers[name] = s
        return s

    def add_recipient(self, name: str, authorized: bool = True) -> Recipient:
        r = Recipient(name, self.rng)
        self.recipients[name] = r
        if authorized:
            self.authorized.add(name)
        return r

    def distribute(self, signer_name: str, channels: dict[str, ChannelConfig] | None = None,
                   signer_corruption: dict[str, float] | None = None,
                   symmetrize: bool | None = None):
        """Teleport the public key to all authorised recipients, run the public
        channel test per link, the cross-recipient consistency test, then
        (optionally) symmetrise the retained qubits among recipients.

        Returns {recipient: Verdict, "__session__": Verdict}."""
        channels = channels or {}
        signer_corruption = signer_corruption or {}
        symmetrize = self.symmetrize if symmetrize is None else symmetrize
        s = self.signers[signer_name]
        L0 = self.L0
        n_test = L0 - self.L
        # public random test positions per slot (shared by everyone)
        test_mask = np.zeros((self.n_slots, L0), bool)
        for k in range(self.n_slots):
            test_mask[k, self.rng.choice(L0, n_test, replace=False)] = True
        s.retained = ~test_mask
        results = {}
        names = sorted(self.authorized)
        for rname in names:
            self.recipients[rname].receive(s, channels.get(rname, ChannelConfig()),
                                           signer_corruption.get(rname, 0.0))
        test_counts = {}
        ucbs = []
        for rname in names:
            r = self.recipients[rname]
            errors = total = 0
            for k in range(self.n_slots):
                pos = np.flatnonzero(test_mask[k])
                for v in (0, 1):
                    got = r.measure_positions(signer_name, k, v, pos, s.bases[k, v][pos])
                    errors += int((got != s.bits[k, v][pos]).sum())
                    total += len(pos)
            verdict = self.detector.channel_check(errors, total)
            test_counts[rname] = (errors, total)
            if verdict.rate > 0:
                ucbs.append(hoeffding_upper(verdict.rate, total, 1e-3))
            self.ledger.append({"type": "KEY_DISTRIBUTION", "signer": signer_name,
                                "recipient": rname, "qber": round(verdict.rate, 5),
                                "verdict": verdict.threat.value})
            results[rname] = verdict

        # Cross-recipient consistency: a signer sending different states to
        # different recipients (repudiation set-up) shows up as unequal QBERs.
        # A link that fails its own QBER test is attributed to the channel;
        # inconsistency is only reported when every link passes on its own.
        session = self.detector.consistency_check(test_counts)
        failed = [n for n in names if not results[n].accepted]
        if failed:
            session = Verdict(False, results[failed[0]].threat,
                              f"link test failed for {', '.join(failed)}; whole session aborted")
        if not session.accepted:
            # abort the whole session: no recipient may accept signatures from
            # it, so verdicts can never diverge between recipients.
            for n in names:
                self.aborted[(signer_name, n)] = results[n] if n in failed else session
        self.ledger.append({"type": "SESSION_CHECK", "signer": signer_name,
                            "verdict": session.threat.value, "reason": session.reason})
        results["__session__"] = session

        # Session-wide (consensus) thresholds -> identical s_a, s_v for all
        # recipients, which is what makes signatures transferable.
        th = derive_thresholds(self.L, max(ucbs) if ucbs else 0.0,
                               self.detector.cfg.coalition_size)
        for n in names:
            self.recipients[n].thresholds[signer_name] = th

        if symmetrize and len(names) > 1:
            self._symmetrize(signer_name, names)
        return results

    def _symmetrize(self, signer_name: str, names: list[str]):
        """Recipients secretly permute their copies of every public-key qubit
        among themselves (modelled as ideal swaps over authenticated quantum
        channels). The signer cannot know who holds which copy, so any
        inconsistency she injects is shared equally by all recipients."""
        S = np.stack([self.recipients[n].store[signer_name] for n in names])
        perm = np.argsort(self.rng.random(S.shape[:4]), axis=0)
        S = np.take_along_axis(S, perm[..., None, None], axis=0)
        for i, n in enumerate(names):
            self.recipients[n].store[signer_name] = S[i]
        self.ledger.append({"type": "SYMMETRIZATION", "signer": signer_name,
                            "recipients": names})

    # ------------------------------------------------------- verify -----
    def verify(self, sig: Signature, verifier: str, forwarded: bool = False) -> Verdict:
        def log(v: Verdict) -> Verdict:
            self.ledger.append({"type": "VERIFICATION", "verifier": verifier,
                                "signer": sig.signer, "slots": list(sig.slot_ids),
                                "nonce": sig.nonce, "digest": sig.digest(),
                                "accepted": v.accepted, "threat": v.threat.value,
                                "rate": round(v.rate, 5)})
            return v

        # 1) authorisation (deterministic rule)
        if verifier not in self.authorized or sig.signer not in \
                self.recipients.get(verifier, Recipient("", self.rng)).store:
            return log(Verdict(False, Threat.UNAUTHORIZED,
                               "verifier is not registered / holds no public key"))
        if (sig.signer, verifier) in self.aborted:
            cause = self.aborted[(sig.signer, verifier)]
            return log(Verdict(False, cause.threat,
                               "public key from an aborted distribution session: " + cause.reason))
        # 2) replay / key-reuse (ledger rules, one-time quantum keys)
        d = sig.digest()
        if (verifier, d) in self.ledger.seen_digests:
            return log(Verdict(False, Threat.REPLAY, "identical signature already verified"))
        if any((verifier, sig.signer, k) in self.ledger.consumed_slots for k in sig.slot_ids):
            return log(Verdict(False, Threat.REPLAY,
                               "one-time key slot already consumed (quantum states measured)"))
        if (sig.signer, sig.nonce, verifier) in self.ledger.used_nonces:
            return log(Verdict(False, Threat.REPLAY, "nonce reuse"))
        s = self.signers[sig.signer]
        r = self.recipients[verifier]
        if len(sig.claims) != len(sig.message) or any(
                len(b) != int(s.retained[k].sum()) for (b, _), k in zip(sig.claims, sig.slot_ids)):
            return log(Verdict(False, Threat.IMPERSONATION, "malformed signature"))
        # 3) projective measurement in claimed Pauli bases
        per_bit = []
        for (bases, bits), k, v in zip(sig.claims, sig.slot_ids, sig.message):
            pos = np.flatnonzero(s.retained[k])
            got = r.measure_positions(sig.signer, k, v, pos, bases)
            per_bit.append((int((got != bits).sum()), len(pos)))
        # quantum states are consumed by measurement -> mark slots used
        for k in sig.slot_ids:
            self.ledger.consumed_slots.add((verifier, sig.signer, k))
        self.ledger.seen_digests.add((verifier, d))
        self.ledger.used_nonces.add((sig.signer, sig.nonce, verifier))
        # 4) statistical threshold + likelihood-ratio attribution
        return log(self.detector.signature_check(per_bit, r.thresholds[sig.signer], forwarded))

    def thresholds(self, signer: str, verifier: str) -> Thresholds:
        return self.recipients[verifier].thresholds[signer]
