"""Attack simulators. Each returns a Signature (or channel config) that is then
fed to QDSNetwork.verify / distribute for detection."""
from __future__ import annotations

import dataclasses
import uuid

import numpy as np

from .protocol import ChannelConfig, QDSNetwork, Signature
from .strategies import coalition_bases, coalition_claim


def _fresh_slots(net: QDSNetwork, signer: str, n: int) -> tuple:
    s = net.signers[signer]
    slots = tuple(range(s.next_slot, s.next_slot + n))
    s.next_slot += n            # burn the slots (they are now targeted)
    return slots


def forgery(net: QDSNetwork, forger: str, signer: str, message: tuple) -> Signature:
    """Insider forgery: a legitimate recipient (holding one copy of every
    public-key qubit) measures his copies in random Pauli bases and claims
    the outcomes as Alice's private key (optimal single-copy, basis-guessing
    strategy for 6-state keys -> mismatch ~1/3 at an honest verifier)."""
    s = net.signers[signer]
    r = net.recipients[forger]
    slots = _fresh_slots(net, signer, len(message))
    claims = []
    for k, v in zip(slots, message):
        pos = np.flatnonzero(s.retained[k])
        b = net.rng.integers(0, 3, len(pos))
        out = r.measure_positions(signer, k, v, pos, b)
        claims.append((b, out))
    return Signature(signer, tuple(message), slots, uuid.uuid4().hex, claims)


def coalition_forgery(net: QDSNetwork, members: list[str], signer: str,
                      message: tuple) -> Signature:
    """Colluding recipients pool their copies (one each) of every public-key
    qubit. Copies are measured in bases cycling X, Y, Z, X, ...; a basis whose
    repeated measurements disagree is provably wrong and eliminated. The
    coalition then claims the best-supported basis and its majority bit.
    k = 1 reduces to the single-copy forger (mismatch ~1/3); larger k lowers
    the mismatch rate, which is what the coalition-size analysis measures."""
    s = net.signers[signer]
    slots = _fresh_slots(net, signer, len(message))
    claims = []
    for slot, v in zip(slots, message):
        pos = np.flatnonzero(s.retained[slot])
        n = len(pos)
        B = coalition_bases(n, len(members), net.rng)
        votes = np.zeros((n, 3, 2), int)            # [pos, basis, bit] counts
        for j, m in enumerate(members):
            out = net.recipients[m].measure_positions(signer, slot, v, pos, B[j])
            np.add.at(votes, (np.arange(n), B[j], out), 1)
        claims.append(coalition_claim(votes, net.rng))
    return Signature(signer, tuple(message), slots, uuid.uuid4().hex, claims)


def impersonation(net: QDSNetwork, signer: str, message: tuple) -> Signature:
    """Outsider with no quantum key: random bases & bits (mismatch ~1/2)."""
    s = net.signers[signer]
    slots = _fresh_slots(net, signer, len(message))
    claims = []
    for k in slots:
        n = int(s.retained[k].sum())
        claims.append((net.rng.integers(0, 3, n), net.rng.integers(0, 2, n)))
    return Signature(signer, tuple(message), slots, uuid.uuid4().hex, claims)


def tamper(sig: Signature, new_message: tuple) -> Signature:
    """Man-in-the-middle flips message bits but keeps the signature."""
    return dataclasses.replace(sig, message=tuple(new_message))


def replay_exact(sig: Signature) -> Signature:
    return dataclasses.replace(sig)


def replay_new_nonce(sig: Signature) -> Signature:
    """Replay with a fresh nonce so the digest changes."""
    return dataclasses.replace(sig, nonce=uuid.uuid4().hex)


def dishonest_signer(target: str, fraction: float) -> dict[str, float]:
    """Repudiation set-up: the signer sends random states to `target` for a
    fraction of positions, hoping one recipient accepts while another later
    rejects the same (forwarded) signature. Pass as
    net.distribute(..., signer_corruption=dishonest_signer("Charlie", 0.1))."""
    return {target: fraction}


def intercept_resend_channel() -> ChannelConfig:
    return ChannelConfig(eve_intercept=True)


def classical_tamper_channel(p: float = 0.5) -> ChannelConfig:
    return ChannelConfig(classical_flip_prob=p)
