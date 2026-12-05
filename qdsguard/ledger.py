"""Tamper-evident, hash-chained audit ledger (blockchain-style).

Every key distribution, channel test, verification and detected threat is
appended as a block whose hash covers the previous block's hash. Any later
modification of a past record breaks the chain and is detected by
`verify_chain()`. The ledger also backs replay detection (seen signature
digests, consumed one-time key slots, used nonces).
"""
from __future__ import annotations

import hashlib
import json
import time
from dataclasses import dataclass, field


def sha256(data: str) -> str:
    return hashlib.sha256(data.encode()).hexdigest()


@dataclass
class Block:
    index: int
    timestamp: float
    event: dict
    prev_hash: str
    hash: str = ""

    def compute_hash(self) -> str:
        body = json.dumps({"i": self.index, "t": self.timestamp, "e": self.event,
                           "p": self.prev_hash}, sort_keys=True, default=str)
        return sha256(body)


@dataclass
class Ledger:
    chain: list = field(default_factory=list)
    seen_digests: set = field(default_factory=set)
    consumed_slots: set = field(default_factory=set)   # (verifier, signer, slot)
    used_nonces: set = field(default_factory=set)      # (signer, nonce)

    def __post_init__(self):
        if not self.chain:
            g = Block(0, time.time(), {"type": "GENESIS"}, "0" * 64)
            g.hash = g.compute_hash()
            self.chain.append(g)

    def append(self, event: dict) -> Block:
        prev = self.chain[-1]
        b = Block(len(self.chain), time.time(), event, prev.hash)
        b.hash = b.compute_hash()
        self.chain.append(b)
        return b

    def verify_chain(self) -> tuple[bool, int | None]:
        """Returns (ok, index_of_first_bad_block)."""
        for i, b in enumerate(self.chain):
            if b.hash != b.compute_hash():
                return False, i
            if i and b.prev_hash != self.chain[i - 1].hash:
                return False, i
        return True, None
