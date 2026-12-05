"""Quantum-inspired, rule-based threat detector (no AI / ML).

Detection relies only on
  * projective-measurement outcomes of stored Pauli eigenstates,
  * exact binomial statistics / Hoeffding concentration bounds,
  * threshold decision rules and binomial likelihood-ratio tests,
  * deterministic protocol rules (one-time keys, nonces, authorisation).
"""
from __future__ import annotations

import math
from dataclasses import dataclass, field
from enum import Enum


class Threat(str, Enum):
    NONE = "NONE"
    FORGERY = "FORGERY"
    IMPERSONATION = "IMPERSONATION_OR_TAMPERING"
    REPLAY = "REPLAY_ATTACK"
    UNAUTHORIZED = "UNAUTHORIZED_VERIFICATION"
    CHANNEL = "QUANTUM_CHANNEL_MANIPULATION"
    CHANNEL_DEGRADED = "CHANNEL_DEGRADATION"
    REPUDIATION = "SIGNER_INCONSISTENCY_REPUDIATION"


# ------------------------------------------------------------ statistics ---
def log_binom_pmf(k: int, n: int, p: float) -> float:
    p = min(max(p, 1e-12), 1 - 1e-12)
    return (math.lgamma(n + 1) - math.lgamma(k + 1) - math.lgamma(n - k + 1)
            + k * math.log(p) + (n - k) * math.log1p(-p))


def _tail(lo: int, hi: int, n: int, p: float) -> float:
    """sum_{i=lo..hi} Bin(i; n, p), vectorised in log-space via the pmf
    recurrence log f(i+1) = log f(i) + log((n-i)/(i+1)) + log(p/(1-p))."""
    import numpy as np
    p = min(max(p, 1e-12), 1 - 1e-12)
    i = np.arange(lo, hi, dtype=float)                     # steps lo -> hi
    steps = np.log((n - i) / (i + 1)) + math.log(p / (1 - p))
    logs = log_binom_pmf(lo, n, p) + np.concatenate(([0.0], np.cumsum(steps)))
    m = logs.max()
    return float(min(1.0, math.exp(m) * np.exp(logs - m).sum()))


def binom_cdf(k: int, n: int, p: float) -> float:
    """P[Bin(n,p) <= k], computed in log-space (stable for large n)."""
    if k < 0:
        return 0.0
    if k >= n:
        return 1.0
    return _tail(0, k, n, p)


def binom_sf(k: int, n: int, p: float) -> float:
    """P[Bin(n,p) >= k], summed directly over the upper tail (no 1-cdf
    cancellation, so tiny tail probabilities stay accurate)."""
    if k <= 0:
        return 1.0
    if k > n:
        return 0.0
    return _tail(k, n, n, p)


def hoeffding(n: int, gap: float) -> float:
    return math.exp(-2 * n * gap * gap) if gap > 0 else 1.0


def hoeffding_upper(rate: float, n: int, delta: float) -> float:
    """One-sided (1-delta) upper confidence bound of a Bernoulli rate."""
    return min(1.0, rate + math.sqrt(math.log(1 / delta) / (2 * n)))


# Single-copy forging error for 3-basis (6-state) Pauli keys: the forger
# guesses the basis correctly w.p. 1/3 (no error) else 50% error -> 1/3.
P_FORGE_IDEAL = 1 / 3
P_RANDOM = 1 / 2


def combine_noise(p_attack: float, e: float) -> float:
    """Mismatch probability when an attack error and channel noise flip
    combine (XOR)."""
    return p_attack * (1 - e) + (1 - p_attack) * e


# ---------------------------------------------------------------- params ---
@dataclass
class DetectorConfig:
    L: int                      # retained signature qubits per message bit
    channel_qber_max: float = 0.11   # abort distribution above this (UCB)
    delta: float = 1e-6              # confidence for channel test UCB
    epsilon_target: float = 1e-6
    coalition_size: int = 1          # number of colluding recipients defended against


@dataclass
class Thresholds:
    e_channel: float      # upper bound on honest mismatch rate
    p_forge: float        # expected forger mismatch rate (with noise)
    s_a: float            # direct acceptance threshold
    s_v: float            # verification threshold for forwarded signatures
    honest_fail_bound: float
    forgery_bound: float
    forgery_exact: float
    honest_fail_exact: float
    coalition_size: int = 1
    secure: bool = True   # a positive gap exists and P_forge <= 1e-6

    def as_dict(self):
        return self.__dict__.copy()


def forger_error(coalition_size: int = 1) -> float:
    """Noise-free mismatch rate of the best simulated forger with k copies."""
    if coalition_size <= 1:
        return P_FORGE_IDEAL
    from .strategies import coalition_error_rate
    return coalition_error_rate(coalition_size)


def derive_thresholds(L: int, e_channel: float, coalition_size: int = 1) -> Thresholds:
    """s_a and s_v split the gap [e, p_forge] in thirds (GC/AWA-style).
    p_forge is the mismatch rate of a coalition of `coalition_size` colluding
    recipients pooling their public-key copies."""
    pf = combine_noise(forger_error(coalition_size), e_channel)
    gap = max(pf - e_channel, 0.0)
    s_a = e_channel + gap / 3
    s_v = e_channel + 2 * gap / 3
    fe = binom_cdf(math.floor(s_v * L), L, pf)
    return Thresholds(
        e_channel=e_channel, p_forge=pf, s_a=s_a, s_v=s_v,
        honest_fail_bound=hoeffding(L, s_a - e_channel),
        forgery_bound=hoeffding(L, pf - s_v),
        forgery_exact=fe,
        honest_fail_exact=binom_sf(math.floor(s_a * L) + 1, L, e_channel),
        coalition_size=coalition_size,
        secure=gap > 0 and fe <= 1e-6,
    )


def max_safe_coalition(L: int, e_channel: float, eps: float = 1e-6, k_max: int = 30) -> int:
    """Largest coalition size whose forgery probability stays <= eps when the
    thresholds are tuned for it (0 if even a single forger is not covered)."""
    best = 0
    for k in range(1, k_max + 1):
        th = derive_thresholds(L, e_channel, k)
        if th.forgery_exact <= eps and th.honest_fail_exact <= eps:
            best = k
        else:
            break
    return best


def min_length(e_channel: float, coalition_size: int = 1, eps: float = 1e-6,
               L_max: int = 1 << 16) -> int | None:
    """Smallest L (power-of-2 search, then bisection) meeting eps for both
    forgery and honest rejection."""
    ok = lambda L: (lambda t: t.forgery_exact <= eps and t.honest_fail_exact <= eps)(
        derive_thresholds(L, e_channel, coalition_size))
    hi = 16
    while hi <= L_max and not ok(hi):
        hi *= 2
    if hi > L_max:
        return None
    lo = hi // 2
    while hi - lo > 1:
        mid = (lo + hi) // 2
        lo, hi = (lo, mid) if ok(mid) else (mid, hi)
    return hi


# --------------------------------------------------------------- results ---
@dataclass
class Verdict:
    accepted: bool
    threat: Threat
    reason: str
    mismatches: int = 0
    total: int = 0
    rate: float = 0.0
    threshold: float = 0.0
    p_value_honest: float = 1.0          # P[>= mismatches | honest]
    log_likelihoods: dict = field(default_factory=dict)
    per_bit_rates: list = field(default_factory=list)

    def as_dict(self):
        d = self.__dict__.copy()
        d["threat"] = self.threat.value
        return d


class ThreatDetector:
    def __init__(self, cfg: DetectorConfig):
        self.cfg = cfg

    # ---- phase 1: quantum channel / key-distribution check -------------
    def channel_check(self, errors: int, n: int) -> Verdict:
        rate = errors / max(n, 1)
        ucb = hoeffding_upper(rate, n, self.cfg.delta)
        lls = {
            "honest(p<=qber_max)": log_binom_pmf(
                errors, n, min(max(rate, 1e-4), self.cfg.channel_qber_max)),
            "intercept_resend(1/3)": log_binom_pmf(errors, n, 1 / 3),
        }
        if ucb > self.cfg.channel_qber_max:
            threat = Threat.CHANNEL if rate > 0.15 else Threat.CHANNEL_DEGRADED
            return Verdict(False, threat,
                           f"test-qubit QBER {rate:.3f} (UCB {ucb:.3f}) exceeds "
                           f"{self.cfg.channel_qber_max}", errors, n, rate,
                           self.cfg.channel_qber_max, log_likelihoods=lls)
        return Verdict(True, Threat.NONE, "channel QBER within bound", errors, n,
                       rate, self.cfg.channel_qber_max, log_likelihoods=lls)

    def consistency_check(self, counts: dict[str, tuple[int, int]],
                          z_crit: float = 5.0) -> Verdict:
        """Pairwise two-proportion z-test on recipients' test QBERs. Honest
        signers send identical states to everyone, so QBERs differ only by
        sampling noise; a large z indicates the signer (or a targeted link
        adversary) treated recipients differently."""
        names = list(counts)
        worst, pair = 0.0, None
        for i in range(len(names)):
            for j in range(i + 1, len(names)):
                (e1, n1), (e2, n2) = counts[names[i]], counts[names[j]]
                p = (e1 + e2) / (n1 + n2)
                se = math.sqrt(max(p * (1 - p), 1e-12) * (1 / n1 + 1 / n2))
                z = abs(e1 / n1 - e2 / n2) / se
                if z > worst:
                    worst, pair = z, (names[i], names[j])
        if worst > z_crit:
            return Verdict(False, Threat.REPUDIATION,
                           f"test QBER differs between {pair[0]} and {pair[1]} "
                           f"(z = {worst:.1f} > {z_crit}): signer sent inconsistent states",
                           threshold=z_crit, log_likelihoods={"max_z": worst})
        return Verdict(True, Threat.NONE, f"recipients consistent (max z = {worst:.2f})",
                       threshold=z_crit, log_likelihoods={"max_z": worst})

    # ---- phase 2: signature statistics ---------------------------------
    def signature_check(self, per_bit: list[tuple[int, int]], th: Thresholds,
                        forwarded: bool = False) -> Verdict:
        s = th.s_v if forwarded else th.s_a
        rates = [m / n for m, n in per_bit]
        mism = sum(m for m, _ in per_bit)
        tot = sum(n for _, n in per_bit)
        rate = mism / tot
        p_val = binom_sf(mism, tot, th.e_channel)
        hyp = {
            "LEGITIMATE": th.e_channel,
            "FORGERY": th.p_forge,
            "IMPERSONATION_OR_TAMPERING": combine_noise(P_RANDOM, th.e_channel),
        }
        lls = {h: log_binom_pmf(mism, tot, p) for h, p in hyp.items()}
        if all(r <= s for r in rates):
            return Verdict(True, Threat.NONE, f"all bits mismatch rate <= {s:.4f}",
                           mism, tot, rate, s, p_val, lls, rates)
        # Rejected: attribute the cause with a likelihood-ratio test computed on
        # the rejected bits only (a tampered message may keep some honest bits).
        bad = [(m, n) for (m, n), r in zip(per_bit, rates) if r > s]
        bm, bn = sum(m for m, _ in bad), sum(n for _, n in bad)
        rate = bm / bn
        lls = {h: log_binom_pmf(bm, bn, p) for h, p in hyp.items()}
        attack = {k: v for k, v in lls.items() if k != "LEGITIMATE"}
        best = max(attack, key=attack.get)
        if rate < (th.e_channel + th.p_forge) / 2 and lls["LEGITIMATE"] >= attack[best]:
            threat, why = Threat.CHANNEL_DEGRADED, "rate near noise level"
        elif best == "FORGERY":
            threat, why = Threat.FORGERY, "LLR favours single-copy forger (p~1/3)"
        else:
            threat, why = Threat.IMPERSONATION, "LLR favours random key (p~1/2)"
        worst = max(rates)
        return Verdict(False, threat, f"bit mismatch rate {worst:.4f} > {s:.4f}; {why}",
                       mism, tot, rate, s, p_val, lls, rates)
