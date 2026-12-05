import sys
import unittest
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from qdsguard import ChannelConfig, QDSNetwork, Threat  # noqa: E402
from qdsguard import attacks  # noqa: E402
from qdsguard.detector import binom_cdf, derive_thresholds  # noqa: E402
from qdsguard.quantum import eigenstates, fidelity_with, measure, teleport  # noqa: E402

MSG = (1, 0, 1, 1)


def net(**ch):
    n = QDSNetwork(L=256, n_slots=12, seed=7)
    n.add_signer("Alice")
    n.add_recipient("Bob")
    n.add_recipient("Charlie")
    n.distribute("Alice", ch or None)
    return n


class QuantumCore(unittest.TestCase):
    def test_ideal_teleportation_is_perfect(self):
        rng = np.random.default_rng(1)
        b, v = rng.integers(0, 3, 3000), rng.integers(0, 2, 3000)
        out, k = teleport(eigenstates(b, v), rng)
        self.assertTrue(np.allclose(fidelity_with(out, b, v), 1.0))
        self.assertEqual(set(np.unique(k)), {0, 1, 2, 3})   # all Bell outcomes occur

    def test_measurement_deterministic_in_own_basis(self):
        rng = np.random.default_rng(2)
        b, v = rng.integers(0, 3, 2000), rng.integers(0, 2, 2000)
        self.assertTrue((measure(eigenstates(b, v), b, rng) == v).all())

    def test_intercept_resend_raises_qber(self):
        rng = np.random.default_rng(3)
        b, v = rng.integers(0, 3, 20000), rng.integers(0, 2, 20000)
        out, _ = teleport(eigenstates(b, v), rng, eve_intercept=True)
        qber = (measure(out, b, rng) != v).mean()
        self.assertAlmostEqual(qber, 1 / 3, delta=0.02)


class Detection(unittest.TestCase):
    def test_honest_deterministic_accept(self):
        n = net()
        v = n.verify(n.signers["Alice"].sign(MSG, "n1"), "Bob")
        self.assertTrue(v.accepted)
        self.assertEqual(v.mismatches, 0)

    def test_forwarding(self):
        n = net()
        sig = n.signers["Alice"].sign(MSG, "n1")
        self.assertTrue(n.verify(sig, "Bob").accepted)
        self.assertTrue(n.verify(sig, "Charlie", forwarded=True).accepted)

    def test_forgery(self):
        n = net()
        v = n.verify(attacks.forgery(n, "Bob", "Alice", MSG), "Charlie")
        self.assertFalse(v.accepted)
        self.assertEqual(v.threat, Threat.FORGERY)

    def test_impersonation_and_tamper(self):
        n = net()
        v = n.verify(attacks.impersonation(n, "Alice", MSG), "Bob")
        self.assertEqual(v.threat, Threat.IMPERSONATION)
        sig = n.signers["Alice"].sign(MSG, "n2")
        v = n.verify(attacks.tamper(sig, (0, 0, 1, 1)), "Bob")
        self.assertEqual(v.threat, Threat.IMPERSONATION)

    def test_replay(self):
        n = net()
        sig = n.signers["Alice"].sign(MSG, "n1")
        self.assertTrue(n.verify(sig, "Bob").accepted)
        self.assertEqual(n.verify(attacks.replay_exact(sig), "Bob").threat, Threat.REPLAY)
        self.assertEqual(n.verify(attacks.replay_new_nonce(sig), "Bob").threat, Threat.REPLAY)

    def test_unauthorized(self):
        n = net()
        n.add_recipient("Mallory", authorized=False)
        v = n.verify(n.signers["Alice"].sign(MSG, "n1"), "Mallory")
        self.assertEqual(v.threat, Threat.UNAUTHORIZED)

    def test_channel_attacks(self):
        n = QDSNetwork(L=256, n_slots=12, seed=9)
        n.add_signer("Alice"); n.add_recipient("Bob"); n.add_recipient("Charlie")
        res = n.distribute("Alice", {"Bob": attacks.intercept_resend_channel(),
                                     "Charlie": attacks.classical_tamper_channel()})
        self.assertEqual(res["Bob"].threat, Threat.CHANNEL)
        self.assertEqual(res["Charlie"].threat, Threat.CHANNEL)

    def test_ledger_tamper_evident(self):
        n = net()
        n.verify(n.signers["Alice"].sign(MSG, "n1"), "Bob")
        self.assertTrue(n.ledger.verify_chain()[0])
        n.ledger.chain[2].event["accepted"] = "forged"
        self.assertEqual(n.ledger.verify_chain(), (False, 2))

    def test_noisy_channel_still_accepts(self):
        n = net(Bob=ChannelConfig(fidelity=0.97), Charlie=ChannelConfig(fidelity=0.97))
        self.assertTrue(n.verify(n.signers["Alice"].sign(MSG, "n1"), "Bob").accepted)

    def test_security_bounds(self):
        th = derive_thresholds(512, 0.02)
        self.assertLess(th.s_a, th.s_v)
        self.assertLess(th.forgery_exact, 1e-6)
        self.assertLessEqual(th.forgery_exact, th.forgery_bound)
        self.assertAlmostEqual(binom_cdf(5, 10, 0.5), 0.623046875, places=9)


if __name__ == "__main__":
    unittest.main(verbosity=2)
