"""Tests for the extended threat models, the circuit backend, the service
layer, the REST API and the CLI."""
import io
import json
import sys
import threading
import unittest
import urllib.request
from contextlib import redirect_stdout
from http.server import ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from qdsguard import ChannelConfig, DetectorConfig, QDSNetwork, Threat  # noqa: E402
from qdsguard import attacks  # noqa: E402
from qdsguard.circuit import teleportation_circuit, verify_teleportation  # noqa: E402
from qdsguard.detector import derive_thresholds, forger_error, max_safe_coalition, min_length  # noqa: E402
from qdsguard.server import make_handler  # noqa: E402
from qdsguard.service import QDSService, bits_to_text, text_to_bits  # noqa: E402

MSG = (1, 0, 1, 1, 0, 1, 0, 0)


def coalition_net(k, coalition_size=1, seed=5):
    n = QDSNetwork(L=512, n_slots=len(MSG), seed=seed,
                   detector_cfg=DetectorConfig(L=512, coalition_size=coalition_size))
    n.add_signer("Alice")
    names = [f"R{i}" for i in range(k + 1)]
    for nm in names:
        n.add_recipient(nm)
    n.distribute("Alice", {nm: ChannelConfig(0.98) for nm in names})
    return n, names


class Coalition(unittest.TestCase):
    def test_model_monotone(self):
        self.assertAlmostEqual(forger_error(1), 1 / 3)
        self.assertLess(forger_error(6), forger_error(3))
        self.assertLess(forger_error(10), forger_error(6))

    def test_small_coalition_detected(self):
        n, names = coalition_net(3)
        v = n.verify(attacks.coalition_forgery(n, names[1:], "Alice", MSG), names[0])
        self.assertFalse(v.accepted)
        self.assertEqual(v.threat, Threat.FORGERY)

    def test_tuned_thresholds_stop_large_coalition(self):
        n, names = coalition_net(8, coalition_size=8)
        v = n.verify(attacks.coalition_forgery(n, names[1:], "Alice", MSG), names[0])
        self.assertFalse(v.accepted)
        # and honest signatures still pass with tuned thresholds
        n2, nm2 = coalition_net(2, coalition_size=8, seed=6)
        self.assertTrue(n2.verify(n2.signers["Alice"].sign(MSG, "x"), nm2[0]).accepted)

    def test_sizing_helpers(self):
        self.assertGreaterEqual(max_safe_coalition(1024, 0.02), max_safe_coalition(512, 0.02))
        L = min_length(0.02, 1)
        th = derive_thresholds(L, 0.02)
        self.assertLessEqual(th.forgery_exact, 1e-6)


class Repudiation(unittest.TestCase):
    def run_case(self, f, sym=True):
        n = QDSNetwork(L=512, n_slots=len(MSG), seed=11, symmetrize=sym)
        n.add_signer("Alice"); n.add_recipient("Bob"); n.add_recipient("Charlie")
        d = n.distribute("Alice", signer_corruption=attacks.dishonest_signer("Charlie", f))
        sig = n.signers["Alice"].sign(MSG, "r")
        return d, n.verify(sig, "Bob"), n.verify(sig, "Charlie", forwarded=True)

    def test_inconsistency_flagged_and_verdicts_agree(self):
        d, a, b = self.run_case(0.05)
        self.assertEqual(d["__session__"].threat, Threat.REPUDIATION)
        self.assertEqual(a.accepted, b.accepted)
        self.assertFalse(a.accepted)

    def test_honest_signer_consistent(self):
        d, a, b = self.run_case(0.0)
        self.assertTrue(d["__session__"].accepted)
        self.assertTrue(a.accepted and b.accepted)

    def test_symmetrization_preserves_honest_states(self):
        for sym in (False, True):
            _, a, b = self.run_case(0.0, sym)
            self.assertEqual(a.mismatches, 0)


class CircuitBackend(unittest.TestCase):
    def test_all_eigenstates_teleport(self):
        r = verify_teleportation(60)
        self.assertTrue(all(v == 1.0 for v in r["success"].values()))
        self.assertTrue(all(v > 0 for v in r["bell_outcomes"].values()))

    def test_correction_is_necessary(self):
        import numpy as np
        c = teleportation_circuit("X", 0)
        c.ops = [o for o in c.ops if o[2] is None]          # drop Pauli corrections
        rng = np.random.default_rng(0)
        rate = sum(c.simulate(rng)["out"] == 0 for _ in range(400)) / 400
        self.assertLess(rate, 0.9)

    def test_qasm(self):
        q = teleportation_circuit("Y", 1).to_qasm()
        self.assertIn("OPENQASM 2.0;", q)
        self.assertIn("if(m2==1) x q[2];", q)


@unittest.skipUnless(__import__("qdsguard.circuit").circuit.qiskit_available(), "qiskit not installed")
class QiskitBackend(unittest.TestCase):
    def test_all_states_on_qiskit(self):
        from qdsguard.circuit import run_on_qiskit
        r = run_on_qiskit(256)
        self.assertTrue(all(v == 1.0 for v in r["success"].values()), r)

    def test_qiskit_without_correction_fails(self):
        """Guards against a result-parsing bug that would always report 100%."""
        from qiskit import transpile
        from qiskit_aer import AerSimulator
        c = teleportation_circuit("X", 0)
        c.ops = [o for o in c.ops if o[2] is None]          # drop Pauli corrections
        qc = c.to_qiskit()
        sim = AerSimulator()
        counts = sim.run(transpile(qc, sim), shots=2000).result().get_counts()
        ok = sum(v for k, v in counts.items() if int(k.split()[0]) == 0) / 2000
        self.assertLess(ok, 0.8)


class ServiceLayer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.svc = QDSService(L=256, n_slots=64, seed=3)
        cls.svc.distribute()

    def test_text_roundtrip(self):
        self.assertEqual(bits_to_text(text_to_bits("Hé")), "Hé")
        self.assertEqual(text_to_bits("101"), (1, 0, 1))

    def test_sign_verify_and_attacks(self):
        s = self.svc
        sig = s.sign("OK")
        self.assertTrue(s.verify(sig["id"], s.names[0])["verdict"]["accepted"])
        expected = {"forgery": "FORGERY", "impersonation": "IMPERSONATION_OR_TAMPERING",
                    "replay": "REPLAY_ATTACK", "unauthorized": "UNAUTHORIZED_VERIFICATION"}
        for k, t in expected.items():
            self.assertEqual(s.attack(k, message="A")["verdict"]["threat"], t, k)
        json.dumps(s.status())

    def test_ledger_tamper(self):
        self.assertTrue(self.svc.ledger()["valid"])
        svc2 = QDSService(L=128, n_slots=16, seed=1)
        svc2.distribute()
        self.assertFalse(svc2.tamper_ledger(1)["valid"])


class HttpApi(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.httpd = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(QDSService(L=128, n_slots=32, seed=2)))
        cls.base = f"http://127.0.0.1:{cls.httpd.server_address[1]}"
        threading.Thread(target=cls.httpd.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()

    def call(self, path, body=None):
        req = urllib.request.Request(self.base + path, data=None if body is None else json.dumps(body).encode(),
                                     headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req) as r:
                return r.status, json.loads(r.read()) if "json" in r.headers["Content-Type"] else r.read()
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read())

    def test_flow(self):
        code, page = self.call("/")
        self.assertEqual(code, 200)
        self.assertIn(b"QDS-Guard", page)
        self.assertEqual(self.call("/api/sign", {"message": "x"})[0], 400)   # not distributed yet
        code, d = self.call("/api/distribute", {})
        self.assertEqual(code, 200)
        self.assertTrue(d["session"]["accepted"])
        code, g = self.call("/api/sign", {"message": "1011"})
        code, v = self.call("/api/verify", {"sig_id": g["id"], "verifier": "Bob"})
        self.assertTrue(v["verdict"]["accepted"])
        code, a = self.call("/api/attack", {"kind": "forgery", "message": "1"})
        self.assertEqual(a["verdict"]["threat"], "FORGERY")
        self.assertEqual(self.call("/api/analysis?e=0.02&k=2")[0], 200)
        self.assertEqual(self.call("/api/circuit?basis=Z&bit=1")[0], 200)
        self.assertTrue(self.call("/api/ledger")[1]["valid"])
        self.assertEqual(self.call("/../pyproject.toml")[0], 404)

    def test_malformed_request_does_not_crash_logging(self):
        """send_error logs with an HTTPStatus arg; the log hook must cope."""
        import socket
        host, port = self.httpd.server_address
        with socket.create_connection((host, port), timeout=5) as s:
            s.sendall(b"GARBAGE\r\n\r\n")
            self.assertIn(b"400", s.recv(1024))


class Cli(unittest.TestCase):
    def test_analyze_and_circuit(self):
        from qdsguard.cli import main
        buf = io.StringIO()
        with redirect_stdout(buf):
            main(["analyze", "--k", "2"])
            main(["circuit", "--qasm", "--basis", "Z", "--bit", "1"])
        out = buf.getvalue()
        self.assertIn("Minimum L", out)
        self.assertIn("OPENQASM", out)


if __name__ == "__main__":
    unittest.main(verbosity=2)
