"""Command-line interface.

    qdsguard serve      [--port 8790] [--open]     web dashboard + REST API
    qdsguard demo       [--L 512]                  scripted end-to-end run
    qdsguard evaluate   [--quick] [--out results]  full evaluation report
    qdsguard analyze    [--e 0.02] [--k 1] [--L 512]
    qdsguard circuit    [--basis X --bit 0] [--qasm] [--qiskit]
    qdsguard selftest                               run the test suite
"""
from __future__ import annotations

import argparse
import json
import sys

from . import __version__


def _fmt(x):
    return f"{x:.2e}" if isinstance(x, float) and 0 < x < 1e-3 else (
        f"{x:.4f}" if isinstance(x, float) else str(x))


def cmd_serve(a):
    from .server import serve
    serve(a.host, a.port, a.open, L=a.L, n_slots=a.slots, recipients=a.recipients,
          fidelity=a.fidelity, coalition_size=a.coalition, seed=a.seed)


def cmd_demo(a):
    from .service import QDSService
    svc = QDSService(L=a.L, seed=a.seed, fidelity=a.fidelity)
    print(f"QDS-Guard {__version__} demo  |  L={a.L}  F={a.fidelity}  recipients={svc.names}\n")
    d = svc.distribute()
    print(f"Key distribution: {d['teleported_qubits']:,} qubits teleported in {d['time_ms']/1000:.2f}s"
          f"  ->  {d['session']['threat']}  ({d['session']['reason']})")
    th = d["thresholds"]
    print(f"Thresholds: s_a={th['s_a']:.4f}  s_v={th['s_v']:.4f}  "
          f"P_forge/bit={th['forgery_exact']:.2e}\n")
    sig = svc.sign(a.message)
    rows = [svc.verify(sig["id"], svc.names[0]),
            svc.verify(sig["id"], svc.names[1], forwarded=True)]
    for k in svc.ATTACKS:
        rows.append(svc.attack(k))
    w = max(len(r["label"]) for r in rows)
    print(f"{'Event':{w}s}  {'Accepted':8s}  {'Mismatch':>8s}  Verdict")
    for r in rows:
        v = r["verdict"]
        rate = f"{v['rate']*100:7.2f}%" if v["total"] else "    rule"
        print(f"{r['label']:{w}s}  {str(v['accepted']):8s}  {rate}  {v['threat']}")
    for att in ("intercept", "classical", "dishonest"):
        s2 = QDSService(L=a.L, seed=a.seed, fidelity=a.fidelity)
        r = s2.distribute(att, s2.names[1], 0.05 if att == "dishonest" else None)
        print(f"{'Distribution under ' + att:{w}s}  {'-':8s}  {'':8s}  {r['session']['threat']}")
    led = svc.ledger()
    print(f"\nLedger: {len(led['blocks'])} blocks, integrity {'OK' if led['valid'] else 'BROKEN'}")


def cmd_evaluate(a):
    from .evaluation import main
    args = ["--L", str(a.L), "--out", a.out] + (["--quick"] if a.quick else [])
    main(args)


def cmd_analyze(a):
    from .service import analysis
    r = analysis(a.e, a.k, a.L)
    th = r["thresholds"]
    if a.json:
        print(json.dumps(r, indent=2))
        return
    print(f"Honest error e={a.e}  coalition k={a.k}  L={a.L}")
    print(f"  s_a = {th['s_a']:.4f}   s_v = {th['s_v']:.4f}   forger mismatch p_f = {th['p_forge']:.4f}")
    print(f"  P(forgery)        exact {_fmt(th['forgery_exact'])}   Hoeffding <= {_fmt(th['forgery_bound'])}")
    print(f"  P(honest reject)  exact {_fmt(th['honest_fail_exact'])}   Hoeffding <= {_fmt(th['honest_fail_bound'])}")
    print(f"  Minimum L for 1e-6: {r['min_L']}    Max safe coalition at this L: {r['max_safe_coalition']}")
    print("\n  k   p_f      required L")
    for c in r["coalition"]:
        print(f"  {c['k']:<3d} {c['p_forge']:.4f}   {c['min_L']}")


def cmd_circuit(a):
    from .circuit import qiskit_available, run_on_qiskit, teleportation_circuit, verify_teleportation
    if a.qasm:
        print(teleportation_circuit(a.basis.upper(), a.bit).to_qasm())
        return
    r = verify_teleportation(a.shots)
    print("Built-in gate-level simulator:")
    for k, v in r["success"].items():
        print(f"  {k}: teleported correctly in {v:.0%} of {a.shots} shots")
    print(f"  Bell outcomes (m1m2): {r['bell_outcomes']}")
    if a.qiskit:
        if not qiskit_available():
            print("\nQiskit is not installed:  pip install qiskit  (or pip install .[qiskit])")
            sys.exit(1)
        q = run_on_qiskit(a.shots)
        print(f"\nQiskit backend {q['backend']}:")
        for k, v in q["success"].items():
            print(f"  {k}: {v:.0%}")


def cmd_selftest(a):
    import unittest
    from pathlib import Path
    root = Path(__file__).resolve().parent.parent / "tests"
    if not root.exists():
        print("tests/ folder not found (selftest runs from a source checkout)")
        sys.exit(1)
    suite = unittest.defaultTestLoader.discover(str(root), top_level_dir=str(root.parent))
    r = unittest.TextTestRunner(verbosity=2).run(suite)
    sys.exit(0 if r.wasSuccessful() else 1)


def main(argv=None):
    p = argparse.ArgumentParser(prog="qdsguard", description="Quantum-inspired threat detection "
                                "for teleportation-based quantum digital signatures (no AI/ML).")
    p.add_argument("--version", action="version", version=f"qdsguard {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("serve", help="run the web dashboard and REST API")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=8790)
    s.add_argument("--open", action="store_true", help="open the browser")
    s.add_argument("--L", type=int, default=512)
    s.add_argument("--slots", type=int, default=96)
    s.add_argument("--recipients", type=int, default=4)
    s.add_argument("--fidelity", type=float, default=0.98)
    s.add_argument("--coalition", type=int, default=1)
    s.add_argument("--seed", type=int, default=None)
    s.set_defaults(fn=cmd_serve)

    s = sub.add_parser("demo", help="scripted end-to-end run in the terminal")
    s.add_argument("--L", type=int, default=512)
    s.add_argument("--fidelity", type=float, default=0.98)
    s.add_argument("--message", default="PAY 42")
    s.add_argument("--seed", type=int, default=7)
    s.set_defaults(fn=cmd_demo)

    s = sub.add_parser("evaluate", help="Monte-Carlo evaluation -> REPORT.md + plots")
    s.add_argument("--quick", action="store_true")
    s.add_argument("--L", type=int, default=512)
    s.add_argument("--out", default="results")
    s.set_defaults(fn=cmd_evaluate)

    s = sub.add_parser("analyze", help="closed-form security analysis")
    s.add_argument("--e", type=float, default=0.02, help="honest error rate")
    s.add_argument("--k", type=int, default=1, help="coalition size")
    s.add_argument("--L", type=int, default=512)
    s.add_argument("--json", action="store_true")
    s.set_defaults(fn=cmd_analyze)

    s = sub.add_parser("circuit", help="gate-level teleportation circuit / OpenQASM / Qiskit")
    s.add_argument("--basis", default="X", choices=list("XYZxyz"))
    s.add_argument("--bit", type=int, default=0, choices=[0, 1])
    s.add_argument("--shots", type=int, default=200)
    s.add_argument("--qasm", action="store_true", help="print OpenQASM 2.0 and exit")
    s.add_argument("--qiskit", action="store_true", help="also run on Qiskit if installed")
    s.set_defaults(fn=cmd_circuit)

    s = sub.add_parser("selftest", help="run the test suite")
    s.set_defaults(fn=cmd_selftest)

    a = p.parse_args(argv)
    a.fn(a)


if __name__ == "__main__":
    main()
