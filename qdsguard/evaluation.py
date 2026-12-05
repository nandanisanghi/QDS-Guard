"""End-to-end evaluation: attack simulations, forgery-probability analysis,
coalition resistance, repudiation, noise robustness and performance.
Writes <out>/ (results.json, PNG plots, REPORT.md).

    qdsguard evaluate [--quick] [--L 512] [--out results]
"""
from __future__ import annotations

import argparse
import json
import time
from collections import Counter
from pathlib import Path

import numpy as np

from . import ChannelConfig, QDSNetwork, Threat
from . import attacks
from .detector import DetectorConfig, derive_thresholds, forger_error, min_length
from .quantum import eigenstates, measure, teleport

OUT = Path.cwd() / "results"
MSG = (1, 0, 1, 1, 0, 1, 0, 0)          # 8-bit message (8 one-time key slots)


def build(L, seed, channels=None, fidelity=1.0):
    n = QDSNetwork(L=L, n_slots=4 * len(MSG), seed=seed)
    n.add_signer("Alice")
    n.add_recipient("Bob")
    n.add_recipient("Charlie")
    n.add_recipient("Mallory", authorized=False)
    ch = {"Bob": ChannelConfig(fidelity), "Charlie": ChannelConfig(fidelity)}
    ch.update(channels or {})
    dist = n.distribute("Alice", ch)
    return n, dist


# ---------------------------------------------------------------- 1 -------
def scenario_trials(trials: int, L: int, fidelity: float = 0.98):
    """Monte-Carlo detection rates for every threat class."""
    names = ["Legitimate signature", "Legitimate (forwarded, s_v)", "Forgery (insider)",
             "Impersonation (outsider)", "Message tampering", "Replay (identical)",
             "Replay (new nonce)", "Unauthorized verification",
             "Channel: intercept-resend", "Channel: classical-bit tampering"]
    expected = [Threat.NONE, Threat.NONE, Threat.FORGERY, Threat.IMPERSONATION,
                Threat.IMPERSONATION, Threat.REPLAY, Threat.REPLAY, Threat.UNAUTHORIZED,
                Threat.CHANNEL, Threat.CHANNEL]
    stats = {k: {"accepted": 0, "labels": Counter(), "rates": [], "time_ms": []} for k in names}

    def rec(name, v, t):
        s = stats[name]
        s["accepted"] += v.accepted
        s["labels"][v.threat.value] += 1
        s["rates"].append(v.rate)
        s["time_ms"].append(t * 1e3)

    for t in range(trials):
        n, _ = build(L, 1000 + t, fidelity=fidelity)
        A = n.signers["Alice"]

        def timed(sig, who, fwd=False):
            t0 = time.perf_counter()
            v = n.verify(sig, who, fwd)
            return v, time.perf_counter() - t0

        sig = A.sign(MSG, f"nonce-{t}")
        v, dt = timed(sig, "Bob"); rec(names[0], v, dt)
        v, dt = timed(sig, "Charlie", True); rec(names[1], v, dt)
        v, dt = timed(attacks.replay_exact(sig), "Bob"); rec(names[5], v, dt)
        v, dt = timed(attacks.replay_new_nonce(sig), "Bob"); rec(names[6], v, dt)
        v, dt = timed(attacks.forgery(n, "Bob", "Alice", MSG), "Charlie"); rec(names[2], v, dt)
        v, dt = timed(attacks.impersonation(n, "Alice", MSG), "Bob"); rec(names[3], v, dt)
        sig2 = A.sign(MSG, f"nonce2-{t}")
        flipped = tuple(1 - b if i % 2 == 0 else b for i, b in enumerate(MSG))
        v, dt = timed(attacks.tamper(sig2, flipped), "Charlie"); rec(names[4], v, dt)
        v, dt = timed(sig2, "Mallory"); rec(names[7], v, dt)
        # channel attacks are detected in the distribution phase
        for name, ch in ((names[8], attacks.intercept_resend_channel()),
                         (names[9], attacks.classical_tamper_channel(0.5))):
            t0 = time.perf_counter()
            _, dist = build(L, 5000 + t, {"Bob": ch}, fidelity)
            rec(name, dist["Bob"], time.perf_counter() - t0)

    rows = []
    for name, exp in zip(names, expected):
        s = stats[name]
        correct = s["labels"][exp.value]
        rows.append({
            "scenario": name, "expected": exp.value,
            "acceptance_rate": s["accepted"] / trials,
            "correct_classification_rate": correct / trials,
            "labels": dict(s["labels"]),
            "mean_mismatch_rate": float(np.mean(s["rates"])),
            "mean_time_ms": float(np.mean(s["time_ms"])),
        })
    return rows


# ---------------------------------------------------------------- 2 -------
def forgery_vs_L(e=0.02, empirical_trials=5000, seed=0):
    """Exact binomial & Hoeffding forgery bounds vs L, plus a direct quantum
    simulation of the single-copy forger for small L."""
    rng = np.random.default_rng(seed)
    out = []
    for L in [8, 16, 24, 32, 48, 64, 96, 128, 192, 256, 384, 512, 768, 1024]:
        th = derive_thresholds(L, e)
        row = {"L": L, "s_a": th.s_a, "s_v": th.s_v, "forgery_exact": th.forgery_exact,
               "forgery_hoeffding": th.forgery_bound, "honest_fail_exact": th.honest_fail_exact,
               "honest_fail_hoeffding": th.honest_fail_bound, "forgery_empirical": None}
        if L <= 64:
            N = empirical_trials
            b = rng.integers(0, 3, (N, L)).ravel(); v = rng.integers(0, 2, (N, L)).ravel()
            fid = 1 - 1.5 * e                      # Werner F giving QBER ~ e
            st, _ = teleport(eigenstates(b, v), rng, fidelity=fid)       # verifier copy
            fst, _ = teleport(eigenstates(b, v), rng, fidelity=fid)      # forger copy
            gb = rng.integers(0, 3, N * L)
            gv = measure(fst, gb, rng)
            mism = (measure(st, gb, rng) != gv).reshape(N, L).sum(1)
            row["forgery_empirical"] = float((mism <= np.floor(th.s_v * L)).mean())
        out.append(row)
    return out


# ---------------------------------------------------------------- 3 -------
def noise_sweep(trials: int, L: int):
    rows = []
    for F in [1.0, 0.99, 0.98, 0.97, 0.96, 0.95, 0.94, 0.93, 0.92, 0.90, 0.88]:
        acc = forg = imp = aborted = 0
        qber = []
        for t in range(trials):
            n, dist = build(L, 20000 + t, fidelity=F)
            qber.append(dist["Bob"].rate)
            if not dist["__session__"].accepted:     # any link failing aborts the session
                aborted += 1
                continue
            acc += n.verify(n.signers["Alice"].sign(MSG, f"x{t}"), "Bob").accepted
            forg += not n.verify(attacks.forgery(n, "Charlie", "Alice", MSG), "Bob").accepted
            imp += not n.verify(attacks.impersonation(n, "Alice", MSG), "Bob").accepted
        ok = max(trials - aborted, 1)
        rows.append({"bell_fidelity": F, "mean_test_qber": float(np.mean(qber)),
                     "distribution_abort_rate": aborted / trials,
                     "honest_acceptance": acc / ok if trials - aborted else None,
                     "forgery_detection": forg / ok if trials - aborted else None,
                     "impersonation_detection": imp / ok if trials - aborted else None})
    return rows


# ---------------------------------------------------------------- 4 -------
def performance():
    rows = []
    for L in [64, 128, 256, 512, 1024, 2048]:
        n, _ = build(L, 77)
        sig = n.signers["Alice"].sign(MSG, "p")
        t0 = time.perf_counter(); n.verify(sig, "Bob"); tv = time.perf_counter() - t0
        t0 = time.perf_counter(); build(L, 78); td = time.perf_counter() - t0
        qubits = 2 * n.n_slots * n.L0 * 2
        rows.append({"L": L, "verify_ms_8bit_msg": tv * 1e3,
                     "verify_us_per_qubit": tv * 1e6 / (L * len(MSG)),
                     "distribution_ms": td * 1e3, "teleported_qubits": qubits})
    return rows


def plots(fv, ns, perf, sc):
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        return []
    files = []
    fig, ax = plt.subplots(figsize=(6.4, 4.2))
    L = [r["L"] for r in fv]
    ax.semilogy(L, [max(r["forgery_exact"], 1e-300) for r in fv], "o-", label="Exact binomial")
    ax.semilogy(L, [r["forgery_hoeffding"] for r in fv], "s--", label="Hoeffding bound")
    emp = [(r["L"], r["forgery_empirical"]) for r in fv if r["forgery_empirical"]]
    if emp:
        ax.semilogy(*zip(*emp), "^", ms=9, label="Quantum simulation")
    ax.set_xlabel("Signature length L (qubits per message bit)")
    ax.set_ylabel("Forgery success probability")
    ax.set_ylim(1e-30, 1.5); ax.grid(alpha=.3); ax.legend()
    ax.set_title("Forgery probability vs signature length (e = 2%)")
    fig.tight_layout(); f = OUT / "forgery_vs_L.png"; fig.savefig(f, dpi=140); files.append(f.name)

    fig, ax = plt.subplots(figsize=(6.4, 4.2))
    F = [r["bell_fidelity"] for r in ns]
    for k, lab in [("honest_acceptance", "Honest acceptance"),
                   ("forgery_detection", "Forgery detection"),
                   ("distribution_abort_rate", "Distribution abort (channel alarm)")]:
        ax.plot(F, [r[k] if r[k] is not None else np.nan for r in ns], "o-", label=lab)
    ax.invert_xaxis(); ax.set_xlabel("Bell-pair fidelity F"); ax.set_ylabel("Rate")
    ax.grid(alpha=.3); ax.legend(); ax.set_title("Robustness to entanglement noise")
    fig.tight_layout(); f = OUT / "noise_sweep.png"; fig.savefig(f, dpi=140); files.append(f.name)

    fig, ax = plt.subplots(figsize=(6.4, 4.2))
    ax.plot([r["L"] for r in perf], [r["verify_ms_8bit_msg"] for r in perf], "o-")
    ax.set_xlabel("L"); ax.set_ylabel("Verification time, 8-bit message (ms)")
    ax.grid(alpha=.3); ax.set_title("Verification cost is linear, O(L)")
    fig.tight_layout(); f = OUT / "performance.png"; fig.savefig(f, dpi=140); files.append(f.name)

    fig, ax = plt.subplots(figsize=(7.5, 4.2))
    names = [r["scenario"] for r in sc]
    rates = [r["mean_mismatch_rate"] for r in sc[:5]]
    ax.barh(names[:5][::-1], rates[::-1], color=["#c0392b", "#c0392b", "#e67e22", "#2e86c1", "#2e86c1"])
    ax.axvline(1 / 3, ls=":", c="k"); ax.axvline(0.5, ls=":", c="k")
    ax.set_xlabel("Mean measured mismatch rate (rejected bits for attacks)")
    ax.set_title("Measurement statistics separate legit / forged / random")
    fig.tight_layout(); f = OUT / "mismatch_rates.png"; fig.savefig(f, dpi=140); files.append(f.name)
    plt.close("all")
    return files


def coalition_experiment(trials: int, L: int = 512, e: float = 0.02):
    """Coalition forgery detection with single-forger thresholds (default)
    vs thresholds tuned for the coalition size, plus the analytic model."""
    rows = []
    for k in [1, 2, 3, 4, 5, 6, 8, 10]:
        det_default = det_tuned = 0
        rates = []
        for t in range(trials):
            for tuned in (False, True):
                n = QDSNetwork(L=L, n_slots=len(MSG), seed=30000 + 97 * k + t,
                               detector_cfg=DetectorConfig(L=L, coalition_size=k if tuned else 1))
                n.add_signer("Alice")
                names = [f"R{i}" for i in range(k + 1)]
                for nm in names:
                    n.add_recipient(nm)
                n.distribute("Alice", {nm: ChannelConfig(0.98) for nm in names})
                sig = (attacks.forgery(n, names[1], "Alice", MSG) if k == 1 else
                       attacks.coalition_forgery(n, names[1:], "Alice", MSG))
                v = n.verify(sig, names[0])
                if tuned:
                    det_tuned += not v.accepted
                else:
                    det_default += not v.accepted
                    rates.append(v.rate)
        th = derive_thresholds(L, e, k)
        rows.append({"k": k, "p_forge_model": forger_error(k),
                     "mean_mismatch_simulated": float(np.mean(rates)),
                     "detection_default_thresholds": det_default / trials,
                     "detection_tuned_thresholds": det_tuned / trials,
                     "tuned_s_a": th.s_a, "tuned_forgery_exact": th.forgery_exact,
                     "min_L_for_1e-6": min_length(e, k)})
    return rows


def repudiation_experiment(trials: int, L: int = 512):
    """Dishonest signer corrupts a fraction f of Charlie's copies. Success for
    her = Bob accepts directly while Charlie rejects the forwarded signature."""
    rows = []
    for f in [0.0, 0.01, 0.02, 0.05, 0.1, 0.2, 0.4]:
        for sym in (False, True):
            flagged = disagree = both_ok = 0
            for t in range(trials):
                n = QDSNetwork(L=L, n_slots=len(MSG), seed=40000 + t + int(f * 1000), symmetrize=sym)
                n.add_signer("Alice"); n.add_recipient("Bob"); n.add_recipient("Charlie")
                d = n.distribute("Alice", {"Bob": ChannelConfig(0.98), "Charlie": ChannelConfig(0.98)},
                                 attacks.dishonest_signer("Charlie", f))
                flagged += not d["__session__"].accepted
                sig = n.signers["Alice"].sign(MSG, f"r{t}")
                a = n.verify(sig, "Bob").accepted
                b = n.verify(sig, "Charlie", forwarded=True).accepted
                disagree += a and not b
                both_ok += a and b
            rows.append({"corruption": f, "symmetrize": sym, "session_flagged": flagged / trials,
                         "repudiation_success": disagree / trials, "both_accept": both_ok / trials})
    return rows


def plot_coalition(co, files):
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        return
    fig, ax = plt.subplots(figsize=(6.4, 4.2))
    k = [r["k"] for r in co]
    ax.plot(k, [r["p_forge_model"] for r in co], "o-", color="#257de0", label="Model p_f(k)")
    ax.plot(k, [r["mean_mismatch_simulated"] for r in co], "^", ms=9, color="#f47230",
            label="Simulated (quantum)")
    ax.axhline(derive_thresholds(512, 0.02).s_v, ls="--", c="#666", lw=1)
    ax.text(k[-1], derive_thresholds(512, 0.02).s_v + 0.008, "default s_v", ha="right", color="#666")
    ax.set_xlabel("Colluding recipients k"); ax.set_ylabel("Forger mismatch rate")
    ax.set_ylim(0, 0.4); ax.grid(alpha=.3); ax.legend()
    ax.set_title("Coalition forgery: pooled copies lower the mismatch rate")
    fig.tight_layout(); f = OUT / "coalition.png"; fig.savefig(f, dpi=140); files.append(f.name)
    plt.close("all")


def report(sc, fv, ns, perf, files, cfg, co=None, rep=None):
    def fmt(x):
        return "-" if x is None else (f"{x:.2e}" if isinstance(x, float) and (x < 1e-3 and x > 0) else
                                      (f"{x:.4f}" if isinstance(x, float) else str(x)))
    L = cfg["L"]
    th = derive_thresholds(L, 0.02)
    lines = [f"# QDS-Guard evaluation report", "",
             f"Config: L = {L} qubits/bit, 8-bit messages, {cfg['trials']} Monte-Carlo trials "
             f"per scenario, Bell fidelity {cfg['fidelity']} (scenario table).", "",
             "## 1. Attack simulation & detection", "",
             "| Scenario | Expected label | Accepted | Correctly classified | Mean mismatch rate | Mean time (ms) |",
             "|---|---|---|---|---|---|"]
    for r in sc:
        lines.append(f"| {r['scenario']} | {r['expected']} | {r['acceptance_rate']:.0%} | "
                     f"{r['correct_classification_rate']:.0%} | {r['mean_mismatch_rate']:.4f} | "
                     f"{r['mean_time_ms']:.2f} |")
    lines += ["", f"## 2. Forgery probability analysis (honest noise e = 2%)", "",
              f"For L = {L}: s_a = {th.s_a:.4f}, s_v = {th.s_v:.4f}, P_forge(exact) = "
              f"{th.forgery_exact:.2e}, P_forge(Hoeffding) <= {th.forgery_bound:.2e}, "
              f"P_honest_reject(exact) = {th.honest_fail_exact:.2e}.", "",
              "| L | s_a | s_v | P_forge exact | P_forge Hoeffding | P_forge simulated | P_honest_fail exact |",
              "|---|---|---|---|---|---|---|"]
    for r in fv:
        lines.append(f"| {r['L']} | {r['s_a']:.4f} | {r['s_v']:.4f} | {fmt(r['forgery_exact'])} | "
                     f"{fmt(r['forgery_hoeffding'])} | {fmt(r['forgery_empirical'])} | "
                     f"{fmt(r['honest_fail_exact'])} |")
    lines += ["", "## 3. Noise robustness", "",
              "| Bell fidelity | Test QBER | Abort rate | Honest acceptance | Forgery detection | Impersonation detection |",
              "|---|---|---|---|---|---|"]
    for r in ns:
        lines.append(f"| {r['bell_fidelity']} | {r['mean_test_qber']:.4f} | {r['distribution_abort_rate']:.0%} | "
                     f"{fmt(r['honest_acceptance'])} | {fmt(r['forgery_detection'])} | "
                     f"{fmt(r['impersonation_detection'])} |")
    lines += ["", "## 4. Performance", "",
              "| L | Verify 8-bit msg (ms) | us / qubit | Key distribution (ms) | Teleported qubits |",
              "|---|---|---|---|---|"]
    for r in perf:
        lines.append(f"| {r['L']} | {r['verify_ms_8bit_msg']:.2f} | {r['verify_us_per_qubit']:.3f} | "
                     f"{r['distribution_ms']:.0f} | {r['teleported_qubits']} |")
    if co:
        lines += ["", "## 5. Coalition forgery (colluding recipients pool their copies)", "",
                  "| k | Model p_f | Simulated mismatch | Detected (default thresholds) | "
                  "Detected (tuned for k) | Required L for 1e-6 |", "|---|---|---|---|---|---|"]
        for r in co:
            lines.append(f"| {r['k']} | {r['p_forge_model']:.4f} | {r['mean_mismatch_simulated']:.4f} | "
                         f"{r['detection_default_thresholds']:.0%} | {r['detection_tuned_thresholds']:.0%} | "
                         f"{r['min_L_for_1e-6']} |")
    if rep:
        lines += ["", "## 6. Repudiation (dishonest signer corrupts Charlie's copies)", "",
                  "| Corrupted fraction | Symmetrisation | Session flagged | Repudiation succeeded | Both accept |",
                  "|---|---|---|---|---|"]
        for r in rep:
            lines.append(f"| {r['corruption']} | {'on' if r['symmetrize'] else 'off'} | "
                         f"{r['session_flagged']:.0%} | {r['repudiation_success']:.0%} | {r['both_accept']:.0%} |")
    lines += ["", "## Plots", ""] + [f"![{f}]({f})" for f in files]
    (OUT / "REPORT.md").write_text("\n".join(lines), encoding="utf-8")


def main(argv=None):
    global OUT
    ap = argparse.ArgumentParser(prog="qdsguard evaluate")
    ap.add_argument("--quick", action="store_true", help="fewer Monte-Carlo trials")
    ap.add_argument("--L", type=int, default=512)
    ap.add_argument("--out", default="results", help="output folder")
    a = ap.parse_args(argv)
    OUT = Path(a.out).resolve()
    trials = 10 if a.quick else 40
    OUT.mkdir(parents=True, exist_ok=True)
    t0 = time.time()
    print("[1/6] attack simulations ..."); sc = scenario_trials(trials, a.L)
    print("[2/6] forgery probability analysis ..."); fv = forgery_vs_L()
    print("[3/6] noise sweep ..."); ns = noise_sweep(max(trials // 2, 5), a.L)
    print("[4/6] performance ..."); perf = performance()
    print("[5/6] coalition forgery ..."); co = coalition_experiment(max(trials // 4, 3), a.L)
    print("[6/6] repudiation ..."); rep = repudiation_experiment(max(trials // 4, 3), a.L)
    files = plots(fv, ns, perf, sc)
    plot_coalition(co, files)
    cfg = {"L": a.L, "trials": trials, "fidelity": 0.98}
    json.dump({"config": cfg, "scenarios": sc, "forgery_vs_L": fv, "noise_sweep": ns,
               "performance": perf, "coalition": co, "repudiation": rep},
              open(OUT / "results.json", "w"), indent=2, default=str)
    report(sc, fv, ns, perf, files, cfg, co, rep)
    print(f"\n{'Scenario':36s} {'accept':>7s} {'correct':>8s} {'mismatch':>9s}")
    for r in sc:
        print(f"{r['scenario']:36s} {r['acceptance_rate']:7.0%} "
              f"{r['correct_classification_rate']:8.0%} {r['mean_mismatch_rate']:9.4f}")
    print(f"\nDone in {time.time() - t0:.1f}s -> {OUT / 'REPORT.md'}")


if __name__ == "__main__":
    main()
