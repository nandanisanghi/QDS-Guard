# QDS-Guard

**Quantum-inspired cyber threat detection for teleportation-based Quantum Digital Signatures. No AI, no machine learning.**

QDS-Guard simulates a complete teleportation-based Quantum Digital Signature (QDS) system and protects it with a detection engine.
The engine only uses quantum measurement statistics, exact binomial tests, Hoeffding bounds and deterministic protocol rules.
It ships as a Python package with a web dashboard, a REST API, a command-line tool, a gate-level circuit backend
(OpenQASM / Qiskit), an evaluation suite and a tamper-evident audit ledger.

| Detects | How |
|---|---|
| Signature **forgery** (single insider) | Mismatch rate ≈ 1/3 ≫ s<sub>v</sub>; the likelihood-ratio test labels it a forgery |
| **Coalition forgery** (colluding recipients) | Coalition-aware thresholds p<sub>f</sub>(k), plus a sizing tool for the required L |
| **Impersonation** / **message tampering** | Mismatch rate ≈ 1/2 (independent key) |
| **Replay** (identical or with a new nonce) | Ledger rules: seen digest, consumed one-time key slot, nonce reuse |
| **Unauthorized verification** | Registry rule: the party is not registered or holds no quantum public key |
| **Quantum channel manipulation** (intercept-resend on entanglement, classical-bit tampering) | Test-qubit QBER Hoeffding bound > 11% ⇒ session aborted |
| **Repudiation** (dishonest signer sends inconsistent states) | Cross-recipient two-proportion z-test, plus qubit symmetrisation |
| **Audit-log tampering** | SHA-256 hash chain verification |

---

## Quick start

```powershell
pip install numpy matplotlib          # only runtime dependencies
cd qds_guard
python -m qdsguard serve --open       # dashboard at http://127.0.0.1:8790
```

Or install it as a package (adds the `qdsguard` command):

```powershell
pip install .            # core
pip install ".[all]"     # + matplotlib plots + Qiskit backend (tested with qiskit 2.6.2, qiskit-aer 0.18.4)
qdsguard serve --open
```

Docker:

```powershell
docker build -t qdsguard .
docker run -p 8790:8790 qdsguard
```

### Command-line interface

| Command | What it does |
|---|---|
| `qdsguard serve [--port 8790] [--open] [--L 512] [--recipients 4] [--fidelity 0.98] [--coalition 1]` | Web dashboard + REST API (standard library only) |
| `qdsguard demo` | Scripted end-to-end run: honest signing, forwarding, all attacks, ledger check |
| `qdsguard evaluate [--quick] [--out results]` | Monte-Carlo evaluation → `REPORT.md`, `results.json`, plots |
| `qdsguard analyze [--e 0.02] [--k 1] [--L 512] [--json]` | Closed-form security analysis and parameter sizing |
| `qdsguard circuit [--basis X --bit 0] [--qasm] [--qiskit]` | Gate-level teleportation check, OpenQASM export, Qiskit run |
| `qdsguard selftest` | Run the test suite (30 tests; needs the source checkout, since tests are not shipped in the package) |

(`python -m qdsguard …` works the same without installing.)

### Dashboard

| Tab | Contents |
|---|---|
| **Operations** | Session setup, quantum key distribution (with optional adversary), sign & verify, attack lab (7 attacks plus a full suite), mismatch-rate chart against the thresholds, live detection feed |
| **Security analysis** | Forgery and honest-rejection probability vs L (exact and Hoeffding), coalition resistance, minimum safe L, maximum safe coalition |
| **Audit ledger** | Hash-chained blocks with per-block integrity, a *Tamper* demo button and JSON export |
| **Quantum circuit** | Rendered teleportation circuit for each of the 6 Pauli eigenstates, gate-level verification, OpenQASM 2.0 |
| **How it works** | Protocol and detection walkthrough |

### REST API

| Method & path | Body / query | Purpose |
|---|---|---|
| `GET /api/status` | | Session state, thresholds, events, ledger health |
| `POST /api/reset` | `{L, n_slots, recipients, fidelity, coalition_size, symmetrize, seed}` | New session |
| `POST /api/distribute` | `{attack?: intercept\|classical\|dishonest, target?, strength?}` | Teleport public keys and test the channel |
| `POST /api/sign` | `{message}` | Alice signs (text or raw bits; 1 one-time key slot per bit) |
| `POST /api/verify` | `{sig_id, verifier, forwarded?}` | Verify at a recipient |
| `POST /api/attack` | `{kind, target?, size?, message?}` | `forgery`, `coalition`, `impersonation`, `tamper`, `replay`, `replay_nonce`, `unauthorized` |
| `GET /api/ledger` · `GET /api/ledger/export` · `POST /api/ledger/tamper` | | Audit ledger |
| `GET /api/analysis?e=&k=&L=` | | Security analysis |
| `GET /api/circuit?basis=&bit=` | | Circuit, OpenQASM, verification |

The server binds to `127.0.0.1` by default. It is a simulation and demo tool, so don't expose it publicly without a reverse proxy and authentication.

---

## Architecture

```
            ┌──────────── qdsguard serve ────────────┐    qdsguard demo / evaluate / analyze / circuit
 Browser ──►│ server.py  (stdlib HTTP, REST + static) │              │
            └──────────────────┬──────────────────────┘              │
                               ▼                                     ▼
                      service.py  (session engine) ◄──────────── cli.py / evaluation.py
                               │
        ┌──────────────┬───────┴────────┬─────────────────┬──────────────────┐
        ▼              ▼                ▼                 ▼                  ▼
   protocol.py     detector.py      attacks.py        ledger.py          circuit.py
   QDS network     thresholds,      7 signature +     SHA-256 hash       gate-level circuit,
   keygen, tele-   binomial/LLR,    3 distribution    chain, replay      OpenQASM 2.0,
   portation dist, consistency     attacks           registries         optional Qiskit
   channel test,   test, coalition  (strategies.py:
   symmetrisation, sizing           coalition forger)
   verification
        │
        ▼
   quantum.py  - Pauli eigenstates, Werner Bell pairs, batched density-matrix
                 teleportation, Pauli correction, projective measurement
```

| Module | Responsibility |
|---|---|
| [quantum.py](qdsguard/quantum.py) | Pauli operators, the 6 eigenstates, Bell states and Werner noise, vectorised density-matrix teleportation, intercept-resend channel, projective measurement |
| [circuit.py](qdsguard/circuit.py) | The same teleportation step as an explicit gate circuit: built-in statevector simulator, OpenQASM 2.0 export, optional Qiskit execution |
| [protocol.py](qdsguard/protocol.py) | `QDSNetwork`: key generation, teleportation-based distribution, per-link channel test, cross-recipient consistency, session-wide thresholds, symmetrisation, signing, the verification pipeline, forwarding |
| [detector.py](qdsguard/detector.py) | Threat taxonomy, exact binomial tails, Hoeffding bounds, `derive_thresholds`, likelihood-ratio attribution, consistency z-test, `min_length`, `max_safe_coalition` |
| [strategies.py](qdsguard/strategies.py) | The coalition forging strategy, shared by the attack simulator and the threshold model |
| [attacks.py](qdsguard/attacks.py) | Attack simulators |
| [ledger.py](qdsguard/ledger.py) | Hash-chained audit ledger and replay registries |
| [service.py](qdsguard/service.py) · [server.py](qdsguard/server.py) · [cli.py](qdsguard/cli.py) | Application engine, REST API and dashboard host, command-line interface |
| [web/](qdsguard/web/index.html) | Dashboard (vanilla HTML/CSS/JS, light and dark themes, no external assets) |
| [evaluation.py](qdsguard/evaluation.py) | Monte-Carlo evaluation, report and plots |
| [tests/](tests/test_product.py) | 30 tests: physics, every threat, coalition, repudiation, circuit, Qiskit, service, HTTP API, CLI |

## Protocol and detection pipeline

1. **Key generation.** For each one-time slot (one per message bit) and each bit value v, Alice draws L₀ random pairs (basis ∈ {X,Y,Z}, bit). The public key is the matching Pauli eigenstates.
2. **Teleportation-based distribution.** Each public-key qubit is teleported to every registered recipient over a Bell pair ρ = F|Φ⁺⟩⟨Φ⁺| + (1−F)/3(I − |Φ⁺⟩⟨Φ⁺|). The receiver applies Z<sup>m1</sup>X<sup>m2</sup>.
3. **Channel test.** A public random 20% of positions is opened per link. If the Hoeffding upper bound on the QBER is above 11%, the link is flagged (**channel manipulation** above 15% observed, **degradation** below that) and the **whole session aborts**.
4. **Consistency test.** A pairwise two-proportion z-test on the recipients' QBERs (z > 5) flags a **signer inconsistency** (repudiation set-up). The whole session aborts, so verdicts can never diverge.
5. **Symmetrisation.** Recipients secretly permute their copies of each qubit among themselves. Whatever inconsistency the signer injects is then shared equally.
6. **Session-wide thresholds.** e = the maximum QBER upper bound over all links. Then s<sub>a</sub> = e + (p<sub>f</sub> − e)/3 and s<sub>v</sub> = e + 2(p<sub>f</sub> − e)/3, where p<sub>f</sub> = p<sub>f</sub>(k)(1−e) + (1−p<sub>f</sub>(k))e for a coalition of size k. Every recipient uses the same thresholds, which is what makes signatures transferable.
7. **Verification.** Authorisation rule → replay rules → projective measurement of each stored qubit in the claimed basis → per-bit mismatch rate ≤ s<sub>a</sub> (s<sub>v</sub> if forwarded). If rejected, a binomial likelihood-ratio test on the rejected bits picks forgery, impersonation/tampering or channel degradation.
8. **Ledger.** Every distribution, session check, symmetrisation and verification is appended to the SHA-256 hash chain.

### Security model in numbers (e = 2%)

| Quantity | Value |
|---|---|
| Single-forger mismatch p<sub>f</sub> | 1/3 (wrong basis w.p. 2/3, then a 50% error) |
| Honest mismatch | e (exactly 0 on a perfect channel, so acceptance is **deterministic**) |
| L = 512: s<sub>a</sub> / s<sub>v</sub> | 12.7% / 23.3% |
| L = 512: P(forgery) per bit | 7.6 × 10⁻⁸ exact (Hoeffding ≤ 8.7 × 10⁻⁶) |
| L = 512: P(honest rejected) | 1.1 × 10⁻³¹ |
| Minimum L for 10⁻⁶ (k = 1) | 419 |
| Coalition model p<sub>f</sub>(k) | 1/3 for k ≤ 3, 0.25 (k=4), 0.21 (k=5–6), 0.11 (k=8) |
| Max safe coalition | 3 at L = 512, 6 at L = 1024, 9 at L = 2048 |
| Verification cost | O(L) per bit, ≈ 3 ms for an 8-bit message at L = 512 |

The coalition result is a property of QDS in general, not a bug: more pooled copies give more information about the
private key. QDS-Guard makes the trade-off explicit. Choose `coalition_size`, and `qdsguard analyze --k K` gives the L that
keeps forgery below 10⁻⁶.

## Evaluation

`qdsguard evaluate` writes [results/REPORT.md](results/REPORT.md) with six studies:

1. **Attack simulation.** 10 scenarios × 40 trials: acceptance and correct-classification rates, mismatch rates, timing.
2. **Forgery probability vs L.** Exact, Hoeffding and direct quantum simulation (they agree).
3. **Noise robustness.** Bell fidelity from 1.0 to 0.88: honest acceptance, detection, abort rate.
4. **Performance.** Verification and distribution cost vs L.
5. **Coalition forgery.** Model vs simulation, detection with default and coalition-tuned thresholds.
6. **Repudiation.** Signer corruption from 0 to 40%, with and without symmetrisation.

See the report for the latest measured numbers and plots (`forgery_vs_L.png`, `noise_sweep.png`, `performance.png`,
`mismatch_rates.png`, `coalition.png`).

---

## Delivery Table (Expected Deliverables)

| # | Deliverable | Description | Objective | Where | Status |
|---|---|---|---|---|---|
| D1 | Threat model & taxonomy | 8 threat classes, each with its measurable signature | Obj 1, 2 | `detector.Threat`, this README | ✅ |
| D2 | Quantum simulation engine | Pauli eigenstates, Werner Bell pairs, batched density-matrix teleportation, Pauli correction, projective measurement | Obj 1, 3 | `quantum.py` | ✅ |
| D3 | Gate-level circuit backend | Teleportation circuit, built-in statevector simulator, OpenQASM 2.0, optional Qiskit | Obj 1, 3 | `circuit.py`, dashboard *Quantum circuit* tab | ✅ |
| D4 | Teleportation-based QDS protocol | Keygen, quantum public-key distribution, channel test, symmetrisation, one-time signing, verification, transferability | Obj 1, 4 | `protocol.py` | ✅ |
| D5 | Non-AI threat-detection engine | Hoeffding QBER test, consistency z-test, s<sub>a</sub>/s<sub>v</sub> thresholds, binomial LLR attribution, authorisation and replay rules | Obj 2, 3 | `detector.py`, `QDSNetwork.verify` | ✅ |
| D6 | Attack simulation suite | Forgery, coalition forgery, impersonation, tampering, replay ×2, unauthorized verification, intercept-resend, classical tampering, dishonest signer | Obj 2, 5 | `attacks.py`, `strategies.py`, dashboard *Attack lab* | ✅ |
| D7 | Tamper-evident audit ledger | SHA-256 hash chain, replay registries, integrity check, export | Obj 2, 4 | `ledger.py`, *Audit ledger* tab | ✅ |
| D8 | Mathematical model & security analysis | Mismatch distributions, threshold derivation, exact and Hoeffding bounds, coalition model, parameter sizing | Obj 4, 5 | this README, `detector.py`, `qdsguard analyze` | ✅ |
| D9 | Evaluation & performance report | 6 studies, plots, JSON | Obj 5 | `qdsguard evaluate` → `results/` | ✅ |
| D10 | Web dashboard | Interactive operations, analysis, ledger, circuit views; light and dark | Product | `qdsguard serve` | ✅ |
| D11 | REST API & CLI | 11 endpoints, 6 commands | Product | `server.py`, `cli.py` | ✅ |
| D12 | Packaging & deployment | `pyproject.toml` (console script, extras), `requirements.txt`, Dockerfile, MIT license | Product | repo root | ✅ |
| D13 | Test suite | 30 automated tests (Qiskit tests skip when Qiskit is absent) | All | `tests/` | ✅ |
| D14 | Documentation | Architecture, maths, usage, API, results, deliverables | All | `README.md` | ✅ |

## Limitations

* The quantum layer is a faithful **simulation** (density matrices and gate-level circuits), not hardware. The OpenQASM export and Qiskit runner are the bridge to real devices.
* Symmetrisation is modelled as ideal swaps between recipients over authenticated quantum channels.
* The coalition forger is a strong, explicit strategy (basis elimination plus majority vote), not a proven optimum over all collective measurements. Thresholds are tuned to it.
* Each one-time key slot signs a single bit, so long messages need many slots (as in all Lamport-style QDS schemes). Real deployments would sign a hash of the message.

MIT licensed.
