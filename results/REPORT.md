# QDS-Guard evaluation report

Config: L = 512 qubits/bit, 8-bit messages, 40 Monte-Carlo trials per scenario, Bell fidelity 0.98 (scenario table).

## 1. Attack simulation & detection

| Scenario | Expected label | Accepted | Correctly classified | Mean mismatch rate | Mean time (ms) |
|---|---|---|---|---|---|
| Legitimate signature | NONE | 100% | 100% | 0.0127 | 4.05 |
| Legitimate (forwarded, s_v) | NONE | 100% | 100% | 0.0127 | 3.50 |
| Forgery (insider) | FORGERY | 0% | 100% | 0.3430 | 3.47 |
| Impersonation (outsider) | IMPERSONATION_OR_TAMPERING | 0% | 100% | 0.4975 | 3.44 |
| Message tampering | IMPERSONATION_OR_TAMPERING | 0% | 100% | 0.5032 | 3.28 |
| Replay (identical) | REPLAY_ATTACK | 0% | 100% | 0.0000 | 0.66 |
| Replay (new nonce) | REPLAY_ATTACK | 0% | 100% | 0.0000 | 0.56 |
| Unauthorized verification | UNAUTHORIZED_VERIFICATION | 0% | 100% | 0.0000 | 0.36 |
| Channel: intercept-resend | QUANTUM_CHANNEL_MANIPULATION | 0% | 100% | 0.3340 | 1595.35 |
| Channel: classical-bit tampering | QUANTUM_CHANNEL_MANIPULATION | 0% | 100% | 0.5005 | 1335.04 |

## 2. Forgery probability analysis (honest noise e = 2%)

For L = 512: s_a = 0.1267, s_v = 0.2333, P_forge(exact) = 7.61e-08, P_forge(Hoeffding) <= 8.71e-06, P_honest_reject(exact) = 1.13e-31.

| L | s_a | s_v | P_forge exact | P_forge Hoeffding | P_forge simulated | P_honest_fail exact |
|---|---|---|---|---|---|---|
| 8 | 0.1267 | 0.2333 | 0.1844 | 0.8336 | 0.1690 | 0.0103 |
| 16 | 0.1267 | 0.2333 | 0.1525 | 0.6948 | 0.1490 | 0.0037 |
| 24 | 0.1267 | 0.2333 | 0.1239 | 0.5792 | 0.1090 | 0.0012 |
| 32 | 0.1267 | 0.2333 | 0.1008 | 0.4828 | 0.0910 | 4.11e-04 |
| 48 | 0.1267 | 0.2333 | 0.0678 | 0.3355 | 0.0536 | 4.59e-05 |
| 64 | 0.1267 | 0.2333 | 0.0247 | 0.2331 | 0.0164 | 5.22e-06 |
| 96 | 0.1267 | 0.2333 | 0.0125 | 0.1125 | - | 7.02e-08 |
| 128 | 0.1267 | 0.2333 | 0.0036 | 0.0543 | - | 9.78e-10 |
| 192 | 0.1267 | 0.2333 | 5.58e-04 | 0.0127 | - | 2.01e-13 |
| 256 | 0.1267 | 0.2333 | 9.08e-05 | 0.0030 | - | 4.33e-17 |
| 384 | 0.1267 | 0.2333 | 2.57e-06 | 1.60e-04 | - | 2.15e-24 |
| 512 | 0.1267 | 0.2333 | 7.61e-08 | 8.71e-06 | - | 1.13e-31 |
| 768 | 0.1267 | 0.2333 | 7.19e-11 | 2.57e-08 | - | 4.66e-47 |
| 1024 | 0.1267 | 0.2333 | 4.19e-14 | 7.59e-11 | - | 1.47e-61 |

## 3. Noise robustness

| Bell fidelity | Test QBER | Abort rate | Honest acceptance | Forgery detection | Impersonation detection |
|---|---|---|---|---|---|
| 1.0 | 0.0000 | 0% | 1.0000 | 1.0000 | 1.0000 |
| 0.99 | 0.0062 | 0% | 1.0000 | 1.0000 | 1.0000 |
| 0.98 | 0.0129 | 0% | 1.0000 | 1.0000 | 1.0000 |
| 0.97 | 0.0197 | 0% | 1.0000 | 1.0000 | 1.0000 |
| 0.96 | 0.0260 | 0% | 1.0000 | 1.0000 | 1.0000 |
| 0.95 | 0.0322 | 0% | 1.0000 | 1.0000 | 1.0000 |
| 0.94 | 0.0388 | 0% | 1.0000 | 1.0000 | 1.0000 |
| 0.93 | 0.0453 | 0% | 1.0000 | 1.0000 | 1.0000 |
| 0.92 | 0.0520 | 0% | 1.0000 | 1.0000 | 1.0000 |
| 0.9 | 0.0657 | 0% | 1.0000 | 1.0000 | 1.0000 |
| 0.88 | 0.0788 | 40% | 1.0000 | 1.0000 | 1.0000 |

## 4. Performance

| L | Verify 8-bit msg (ms) | us / qubit | Key distribution (ms) | Teleported qubits |
|---|---|---|---|---|
| 64 | 1.17 | 2.293 | 153 | 10240 |
| 128 | 1.53 | 1.491 | 327 | 20480 |
| 256 | 1.96 | 0.957 | 538 | 40960 |
| 512 | 2.21 | 0.540 | 1103 | 81920 |
| 1024 | 5.39 | 0.658 | 2553 | 163840 |
| 2048 | 5.74 | 0.350 | 4770 | 327680 |

## 5. Coalition forgery (colluding recipients pool their copies)

| k | Model p_f | Simulated mismatch | Detected (default thresholds) | Detected (tuned for k) | Required L for 1e-6 |
|---|---|---|---|---|---|
| 1 | 0.3333 | 0.3462 | 100% | 100% | 419 |
| 2 | 0.3337 | 0.3436 | 100% | 100% | 425 |
| 3 | 0.3338 | 0.3425 | 100% | 100% | 425 |
| 4 | 0.2492 | 0.2644 | 100% | 100% | 637 |
| 5 | 0.2093 | 0.2259 | 100% | 100% | 802 |
| 6 | 0.2075 | 0.2258 | 100% | 100% | 814 |
| 8 | 0.1142 | 0.1482 | 50% | 100% | 1728 |
| 10 | 0.0785 | 0.1019 | 0% | 100% | 2866 |

## 6. Repudiation (dishonest signer corrupts Charlie's copies)

| Corrupted fraction | Symmetrisation | Session flagged | Repudiation succeeded | Both accept |
|---|---|---|---|---|
| 0.0 | off | 0% | 0% | 100% |
| 0.0 | on | 0% | 0% | 100% |
| 0.01 | off | 0% | 0% | 100% |
| 0.01 | on | 0% | 0% | 100% |
| 0.02 | off | 0% | 0% | 100% |
| 0.02 | on | 0% | 0% | 100% |
| 0.05 | off | 40% | 0% | 60% |
| 0.05 | on | 40% | 0% | 60% |
| 0.1 | off | 100% | 0% | 0% |
| 0.1 | on | 100% | 0% | 0% |
| 0.2 | off | 100% | 0% | 0% |
| 0.2 | on | 100% | 0% | 0% |
| 0.4 | off | 100% | 0% | 0% |
| 0.4 | on | 100% | 0% | 0% |

## Plots

![forgery_vs_L.png](forgery_vs_L.png)
![noise_sweep.png](noise_sweep.png)
![performance.png](performance.png)
![mismatch_rates.png](mismatch_rates.png)
![coalition.png](coalition.png)