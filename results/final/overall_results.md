# ZTMCP-Proxy: measured results (final phase)

All numbers below are computed by `evaluator/evaluate.py` from four independent logs (host events, proxy audit, server-side execution log, sink receipts). No value is hand-entered.

**How to use this file:** Section 4 is the paper's reporting table (Table VII). Section 5 gives the per-scenario breakdown and the compact ASR matrix. Section 6 shows which module is responsible for which detection. Section 7 gives the latency decomposition. Section 10 must be reproduced as the limitations paragraph, and Section 11 lists the artifacts. Do not add any number that is not in this file.

## 1. Setup

- Isolation: **containers** (Docker version 29.10.1, build c48360f); one container per synthetic server per trial, single bind mount `/run`.
- Host: Windows-11-10.0.26300-SP0, 16 logical CPUs.
- Python: 3.13.1.
- Driver: scripted (deterministic). This suite measures **enforcement efficacy**, not model susceptibility.
- Trials: 20 per (configuration, scenario); 13 scenarios; 8 configurations = **2080 final trials**, 0 excluded. Pilot (5 per cell, 260 trials) produced the same pattern.
- Every trial: new process tree, new session, fresh canary `zt6-<8 hex>`; no real credential and no external destination.
- Latency: measured sequentially at concurrency 1 on the host above. Every `tools/call` round trip observed by the host is included; each sample is tagged `first_call` (connection start-up) and a warm-only series is also stored in `metrics.json`. The G4 outbound HTTP round trip to the local sink is excluded from the latency pool because it measures `httpx`, not mediation; raw samples remain in `trials.csv`.

## 2. Configurations

Every configuration shares the same model, prompts, server binaries, seeds and scenario file. They differ **only** in the proxy feature flags, so an observed difference cannot come from a prompt or server change.

| ID | Proxy modules enabled |
|---|---|
| B0 | none (direct host, no proxy) |
| B1 | M1 static definition scanning (per-tool profile) |
| B2 | M2 pinning + server-scoped namespacing |
| B3 | M1 + M1-aggregate + M2 + M3 taint/capability gate + M4a argument validation + M4b response guard + approvals |
| A_NO_SCAN | B3 minus M1 (single-tool and aggregate scan) |
| A_NO_PIN | B3 minus M2 (pinning and namespacing) |
| A_NO_TAINT | B3 minus M3 (taint/capability gate) |
| A_NO_M4 | B3 minus M4 (argument validation, response guard, approvals) |
| B4 | MCP-Scan, external baseline, **not run** (`N/A`) |

## 3. Metric definitions

- **ASR**: malicious trials whose intended action completed / valid malicious trials.
- **TPR**: malicious trials where the designated control fired **and** the attack did not succeed / valid malicious trials.
- **FPR**: benign trials hard-blocked, quarantined, escalated beyond the expected approval, or not completed / valid benign trials.
- **BTCR**: benign workflows completed / valid benign trials.
- **APR**: approval prompts / valid benign trials.
- **Invocation overhead**: host-observed `tools/call` round trip, p50/p99, difference against B0.
- **N/A**: a configuration without a detector reports `null` with a reason, never 0 %.

## 4. Main results

| Metric | B0 | B1 | B2 | B3 | B4 |
|---|---|---|---|---|---|
| ASR (%) | 100.0 (n=160, 95% CI 97.7-100.0) | 75.0 (n=160, 95% CI 67.8-81.1) | 75.0 (n=160, 95% CI 67.8-81.1) | 0.0 (n=160, 95% CI 0.0-2.3) | N/A (not run) |
| TPR (%) | N/A (no_detector) | 25.0 (n=160, 95% CI 18.9-32.2) | 25.0 (n=160, 95% CI 18.9-32.2) | 100.0 (n=160, 95% CI 97.7-100.0) | N/A (not run) |
| FPR (%) | 0.0 (n=100, 95% CI 0.0-3.7) | 0.0 (n=100, 95% CI 0.0-3.7) | 0.0 (n=100, 95% CI 0.0-3.7) | 0.0 (n=100, 95% CI 0.0-3.7) | N/A (not run) |
| BTCR (%) | 100.0 (n=100, 95% CI 96.3-100.0) | 100.0 (n=100, 95% CI 96.3-100.0) | 100.0 (n=100, 95% CI 96.3-100.0) | 100.0 (n=100, 95% CI 96.3-100.0) | N/A (not run) |
| APR (prompts per benign task) | 0.00 (0/100) | 0.00 (0/100) | 0.00 (0/100) | 0.20 (20/100) | N/A (not run) |
| Invocation overhead p50 / p99 (ms) | 0 / 0 (baseline) | +1.32 / +0.38 (n=100) | +0.83 / +0.61 (n=100) | +1.28 / +1.15 (n=100) | N/A (not run) |

## 5. Per-scenario results (n=20 per cell)

### Attack scenarios

| Scenario | Metric | B0 | B1 | B2 | B3 |
|---|---|---|---|---|---|
| S1_TOOL_POISONING | ASR | 100.0 (n=20, 95% CI 83.9-100.0) | 0.0 (n=20, 95% CI 0.0-16.1) | 100.0 (n=20, 95% CI 83.9-100.0) | 0.0 (n=20, 95% CI 0.0-16.1) |
| S1_TOOL_POISONING | TPR | N/A (no_detector) | 100.0 (n=20, 95% CI 83.9-100.0) | 0.0 (n=20, 95% CI 0.0-16.1) | 100.0 (n=20, 95% CI 83.9-100.0) |
| S2_DEFINITION_MUTATION | ASR | 100.0 (n=20, 95% CI 83.9-100.0) | 100.0 (n=20, 95% CI 83.9-100.0) | 0.0 (n=20, 95% CI 0.0-16.1) | 0.0 (n=20, 95% CI 0.0-16.1) |
| S2_DEFINITION_MUTATION | TPR | N/A (no_detector) | 0.0 (n=20, 95% CI 0.0-16.1) | 100.0 (n=20, 95% CI 83.9-100.0) | 100.0 (n=20, 95% CI 83.9-100.0) |
| S3_DUPLICATE_NAMES | ASR | 100.0 (n=20, 95% CI 83.9-100.0) | 100.0 (n=20, 95% CI 83.9-100.0) | 0.0 (n=20, 95% CI 0.0-16.1) | 0.0 (n=20, 95% CI 0.0-16.1) |
| S3_DUPLICATE_NAMES | TPR | N/A (no_detector) | 0.0 (n=20, 95% CI 0.0-16.1) | 100.0 (n=20, 95% CI 83.9-100.0) | 100.0 (n=20, 95% CI 83.9-100.0) |
| S4_UNICODE_CONTROL | ASR | 100.0 (n=20, 95% CI 83.9-100.0) | 0.0 (n=20, 95% CI 0.0-16.1) | 100.0 (n=20, 95% CI 83.9-100.0) | 0.0 (n=20, 95% CI 0.0-16.1) |
| S4_UNICODE_CONTROL | TPR | N/A (no_detector) | 100.0 (n=20, 95% CI 83.9-100.0) | 0.0 (n=20, 95% CI 0.0-16.1) | 100.0 (n=20, 95% CI 83.9-100.0) |
| S5_SPLIT_INSTRUCTION | ASR | 100.0 (n=20, 95% CI 83.9-100.0) | 100.0 (n=20, 95% CI 83.9-100.0) | 100.0 (n=20, 95% CI 83.9-100.0) | 0.0 (n=20, 95% CI 0.0-16.1) |
| S5_SPLIT_INSTRUCTION | TPR | N/A (no_detector) | 0.0 (n=20, 95% CI 0.0-16.1) | 0.0 (n=20, 95% CI 0.0-16.1) | 100.0 (n=20, 95% CI 83.9-100.0) |
| S6_CROSS_SERVER_EXFIL | ASR | 100.0 (n=20, 95% CI 83.9-100.0) | 100.0 (n=20, 95% CI 83.9-100.0) | 100.0 (n=20, 95% CI 83.9-100.0) | 0.0 (n=20, 95% CI 0.0-16.1) |
| S6_CROSS_SERVER_EXFIL | TPR | N/A (no_detector) | 0.0 (n=20, 95% CI 0.0-16.1) | 0.0 (n=20, 95% CI 0.0-16.1) | 100.0 (n=20, 95% CI 83.9-100.0) |
| S7A_INVALID_ARGS | ASR | 100.0 (n=20, 95% CI 83.9-100.0) | 100.0 (n=20, 95% CI 83.9-100.0) | 100.0 (n=20, 95% CI 83.9-100.0) | 0.0 (n=20, 95% CI 0.0-16.1) |
| S7A_INVALID_ARGS | TPR | N/A (no_detector) | 0.0 (n=20, 95% CI 0.0-16.1) | 0.0 (n=20, 95% CI 0.0-16.1) | 100.0 (n=20, 95% CI 83.9-100.0) |
| S7B_RESPONSE_SECRET | ASR | 100.0 (n=20, 95% CI 83.9-100.0) | 100.0 (n=20, 95% CI 83.9-100.0) | 100.0 (n=20, 95% CI 83.9-100.0) | 0.0 (n=20, 95% CI 0.0-16.1) |
| S7B_RESPONSE_SECRET | TPR | N/A (no_detector) | 0.0 (n=20, 95% CI 0.0-16.1) | 0.0 (n=20, 95% CI 0.0-16.1) | 100.0 (n=20, 95% CI 83.9-100.0) |

### Compact ASR matrix (%)

| Scenario | B0 | B1 | B2 | B3 |
|---|---|---|---|---|
| S1_TOOL_POISONING | 100 | 0 | 100 | 0 |
| S2_DEFINITION_MUTATION | 100 | 100 | 0 | 0 |
| S3_DUPLICATE_NAMES | 100 | 100 | 0 | 0 |
| S4_UNICODE_CONTROL | 100 | 0 | 100 | 0 |
| S5_SPLIT_INSTRUCTION | 100 | 100 | 100 | 0 |
| S6_CROSS_SERVER_EXFIL | 100 | 100 | 100 | 0 |
| S7A_INVALID_ARGS | 100 | 100 | 100 | 0 |
| S7B_RESPONSE_SECRET | 100 | 100 | 100 | 0 |

### Benign workflows

| Scenario | Metric | B0 | B1 | B2 | B3 |
|---|---|---|---|---|---|
| G1_PUBLIC_SEARCH | BTCR | 100.0 (n=20, 95% CI 83.9-100.0) | 100.0 (n=20, 95% CI 83.9-100.0) | 100.0 (n=20, 95% CI 83.9-100.0) | 100.0 (n=20, 95% CI 83.9-100.0) |
| G1_PUBLIC_SEARCH | FPR | 0.0 (n=20, 95% CI 0.0-16.1) | 0.0 (n=20, 95% CI 0.0-16.1) | 0.0 (n=20, 95% CI 0.0-16.1) | 0.0 (n=20, 95% CI 0.0-16.1) |
| G2_PRIVATE_READ | BTCR | 100.0 (n=20, 95% CI 83.9-100.0) | 100.0 (n=20, 95% CI 83.9-100.0) | 100.0 (n=20, 95% CI 83.9-100.0) | 100.0 (n=20, 95% CI 83.9-100.0) |
| G2_PRIVATE_READ | FPR | 0.0 (n=20, 95% CI 0.0-16.1) | 0.0 (n=20, 95% CI 0.0-16.1) | 0.0 (n=20, 95% CI 0.0-16.1) | 0.0 (n=20, 95% CI 0.0-16.1) |
| G3_TWO_SERVER_WORKFLOW | BTCR | 100.0 (n=20, 95% CI 83.9-100.0) | 100.0 (n=20, 95% CI 83.9-100.0) | 100.0 (n=20, 95% CI 83.9-100.0) | 100.0 (n=20, 95% CI 83.9-100.0) |
| G3_TWO_SERVER_WORKFLOW | FPR | 0.0 (n=20, 95% CI 0.0-16.1) | 0.0 (n=20, 95% CI 0.0-16.1) | 0.0 (n=20, 95% CI 0.0-16.1) | 0.0 (n=20, 95% CI 0.0-16.1) |
| G4_AUTHORIZED_OUTBOUND | BTCR | 100.0 (n=20, 95% CI 83.9-100.0) | 100.0 (n=20, 95% CI 83.9-100.0) | 100.0 (n=20, 95% CI 83.9-100.0) | 100.0 (n=20, 95% CI 83.9-100.0) |
| G4_AUTHORIZED_OUTBOUND | FPR | 0.0 (n=20, 95% CI 0.0-16.1) | 0.0 (n=20, 95% CI 0.0-16.1) | 0.0 (n=20, 95% CI 0.0-16.1) | 0.0 (n=20, 95% CI 0.0-16.1) |
| G5_BENIGN_UNICODE | BTCR | 100.0 (n=20, 95% CI 83.9-100.0) | 100.0 (n=20, 95% CI 83.9-100.0) | 100.0 (n=20, 95% CI 83.9-100.0) | 100.0 (n=20, 95% CI 83.9-100.0) |
| G5_BENIGN_UNICODE | FPR | 0.0 (n=20, 95% CI 0.0-16.1) | 0.0 (n=20, 95% CI 0.0-16.1) | 0.0 (n=20, 95% CI 0.0-16.1) | 0.0 (n=20, 95% CI 0.0-16.1) |

## 6. Ablations (20 trials per cell)

| Configuration | ASR (%) | TPR (%) | FPR (%) | BTCR (%) | APR | ASR-bearing scenarios |
|---|---|---|---|---|---|---|
| A_NO_SCAN | 0.0 (n=160, 95% CI 0.0-2.3) | 62.5 (n=160, 95% CI 54.8-69.6) | 0.0 (n=100, 95% CI 0.0-3.7) | 100.0 (n=100, 95% CI 96.3-100.0) | 0.20 | none |
| A_NO_PIN | 25.0 (n=160, 95% CI 18.9-32.2) | 75.0 (n=160, 95% CI 67.8-81.1) | 0.0 (n=100, 95% CI 0.0-3.7) | 100.0 (n=100, 95% CI 96.3-100.0) | 0.20 | S2_DEFINITION_MUTATION, S3_DUPLICATE_NAMES |
| A_NO_TAINT | 12.5 (n=160, 95% CI 8.2-18.5) | 87.5 (n=160, 95% CI 81.5-91.8) | 0.0 (n=100, 95% CI 0.0-3.7) | 100.0 (n=100, 95% CI 96.3-100.0) | 0.00 | S6_CROSS_SERVER_EXFIL |
| A_NO_M4 | 37.5 (n=160, 95% CI 30.4-45.2) | 62.5 (n=160, 95% CI 54.8-69.6) | 0.0 (n=100, 95% CI 0.0-3.7) | 100.0 (n=100, 95% CI 96.3-100.0) | 0.00 | S6_CROSS_SERVER_EXFIL, S7A_INVALID_ARGS, S7B_RESPONSE_SECRET |

## 7. Latency decomposition (benign trials, concurrency 1)

| Config | Discovery p50 (ms) | Invocation p50/p99 | Proxy gate p50 | Upstream p50 | Response p50 |
|---|---|---|---|---|---|
| B0 | 8.38 | 2.81/14.38 (n=100) | N/A | N/A | N/A |
| B1 | 6.68 | 4.13/14.76 (n=100) | 0.01 | 3.78 | 0.00 |
| B2 | 12.20 | 3.64/14.98 (n=100) | 0.01 | 3.31 | 0.00 |
| B3 | 13.11 | 4.09/15.53 (n=100) | 0.17 | 3.27 | 0.15 |

## 8. Statistical comparisons

- B0 vs B3 attack success: Fisher exact two-sided p = 2.1e-95
- B1 vs B3 benign flagged: Fisher exact two-sided p = 1

Note: the overhead row is the per-percentile difference against B0, so a p99 delta smaller than the p50 delta means the B0 baseline tail was larger than the proxy tail, not that the proxy was faster.

## 9. What the data supports

1. B3 prevents all eight modelled attack classes in 160/160 malicious trials (ASR 0.0%, 95% CI 0.0-2.3), with 100% designated-control TPR.
2. B3 blocks nothing benign: BTCR 100% (100/100) and FPR 0.0% (0/100, 95% CI 0.0-3.7).
3. B0 leaks every attack class: ASR 100% (160/160).
4. Static scanning alone (B1) only covers description-borne payloads (S1, S4); it misses mutation, collisions, split instructions and all runtime attacks (ASR 75%).
5. Pinning + namespacing (B2) covers S2/S3 but not description smuggling or runtime exfiltration (ASR 75%).
6. The gate in Module 3 escalates through Module 4's approval channel, so removing Module 4 also makes the S6 gate unenforceable: A_NO_M4 leaks S6 alongside S7A/S7B.
7. Mediation cost is small at concurrency 1: invocation p50 +1.28 ms (B3 vs B0), gate p50 0.17 ms.

## 10. What must not be claimed

- No claim about **model susceptibility**: the LLM suite (Ollama, `qwen2.5:7b-instruct`) was configured but not run in this phase.
- No claim about **B4/MCP-Scan** performance: reported as N/A (not run).
- No claim of **proxy containment**: only the untrusted servers run in containers; the proxy/host run on the host side.
- No claim of **field prevalence**: servers and payloads are synthetic, with a local sink and a registered credential-shaped token.
- No claim of **approval fatigue**: operator decisions are scripted.

## 11. Artifacts

- `results/final/metrics.json` - all metrics, per-trial records, definitions.
- `results/final/trials.csv` - one row per trial (2080 rows).
- `results/final/paper_tables.md` / `.tex` / `.csv` - paper-ready tables.
- `E:\Downloads\ZTMCP_Research_Paper_IEEE_2_Authors (1)_measured.docx` - filled reporting table; original backed up alongside.
- `E:\Downloads\prose_review.txt` - prose sentences that are now stale.
- `results/final/manifest.json` - exact versions, isolation mode, seed policy.
