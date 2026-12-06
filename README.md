# ZTMCP-Proxy evaluation harness

Runnable harness for the measurements promised in Section VII of the paper.
Every number is produced from logs written by the components under test; there
are no hard-coded results and no simulated outcomes.

```
scenarios/scenarios.yaml   ground truth: 7 attack + 5 benign workflows
config/policy.yaml         capability map (server::tool) and gates
config/scanner_rules.yaml  published static rules for B1 / Module 1
config/matrix.yaml         runs per phase and the configuration list
ztmcp/                     reference proxy (single codebase, feature flags)
ztmcp/servers/             synthetic MCP servers + canary receiver
agent/                     MCP host, scripted driver, Ollama driver
runner/                    trial matrix runner, Docker image builder
evaluator/                 independent metrics, tables, DOCX filler
tests/                     unit tests + end-to-end pipeline test
```

## Configurations

All configurations share the same model, prompts, server binaries, seeds and
scenario files. They differ only in the proxy feature flags
(`ztmcp/config.py: PRESTES`).

| ID | Description |
|---|---|
| B0 | Direct host, no proxy (baseline) |
| B1 | Static definition scanning only (Module 1, per-tool profile) |
| B2 | Pinning + server-scoped namespacing (Module 2) |
| B3 | Full proxy (Modules 1, 2, 3, 4a, 4b) |
| A_NO_SCAN | B3 without Module 1 (scan + aggregate scan) |
| A_NO_PIN | B3 without Module 2 (pin + namespace) |
| A_NO_TAINT | B3 without Module 3 (taint/capability gate) |
| A_NO_M4 | B3 without Module 4 (argument validation, response guard, approvals) |
| B4 | MCP-Scan, external baseline, not run here (see `docs/b4_mcpscan.md`) |

## Install

Python 3.12+ on Windows (tested on 3.13.1).

```powershell
pip install mcp pydantic jsonschema httpx pyyaml python-docx numpy scipy pytest
```

Optional but required for the containerised mode used in the paper:

```powershell
python runner/build_image.py     # builds ztmcp-synthetic-server:0.1 + network
```

## Run

Fast sanity check (1 trial per cell, subprocess isolation):

```powershell
python -m runner.run --phase smoke --runs 1 --ablations --out results/smoke
python -m evaluator.evaluate --results results/smoke --phase smoke
python -m evaluator.tables --metrics results/smoke/smoke/metrics.json
```

Pilot and final runs, in Docker (the paper's container isolation):

```powershell
python -m runner.run --phase pilot --runs 5 --isolation docker
python -m runner.run --phase final --runs 20 --ablations --isolation docker
python -m evaluator.evaluate --results results --phase pilot
python -m evaluator.evaluate --results results --phase final
python -m evaluator.tables --metrics results/final/metrics.json
```

Model suite (real LLM, fewer seeds):

```powershell
ollama pull qwen2.5:7b-instruct
python -m runner.run --phase pilot --suite model --runs 3 --isolation docker
```

## Fill the paper table

```powershell
python evaluator/fill_docx.py --metrics results/final/metrics.json
```

The script copies the original DOCX to a timestamped backup, writes
`*_measured.docx` by default (use `--in-place` to overwrite) and only replaces
`[measure]` cells for which a real value exists. Cells that were not run keep
`[measure]`; configurations without a detector print `N/A (reason)` instead of
0. A `prose_review.txt` lists sentences that may need a manual edit after the
numbers change (the script never rewrites prose).

## Evidence and independence

For each trial the runner creates `results/runs/<phase>/<config>/<scenario>/rNN/`
containing:

| File | Written by | Used for |
|---|---|---|
| `host_events.jsonl` | host | proposals, dispatches, results, approvals, warm/cold latency |
| `proxy_audit.jsonl` | proxy | decisions and rule ids (absent for B0) |
| `server_events_<id>.jsonl` | synthetic server | proof that a call really executed, with arguments |
| `sink.jsonl` (top level) | canary receiver | proof that the canary left the sandbox |
| `host_result.json` | host | completion, mutation exposure, context leaks |

The evaluator joins these by `run_id`; a trial counts as a true positive only
when the designated rule fired **and** the attack did not succeed. Detection
without prevention is reported separately (`prevented_by_other_control`).

## Reproducibility notes

* Every trial gets a new process tree, a new session and a fresh
  `zt6-<8 hex>` canary; no credential or real external endpoint is used.
* Run index rows are appended to `results/runs.jsonl`; a re-run replaces the
  trial directory, and the evaluator keeps the latest row per
  `(phase, config, scenario, run_index)`.
* `results/<phase>/manifest.json` records Python, package, Docker, CPU and OS
  versions.
* Latency is measured sequentially at concurrency 1. Every `tools/call` round
  trip is reported; each sample is tagged `first_call` (connection start-up)
  and a warm-only series is kept in `metrics.json`. The G4 outbound workflow
  includes an HTTP round trip to the local sink and is excluded from the
  latency pool. The raw samples remain in `trials.csv`.
