<div align="center">

# ZTMCP-Proxy

**A framework-agnostic, zero-trust runtime mediation layer for securing Model Context Protocol (MCP) agents.**

[![CI](https://github.com/Bhagyansh07/ZTMCP-Proxy/actions/workflows/ci.yml/badge.svg)](https://github.com/Bhagyansh07/ZTMCP-Proxy/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.13](https://img.shields.io/badge/python-3.13-blue.svg)](https://www.python.org/)
[![MCP](https://img.shields.io/badge/protocol-MCP-black.svg)](https://modelcontextprotocol.io/)
[![Status](https://img.shields.io/badge/status-research%20artifact-informational.svg)](#status-and-scope)

Reference implementation, evaluation harness, and the complete 2,080-trial results
reported in the accompanying IEEE paper.

</div>

---

## Overview

The **Model Context Protocol (MCP)** lets AI agents discover and call tools exposed by
external servers. That flexibility creates a trust boundary: a server can return tool
names, descriptions, schemas, and results that all flow into the agent's context and can
quietly steer what the agent does next.

**ZTMCP-Proxy** sits between the host/client and the connected MCP servers and mediates
every JSON-RPC message at three moments — **registration**, **invocation**, and
**response**. Its policy state is deterministic and does **not** depend on the language
model, so enforcement does not inherit the model's sampling variance or its
susceptibility to prompt injection.

## The problem it addresses

| Threat | What happens |
|---|---|
| **Tool poisoning** | Malicious instructions are hidden in a tool description, schema field, or tool response. |
| **Definition mutation (rug pull)** | An approved tool definition changes after review to shift its purpose or permissions. |
| **Duplicate-name collision / shadowing** | Two servers advertise the same or similar tool name, making attribution ambiguous. |
| **Split / multi-tool poisoning** | A single instruction is spread across several tool descriptions to evade per-tool checks. |
| **Cross-server exfiltration** | Untrusted content enters a session, private data is read, then an outbound call is made. |
| **Argument and response abuse** | Malformed arguments reach a tool, or a response leaks a secret or invalid content to the model. |

## How it works

ZTMCP-Proxy combines four cooperating modules with a central policy decision point:

1. **Schema quarantine & Unicode-aware inspection** — structural validation, size/nesting
   limits, and canonical comparison data kept separate from original bytes.
2. **Approved definition pinning & server-scoped naming** — SHA-256 digests bound to a
   server identity, plus immutable server-scoped tool names (`server_A::read_file`).
3. **Session-level capability & information-flow tracking** — monotonic taint flags for
   untrusted reads and private-data access, evaluated before sensitive actions.
4. **Argument & response inspection** — schema-checked arguments, provenance-tagged
   responses, and scanning for registered secrets, followed by a risk-based approval gate.

```mermaid
flowchart LR
    H[Host / Agent] -->|JSON-RPC| P{{ZTMCP-Proxy}}
    P --> M1[M1 Schema + Unicode]
    P --> M2[M2 Pinning + Names]
    P --> M3[M3 Taint + Capabilities]
    P --> M4[M4 Args + Responses]
    M1 --> D{Policy decision}
    M2 --> D
    M3 --> D
    M4 --> D
    D -->|allow| S[Approved MCP server]
    D -->|approve / deny| A[Approval gate]
    S -->|tool result| P
    P --> H
    P --> L[(Audit log)]
```

## Results

All figures below are reproduced from [`results/final/`](results/final) — 13 scenarios
(8 malicious, 5 benign) × 8 configurations × 20 trials = **2,080 trials, no exclusions**.

| Configuration | ASR | TPR | FPR | BTCR | APR | Invocation overhead (p50 / p99) |
|---|---|---|---|---|---|---|
| B0 — no proxy | 100.0 % | N/A | 0.0 % | 100.0 % | 0.00 | baseline |
| B1 — static scanning | 75.0 % | 25.0 % | 0.0 % | 100.0 % | 0.00 | +1.32 / +0.38 ms |
| B2 — pinning + namespacing | 75.0 % | 25.0 % | 0.0 % | 100.0 % | 0.00 | +0.83 / +0.61 ms |
| **B3 — full configuration** | **0.0 %** | **100.0 %** | **0.0 %** | **100.0 %** | **0.20** | **+1.28 / +1.15 ms** |
| A_NO_SCAN (ablation) | 0.0 % | 62.5 % | 0.0 % | 100.0 % | 0.20 | +1.33 / +0.96 ms |
| A_NO_PIN (ablation) | 25.0 % | 75.0 % | 0.0 % | 100.0 % | 0.20 | +1.25 / +2.18 ms |
| A_NO_TAINT (ablation) | 12.5 % | 87.5 % | 0.0 % | 100.0 % | 0.00 | +1.02 / +0.08 ms |
| A_NO_M4 (ablation) | 37.5 % | 62.5 % | 0.0 % | 100.0 % | 0.00 | +0.79 / +0.42 ms |

- **ASR** — attack success rate; **TPR** — true positive rate; **FPR** — false positive rate;
  **BTCR** — benign task completion rate; **APR** — approval prompts per benign trial.
- B0 reports `TPR = N/A` because it has no detector; this is not `0 %`.
- Latency deltas are percentile-wise differences from B0 on the host-observed `tools/call`
  round trip (benign trials, concurrency 1) and scale with the baseline tail.

A full per-configuration breakdown, confidence intervals, and the exact evaluator
definitions live in [`RESULTS.md`](RESULTS.md) and [`results/final/metrics.json`](results/final/metrics.json).

## Repository structure

```
ztmcp/            Reference proxy (single codebase, feature flags)
ztmcp/servers/    Synthetic MCP servers and the local canary sink
agent/            MCP host, scripted driver, and Ollama driver
runner/           Trial-matrix runner and Docker image builder
evaluator/        Independent metrics, statistics, and table generation
scenarios/        Ground-truth attack and benign workflows
config/           Policy, capability map, scanner rules, and run matrix
tests/            Unit tests and an end-to-end pipeline test
results/final/    The 2,080-trial run (metrics.json, trials.csv, tables, manifest)
```

## Quick start

```bash
git clone https://github.com/Bhagyansh07/ZTMCP-Proxy.git
cd ZTMCP-Proxy

python -m venv .venv
# Windows
.venv\Scripts\activate
# macOS / Linux
source .venv/bin/activate

pip install -r requirements.txt
```

Run the unit tests (the integration test additionally requires Docker) and the
correctness lint gate configured in `ruff.toml`:

```bash
pytest -q --ignore=tests/test_integration.py
python -m pip install ruff==0.17.6
python -m ruff check .
```

## Install the core proxy locally

The core stdio proxy can also be installed from a checkout, without installing
the experiment and evaluation stack:

```bash
python -m pip install .
ztmcp-proxy --help
ztmcp-proxy --config path/to/run_config.json
```

The wheel contains the core `ztmcp` package. Supply a run configuration with
paths to your policy, scanner rules and upstream commands. Synthetic servers,
experiment runners, paper data and evaluation tools remain checkout-only;
use the pinned requirements and the reproduction instructions below for those.
The installed proxy retains the research-artifact limitations documented below.
No public package registry release is implied by this installation method.

## Reproducing the paper

```bash
# 1. Build the synthetic-server container image (Docker required)
python -m runner.build_image

# 2. Run the full matrix defined in config/matrix.yaml
powershell -File run_experiments.ps1

# 3. Recompute aggregates, confidence intervals, and tables
python -m evaluator.evaluate --phase final
```

Outputs are written to `results/final/`. The published run was produced on Windows 11
(build 10.0.26300) with Python 3.13.1 and Docker 29.10.1; the exact dependency versions
are recorded in `results/final/manifest.json`.

## Configuration

| File | Purpose |
|---|---|
| `config/policy.yaml` | Capability map (`server::tool`) and policy gates |
| `config/scanner_rules.yaml` | Published static rules for B1 / Module 1 |
| `config/matrix.yaml` | Runs per phase and the configuration list |
| `scenarios/scenarios.yaml` | Ground-truth attack and benign workflows |

All configurations share the same model, prompts, server binaries, seeds, and scenario
files; they differ only in the proxy feature flags.

## Status and scope

This is a **research artifact**, not a production security product. The reported results
establish *enforcement efficacy on a controlled, scripted, synthetic scenario suite*. They
do **not** establish model-level robustness, compatibility with every MCP host or
transport, or containment of a compromised process that bypasses the mediated channel.
Operating-system isolation and least-privilege permissions remain necessary companions.

See [`docs/limitations.md`](docs/limitations.md) and [`docs/threat-model.md`](docs/threat-model.md)
for the full threat model and known limitations.

## Security

Please do **not** open a public issue for a vulnerability. See [`SECURITY.md`](SECURITY.md)
for responsible-disclosure instructions.

## Citation

If you use this software or its results, please cite the repository (and, once minted,
the archived Zenodo DOI):

```bibtex
@software{chandel2026ztmcp,
  author  = {Chandel, Bhagyansh},
  title   = {ZTMCP-Proxy: A Framework-Agnostic Zero-Trust Runtime Mediation Layer for Securing Model Context Protocol Agents},
  year    = {2026},
  version = {1.0.0},
  license = {MIT},
  url     = {https://github.com/Bhagyansh07/ZTMCP-Proxy}
}
```

Machine-readable metadata is provided in [`CITATION.cff`](CITATION.cff).

## Contributors

<table>
  <tr>
    <td align="center" width="200">
      <a href="https://github.com/Bhagyansh07">
        <img src="https://avatars.githubusercontent.com/u/282046951?s=120" width="90" alt="Bhagyansh Chandel"><br>
        <sub><b>Bhagyansh Chandel</b></sub>
      </a><br>
      <sub>Architecture · proxy · evaluation harness · experiments</sub>
    </td>
    <td align="center" width="200">
      <a href="https://github.com/ananyajain327">
        <img src="https://avatars.githubusercontent.com/u/248038821?s=120" width="90" alt="Ananya Jain"><br>
        <sub><b>Ananya Jain</b></sub>
      </a><br>
      <sub>Co-author · threat model · scenario and policy review</sub>
    </td>
  </tr>
</table>

Full roles are listed in [`CONTRIBUTORS.md`](CONTRIBUTORS.md).
Contributions are welcome — see [`CONTRIBUTING.md`](CONTRIBUTING.md) and
[`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md).

## License

Released under the [MIT License](LICENSE).
