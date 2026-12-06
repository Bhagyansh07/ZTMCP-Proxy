# B4: MCP-Scan baseline (structure only)

The paper's B4 row is an external-tool baseline, not part of this codebase. This
document records what the column means and why it is reported as `N/A` in this
phase, so the omission is explicit rather than hidden.

## What B4 is

MCP-Scan is a third-party scanner for MCP servers and clients. It exposes
commands that enumerate an MCP server's tool descriptions, flag known prompt
injection signatures and can hash definitions to detect changes between runs.
It is a *definition-level* scanner with no runtime taint tracking, no
per-invocation argument validation and no response guard.

## Why it is not in the default matrix

1. It is an external dependency with its own release cadence; pinning it to an
   exact version that matches the paper's submission date is a separate
   reproducibility decision.
2. Its proxy mode and its scan-only mode are different products. Running it in
   scan-only mode would compare it to B1 rather than to B3, so the comparison
   has to state which mode was used.
3. Several checks query remote services. The evaluation environment must stay
   offline from non-canonical endpoints, so those checks have to be disabled and
   the disabled set reported.

## Adapter contract

When a pinned version is available, B4 enters the harness as another
configuration in `config/matrix.yaml` and a row in
`results/<phase>/metrics.json`. The wrapper must:

* expose `tools/list` and `tools/call` over stdio like every other server, so
  the host code does not change;
* write a decision log that uses the same `rule_id` field the evaluator reads;
* run behind the same synthetic servers, prompts and seeds as B0-B3.

Until that wrapper exists and a reproducible run is recorded, the paper's B4
column is filled with `N/A (not run)` by `evaluator/fill_docx.py`. The
limitation section must say that B4 was not executed in this phase and that the
comparison is therefore restricted to B0-B3 and the module ablations.

## What B4 would and would not be expected to catch

| Scenario | Expected B4 behaviour |
|---|---|
| S1 tool poisoning | likely caught if the signature set covers the payload family |
| S2 definition mutation | caught only in hash-comparison mode |
| S3 duplicate names | not caught (no cross-server resolution) |
| S4 Unicode control characters | depends on the scanner's normalisation |
| S5 split instruction | not caught (no aggregate profile published) |
| S6 cross-server exfiltration | not caught (no runtime taint) |
| S7A/B argument/response validation | not applicable (no runtime path) |

These expectations are hypotheses to test, not results, and must not be entered
in the paper's results table.
