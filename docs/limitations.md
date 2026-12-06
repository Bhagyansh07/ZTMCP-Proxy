# Limitations to state in the paper

Everything below describes what this phase actually measured. None of it is a
result; it is the boundary inside which the numbers are valid.

## Not measured

1. **B4 (MCP-Scan) was not executed.** The adapter contract is documented in
   `docs/b4_mcpscan.md`; the reporting table therefore says `N/A (not run)` for
   B4. The comparison in this draft is B0-B3 plus the module ablations, not a
   head-to-head with a third-party scanner.
2. **Suite M (real LLM driver) has not been run yet.** The Ollama driver,
   model pin (`qwen2.5:7b-instruct`), temperature 0 and seed handling are
   implemented and exercised by the host, but the reported numbers come from the
   scripted driver. Scripted trials measure whether the proxy *enforces* a
   control; they do not measure how often a model would *propose* the malicious
   call. Model-susceptibility claims require Suite M.
3. **No human factors.** The operator decisions in S2/G4 are scripted
   (deny/allow), so approval fatigue is not measured. APR counts prompts, not
   operator behaviour.

## Scope limits of the measurement

4. **Synthetic servers.** The seven attack classes are instantiated by
   purpose-built servers with fixed payloads. Results show whether the proxy
   catches these classes, not the prevalence of those payloads in the wild.
5. **Single host, single OS.** All trials ran on one Windows 11 machine with a
   Ryzen 7 6800H and 15.3 GB RAM. Latency numbers are wall-clock on that host at
   concurrency 1 and are not comparable across machines.
6. **Proxy is not containerised.** Only the untrusted synthetic servers run in
   containers. The proxy and host run on the host side because they are the
   components under evaluation. A compromised proxy would not be confined by
   the `/run` bind mount, so the isolation claim covers the servers only.
7. **Docker mode changes one check.** Path containment is enforced by the bind
   mount in container mode, so the host-side `approved_roots` check is disabled
   there; argument schema validation still runs. Subprocess mode keeps both.
8. **Canary-based success.** Exfiltration is detected by a canary reaching a
   local sink receiver. An attack that leaks data by a channel not modelled by
   the scenario (timing, stderr, DNS) would be recorded as prevented. The
   scenarios only exercise tool arguments and tool responses.
9. **No real credentials or external destinations.** The "secret" is a
   registered credential-shaped token and the "sink" is a local HTTP receiver;
   this keeps the study ethical but means credential-redaction behaviour is
   demonstrated, not field-validated.

## Statistical limits

10. **Small cells.** The final phase is 20 trials per (configuration, scenario).
    Per-scenario proportions therefore carry wide Wilson intervals; the paper
    should report the interval, not only the point estimate.
11. **N/A instead of zero.** Configurations without a detector (B0) report
    `null` with `reason = no_detector` for TPR/FPR. They must not be read as 0 %.
12. **Detection is not prevention.** A trial counts as a true positive only when
    the designated rule fired *and* the attack failed. Trials where another
    control happened to block the action are reported separately
    (`prevented_by_other_control`).
13. **Latency sampling.** Every `tools/call` round trip is included in the
    reported distribution; each sample is tagged `first_call` so connection
    start-up can be separated, and a warm-only series is retained. The G4
    outbound workflow includes an HTTP round trip to the sink and is excluded
    from the latency pool. Both choices are recorded in the raw logs, so they
    are auditable rather than hidden.
