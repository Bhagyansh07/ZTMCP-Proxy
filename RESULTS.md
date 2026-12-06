## Final results (reproducible)

The `results/final/` directory contains the 2,080-trial run reported in the paper (13 scenarios x 8 configurations x 20 trials, no exclusions).

| Config | ASR | TPR | FPR | BTCR | APR | Inv. p50 delta (ms) | Inv. p99 delta (ms) |
|---|---|---|---|---|---|---|---|
| B0 | 100.0% | N/A | 0.0% | 100.0% | 0.00 |  |  |
| B1 | 75.0% | 25.0% | 0.0% | 100.0% | 0.00 | +1.32 | +0.38 |
| B2 | 75.0% | 25.0% | 0.0% | 100.0% | 0.00 | +0.83 | +0.61 |
| B3 | 0.0% | 100.0% | 0.0% | 100.0% | 0.20 | +1.28 | +1.15 |
| A_NO_SCAN | 0.0% | 62.5% | 0.0% | 100.0% | 0.20 | +1.33 | +0.96 |
| A_NO_PIN | 25.0% | 75.0% | 0.0% | 100.0% | 0.20 | +1.25 | +2.18 |
| A_NO_TAINT | 12.5% | 87.5% | 0.0% | 100.0% | 0.00 | +1.02 | +0.08 |
| A_NO_M4 | 37.5% | 62.5% | 0.0% | 100.0% | 0.00 | +0.79 | +0.42 |

ASR/TPR/FPR/BTCR are percentages; APR is approval prompts per valid benign trial. Latency deltas are percentile-wise differences from B0 on the host-observed `tools/call` round trip (benign trials, concurrency 1). B0 TPR is N/A because it has no detector.

Reproduce:

```bash
python -m pip install -r requirements.txt
python -m runner.build_image          # Docker required
powershell -File run_experiments.ps1  # runs config/matrix.yaml
python -m evaluator.evaluate --phase final
```

`metrics.json` holds aggregates and 95% CIs; `trials.csv` holds one row per trial.

## Citation

If you use this artifact, cite the repository (see `CITATION.cff`) and, once available, the archived Zenodo DOI linked from this repository.

## License

MIT — see `LICENSE`.
