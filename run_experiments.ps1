# One-command pipeline: build image, run pilot + final, evaluate, render tables,
# and produce a *copy* of the paper with measured values.
#
#   powershell -ExecutionPolicy Bypass -File run_experiments.ps1
#
# The original DOCX is never modified; evaluator/fill_docx.py writes a backup
# and a separate *_measured.docx unless -InPlace is passed to it manually.

$ErrorActionPreference = "Stop"
$env:PYTHONUTF8 = "1"
$env:PYTHONIOENCODING = "utf-8"

Write-Host "== building synthetic server image =="
python runner/build_image.py
if ($LASTEXITCODE -ne 0) { throw "image build failed" }

Write-Host "== pilot: 5 trials per cell, containerised servers =="
python -m runner.run --phase pilot --runs 5 --isolation docker
if ($LASTEXITCODE -ne 0) { throw "pilot run failed" }

Write-Host "== final: 20 trials per cell + ablations, containerised servers =="
python -m runner.run --phase final --runs 20 --ablations --isolation docker
if ($LASTEXITCODE -ne 0) { throw "final run failed" }

Write-Host "== evaluating =="
python -m evaluator.evaluate --results results --phase pilot
if ($LASTEXITCODE -ne 0) { throw "pilot evaluation failed" }
python -m evaluator.evaluate --results results --phase final
if ($LASTEXITCODE -ne 0) { throw "final evaluation failed" }

Write-Host "== rendering tables =="
python -m evaluator.tables --metrics results/final/metrics.json

Write-Host "== filling the paper (copy) =="
python evaluator/fill_docx.py --metrics results/final/metrics.json

Write-Host "done. See results/final/paper_tables.md and the *_measured.docx."
