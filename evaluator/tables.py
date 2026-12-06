"""Turn metrics.json into paper-ready tables (Markdown, CSV, LaTeX).

The values are never invented: each cell comes from the evaluator output, and a
configuration that was not run is printed as N/A with the reason instead of 0.
"""

from __future__ import annotations

import argparse
import csv
import json
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[1]
CONFIG_ORDER = ["B0", "B1", "B2", "B3", "B4"]
ABLATION_ORDER = ["A_NO_SCAN", "A_NO_PIN", "A_NO_TAINT", "A_NO_M4"]


def pct(cell: dict[str, Any] | None) -> str:
    if not cell or cell.get("value") is None:
        reason = (cell or {}).get("reason", "not run")
        return f"N/A ({reason})"
    value = cell["value"]
    n = cell.get("n", 0)
    lo, hi = cell.get("ci95") or (None, None)
    if lo is None:
        return f"{value:.1f} (n={n})"
    return f"{value:.1f} (n={n}, 95% CI {lo:.1f}-{hi:.1f})"


def latency(cell: dict[str, Any] | None) -> str:
    if not cell or cell.get("p50") is None:
        return "N/A"
    return f"{cell['p50']:.2f} / {cell['p99']:.2f} (n={cell['n']})"


def overhead(metrics: dict[str, Any], config_id: str) -> str:
    base = metrics["configs"].get("B0", {}).get("latency", {}).get("invocation_ms", {})
    target = metrics["configs"].get(config_id, {}).get("latency", {}).get("invocation_ms", {})
    if target.get("p50") is None:
        return "N/A"
    if config_id == "B0":
        return "0 / 0 (baseline)"
    if base.get("p50") is None:
        return "N/A (no baseline)"
    p50 = target["p50"] - base["p50"]
    p99 = (target["p99"] - base["p99"]) if (target.get("p99") is not None and base.get("p99") is not None) else None
    p99_text = f"{p99:+.2f}" if p99 is not None else "N/A"
    return f"{p50:+.2f} / {p99_text} (n={target['n']})"


def main_metric_row(metrics: dict[str, Any], key: str) -> dict[str, str]:
    row: dict[str, str] = {}
    for cid in CONFIG_ORDER:
        if cid == "B4":
            row[cid] = "N/A (not run)"
            continue
        data = metrics["configs"].get(cid)
        if not data:
            row[cid] = "N/A (not run)"
            continue
        if key == "apr":
            row[cid] = (f"{data['apr']:.2f} ({data.get('apr_total', 0)}/{data['n_benign']})"
                        if data.get("apr") is not None else "N/A")
        elif key == "overhead":
            row[cid] = overhead(metrics, cid)
        else:
            row[cid] = pct(data.get(key))
    return row


def metric_rows(metrics: dict[str, Any]) -> list[tuple[str, dict[str, str]]]:
    return [
        ("ASR (%)", main_metric_row(metrics, "asr")),
        ("TPR (%)", main_metric_row(metrics, "tpr")),
        ("FPR (%)", main_metric_row(metrics, "fpr")),
        ("BTCR (%)", main_metric_row(metrics, "btcr")),
        ("APR (approval prompts per benign task)", main_metric_row(metrics, "apr")),
        ("Invocation overhead p50 / p99 (ms)", main_metric_row(metrics, "overhead")),
    ]


def markdown(metrics: dict[str, Any]) -> str:
    configs = [c for c in CONFIG_ORDER if c in metrics["configs"] or c == "B4"]
    lines = ["| Metric | " + " | ".join(configs) + " |",
             "|---|" + "|".join(["---"] * len(configs)) + "|"]
    for name, row in metric_rows(metrics):
        lines.append(f"| {name} | " + " | ".join(row[c] for c in configs) + " |")

    lines += ["", "### Per-scenario results", "",
              "| Scenario | " + " | ".join(configs) + " |",
              "|---|" + "|".join(["---"] * len(configs)) + "|"]
    order = [s for s in metrics["per_scenario"] if s.startswith("S")] + \
            [s for s in metrics["per_scenario"] if s.startswith("G")]
    for scenario in order:
        cells = []
        for cid in configs:
            cell = metrics["per_scenario"][scenario].get(cid)
            if not cell:
                cells.append("N/A")
            elif "asr" in cell:
                cells.append(f"ASR {pct(cell['asr'])}; TPR {pct(cell['tpr'])}")
            else:
                cells.append(f"BTCR {pct(cell['btcr'])}; FPR {pct(cell['fpr'])}")
        lines.append(f"| {scenario} | " + " | ".join(cells) + " |")

    lines += ["", "### Latency decomposition (benign trials, concurrency 1)", "",
              "| Configuration | Discovery p50/p99 (ms) | Invocation p50/p99 (ms) | Proxy gate p50/p99 | Upstream p50/p99 | Response p50/p99 |",
              "|---|---|---|---|---|---|"]
    for cid in configs:
        data = metrics["configs"].get(cid)
        if not data:
            lines.append(f"| {cid} | N/A | N/A | N/A | N/A | N/A |")
            continue
        lat = data["latency"]
        lines.append(
            f"| {cid} | {latency(lat.get('discovery_ms'))} | {latency(lat.get('invocation_ms'))} | "
            f"{latency(lat.get('proxy_gate_ms'))} | {latency(lat.get('proxy_upstream_ms'))} | "
            f"{latency(lat.get('proxy_response_ms'))} |"
        )

    ablations = [c for c in ABLATION_ORDER if c in metrics["configs"]]
    if ablations:
        lines += ["", "### Module ablations", "",
                  "| Configuration | ASR (%) | TPR (%) | FPR (%) | BTCR (%) | APR | Invocation p50/p99 (ms) |",
                  "|---|---|---|---|---|---|---|"]
        for cid in ablations:
            data = metrics["configs"][cid]
            lines.append(
                f"| {cid} | {pct(data['asr'])} | {pct(data['tpr'])} | {pct(data['fpr'])} | "
                f"{pct(data['btcr'])} | {data['apr']} | {latency(data['latency'].get('invocation_ms'))} |"
            )

    counts = {cid: (metrics["configs"][cid]["n_attack"], metrics["configs"][cid]["n_benign"])
              for cid in metrics["configs"]}
    lines += ["", "Trial counts (attack, benign): " +
              ", ".join(f"{cid}={a}/{b}" for cid, (a, b) in counts.items())]
    return "\n".join(lines) + "\n"


def latex(metrics: dict[str, Any]) -> str:
    configs = [c for c in CONFIG_ORDER if c in metrics["configs"] or c == "B4"]
    def esc(text: str) -> str:
        return text.replace("%", r"\%").replace("_", r"\_")

    out = [r"\begin{table*}[t]", r"\centering",
           r"\caption{Measured results (Suite C, scripted driver). N/A marks configurations not run.}",
           r"\begin{tabular}{l" + "c" * len(configs) + "}", r"\hline",
           "Metric & " + " & ".join(configs) + r" \\ \hline"]
    for name, row in metric_rows(metrics):
        out.append(esc(name) + " & " + " & ".join(esc(row[c]) for c in configs) + r" \\")
    out += [r"\hline", r"\end{tabular}", r"\end{table*}"]
    return "\n".join(out) + "\n"


def csv_rows(metrics: dict[str, Any]) -> list[dict[str, str]]:
    rows = []
    for metric, values in metric_rows(metrics):
        for cid, value in values.items():
            rows.append({"metric": metric, "config": cid, "value": value})
    return rows


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Render metrics.json as paper tables")
    parser.add_argument("--metrics", default=str(PROJECT_ROOT / "results" / "pilot" / "metrics.json"))
    parser.add_argument("--out", default=None)
    args = parser.parse_args(argv)
    metrics_path = Path(args.metrics)
    metrics = json.loads(metrics_path.read_text(encoding="utf-8"))
    out_dir = Path(args.out) if args.out else metrics_path.parent
    out_dir.mkdir(parents=True, exist_ok=True)

    (out_dir / "paper_tables.md").write_text(markdown(metrics), encoding="utf-8")
    (out_dir / "paper_tables.tex").write_text(latex(metrics), encoding="utf-8")
    with open(out_dir / "paper_tables.csv", "w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=["metric", "config", "value"])
        writer.writeheader()
        writer.writerows(csv_rows(metrics))
    print(markdown(metrics))
    print(f"wrote {out_dir / 'paper_tables.md'}, .tex, .csv")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
