"""Fill the Section VII.E reporting table with measured values.

Safety rules:
  * the original .docx is copied to a timestamped backup before anything else;
  * by default a new file ``<name>_measured.docx`` is written, the original is
    not touched;
  * a ``[measure]`` cell is only replaced when the evaluator has a real value,
    so an interrupted run leaves the paper visibly incomplete rather than wrong;
  * configurations that were not run become ``N/A (not run)``, never 0;
  * prose sentences that are no longer true after measurements are listed in
    ``prose_review.txt`` instead of being rewritten silently.

Usage:
    python evaluator/fill_docx.py --metrics results/final/metrics.json
    python evaluator/fill_docx.py --metrics ... --in-place
"""

from __future__ import annotations

import argparse
import datetime as dt
import re
import shutil
import sys
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from evaluator.tables import metric_rows  # noqa: E402

DEFAULT_DOCX = Path(r"E:\Downloads\ZTMCP_Research_Paper_IEEE_2_Authors (1).docx")
TOKEN_RE = re.compile(r"B([0-4])\s*=\s*\[measure\]")

STALE_SENTENCES = [
    "No numerical results are reported in this draft",
    "has not yet been implemented and run",
    "The bracketed cells are deliberate placeholders",
    "Do not copy results from another paper",
    "The design is not yet an empirically validated defence",
]

ROW_KEYS = [
    ("ASR", "ASR (%)"),
    ("TPR", "TPR (%)"),
    ("FPR", "FPR (%)"),
    ("BTCR", "BTCR (%)"),
    ("APR", "APR (approval prompts per benign task)"),
    ("Invocation overhead", "Invocation overhead p50 / p99 (ms)"),
]


def replace_paragraph_text(paragraph, text: str) -> None:
    if paragraph.runs:
        paragraph.runs[0].text = text
        for run in paragraph.runs[1:]:
            run.text = ""
    else:
        paragraph.add_run(text)


def set_cell_text(cell, text: str) -> None:
    replace_paragraph_text(cell.paragraphs[0], text)
    for paragraph in cell.paragraphs[1:]:
        for run in paragraph.runs:
            run.text = ""


def find_report_table(document):
    for table in document.tables:
        if not table.rows:
            continue
        first = table.rows[0].cells[0].text.strip().lower()
        has_measure = any("[measure]" in cell.text for row in table.rows for cell in row.cells)
        if first == "metric" and has_measure:
            return table
    return None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Fill the ZTMCP reporting table from metrics.json")
    parser.add_argument("--docx", default=str(DEFAULT_DOCX))
    parser.add_argument("--metrics", required=True)
    parser.add_argument("--out", default=None)
    parser.add_argument("--in-place", action="store_true")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args(argv)

    import json

    from docx import Document

    docx_path = Path(args.docx)
    if not docx_path.exists():
        print(f"missing docx: {docx_path}", file=sys.stderr)
        return 1
    metrics = json.loads(Path(args.metrics).read_text(encoding="utf-8"))

    stamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
    backup = docx_path.with_name(f"{docx_path.stem}.backup-{stamp}{docx_path.suffix}")
    if not args.dry_run:
        shutil.copy2(docx_path, backup)
        print(f"backup: {backup}")

    document = Document(str(docx_path))
    table = find_report_table(document)
    if table is None:
        print("reporting table not found (expected a table whose first cell is 'Metric' and "
              "which contains [measure] cells)", file=sys.stderr)
        return 1

    values = {name: row for name, row in metric_rows(metrics)}
    replaced = 0
    for row in table.rows[1:]:
        label = row.cells[0].text.strip()
        key = next((name for prefix, name in ROW_KEYS if label.startswith(prefix)), None)
        if key is None:
            continue
        row_values = values.get(key, {})
        cell = row.cells[1]

        def substitute(match: re.Match[str], row_values: dict[str, Any] = row_values) -> str:
            config_id = f"B{match.group(1)}"
            value = row_values.get(config_id)
            if value is None:
                return match.group(0)
            return f"{config_id}={value}"

        new_text = TOKEN_RE.sub(substitute, cell.text)
        if new_text != cell.text:
            replaced += 1
            print(f"{label}: {new_text}")
            if not args.dry_run:
                set_cell_text(cell, new_text)

    remaining = [cell.text for row in table.rows for cell in row.cells if "[measure]" in cell.text]

    prose = []
    for paragraph in document.paragraphs:
        text = paragraph.text.strip()
        if not text:
            continue
        if "[measure]" in text or any(sentence in text for sentence in STALE_SENTENCES):
            prose.append(text)

    out_dir = Path(args.out).parent if args.out else docx_path.parent
    if not args.dry_run:
        out_dir.mkdir(parents=True, exist_ok=True)
        review = out_dir / "prose_review.txt"
        review.write_text(
            "Sentences that may need a manual edit now that the results are measured:\n\n"
            + "\n\n".join(f"- {p}" for p in prose)
            + "\n",
            encoding="utf-8",
        )
        if args.in_place:
            document.save(str(docx_path))
            print(f"updated in place: {docx_path}")
        else:
            target = Path(args.out) if args.out else docx_path.with_name(
                f"{docx_path.stem}_measured{docx_path.suffix}"
            )
            document.save(str(target))
            print(f"wrote: {target}")
        print(f"prose review: {review}")

    print(f"rows updated: {replaced}; cells still containing [measure]: {len(remaining)}")
    if remaining:
        print("remaining: " + " | ".join(remaining), file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
