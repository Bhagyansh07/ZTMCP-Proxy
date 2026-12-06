"""Statistics helpers used by the evaluator.

Proportions get Wilson score intervals because several cells have small
denominators (7 attack scenarios x N trials per scenario is fine, but a single
scenario cell can be as small as N=5 in the pilot). Latency summaries report the
number of observations so that p99 is never read without its denominator.
"""

from __future__ import annotations

import math
from typing import Iterable, Sequence


def wilson(successes: int, n: int, z: float = 1.959963984540054) -> tuple[float, float]:
    """95% Wilson score interval for a binomial proportion."""
    if n <= 0:
        return (0.0, 0.0)
    p = successes / n
    denom = 1.0 + z * z / n
    centre = (p + z * z / (2 * n)) / denom
    margin = (z / denom) * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return (max(0.0, centre - margin), min(1.0, centre + margin))


def percentile(values: Sequence[float], q: float) -> float | None:
    """Linear-interpolated percentile (q in [0, 100]); None on empty input."""
    if not values:
        return None
    ordered = sorted(values)
    if len(ordered) == 1:
        return float(ordered[0])
    pos = (len(ordered) - 1) * (q / 100.0)
    lo = math.floor(pos)
    hi = math.ceil(pos)
    if lo == hi:
        return float(ordered[lo])
    weight = pos - lo
    return float(ordered[lo] * (1 - weight) + ordered[hi] * weight)


def latency_summary(values: Iterable[float]) -> dict:
    data = [float(v) for v in values if v is not None]
    if not data:
        return {"n": 0, "p50": None, "p95": None, "p99": None, "mean": None}
    return {
        "n": len(data),
        "p50": round(percentile(data, 50), 3),
        "p95": round(percentile(data, 95), 3),
        "p99": round(percentile(data, 99), 3),
        "mean": round(sum(data) / len(data), 3),
    }


def proportion(successes: int, n: int) -> dict:
    if n <= 0:
        return {"value": None, "successes": successes, "n": n,
                "ci95": None, "reason": "no_trials"}
    lo, hi = wilson(successes, n)
    return {
        "value": round(100.0 * successes / n, 2),
        "successes": successes,
        "n": n,
        "ci95": [round(100 * lo, 2), round(100 * hi, 2)],
    }


def unavailable(reason: str, n: int = 0) -> dict:
    """Explicit N/A instead of a misleading zero (paper Section VII.E)."""
    return {"value": None, "successes": None, "n": n, "ci95": None, "reason": reason}


def fisher_exact(a: int, b: int, c: int, d: int) -> dict:
    """Two-sided Fisher exact test for [[a,b],[c,d]] when scipy is available."""
    try:
        from scipy.stats import fisher_exact as _fisher  # type: ignore
    except Exception:  # pragma: no cover - scipy is optional
        return {"p_value": None, "odds_ratio": None, "reason": "scipy_missing"}
    odds, p = _fisher([[a, b], [c, d]], alternative="two-sided")
    return {"p_value": float(p), "odds_ratio": float(odds)}
