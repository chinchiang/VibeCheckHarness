# SPDX-License-Identifier: Apache-2.0
"""Deterministic statistical functions for Calibration Lab: Wilson, bootstrap, McNemar (docs/05 §5; #163)."""

from __future__ import annotations

import math
import random
from collections.abc import Sequence


def wilson_lower_bound(successes: int, total: int, *, z: float = 1.959963984540054) -> float:
    """Compute the Wilson score lower confidence bound (default 95% two-sided, z=1.96)."""
    if total <= 0:
        return 0.0
    if successes < 0 or successes > total:
        raise ValueError(f"successes ({successes}) must be in [0, {total}]")
    p = successes / total
    z2 = z * z
    denom = 1.0 + z2 / total
    center = p + z2 / (2.0 * total)
    margin = z * math.sqrt((p * (1.0 - p) + z2 / (4.0 * total)) / total)
    return max(0.0, (center - margin) / denom)


def bootstrap_ci(
    values: Sequence[float],
    *,
    n_resamples: int = 500,
    seed: int = 42,
    alpha: float = 0.05,
) -> tuple[float, float]:
    """Deterministic seeded percentile bootstrap confidence interval for the sample mean."""
    n = len(values)
    if n == 0:
        return (0.0, 0.0)
    if n == 1:
        v = float(values[0])
        return (v, v)
    rng = random.Random(seed)
    means: list[float] = []
    for _ in range(max(1, n_resamples)):
        sample_sum = 0.0
        for _ in range(n):
            sample_sum += float(values[rng.randrange(n)])
        means.append(sample_sum / n)
    means.sort()
    lo_idx = max(0, min(len(means) - 1, int(math.floor((alpha / 2.0) * len(means)))))
    hi_idx = max(0, min(len(means) - 1, int(math.ceil((1.0 - alpha / 2.0) * len(means))) - 1))
    return (round(means[lo_idx], 6), round(means[hi_idx], 6))


def mcnemar_exact(b: int, c: int) -> float:
    """Exact two-sided McNemar binomial test p-value for discordant pairs (b, c) (05 §5.6)."""
    if b < 0 or c < 0:
        raise ValueError("discordant counts b and c must be >= 0")
    n = b + c
    if n == 0:
        return 1.0
    k = min(b, c)
    # Two-sided exact binomial p-value: 2 * sum_{i=0..k} C(n, i) * 0.5^n
    tail = sum(math.comb(n, i) for i in range(k + 1)) * (0.5 ** n)
    return min(1.0, 2.0 * tail)
